/// LanKinetix Local-First Read-Only Model Context Protocol (MCP) Server (`stdio`).
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
///
/// Exposes strictly read-only JSON-RPC 2.0 LAN inspection tools backed locally by OS
/// ARP/IPv6 neighbor caches, offline IEEE OUI lookup, Hardware Safe-Mode classification,
/// and saved site profiles (`site_profile.json` / `site_survey.json`) with zero cloud
/// telemetry, zero file writes, and zero packet-injection / WoL actions.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import '../bridge/bridge_credentials.dart';
import '../bridge/platform_parsers.dart';
import '../bridge/site_survey_store.dart';
import '../bridge/system_probes.dart';
import '../bridge/terminal_output.dart';
import '../shared/bridge_protocol.dart';
import '../shared/commercial_audit_report.dart';
import '../shared/ipv4.dart';
import '../shared/safe_mode_catalog.dart';
import 'standalone_cli.dart' show computeLanHostDiff;

class McpInvalidParamsException implements Exception {
  final String message;
  const McpInvalidParamsException(this.message);
}

/// Read-only LAN & Wi-Fi telemetry backend for [LanKinetixMcpServer].
abstract class McpLanBackend {
  Future<Map<String, dynamic>> lookupOui(String mac);
  Future<Map<String, dynamic>> scanSubnet();
  Future<Map<String, dynamic>> scanWifi();
  Future<Map<String, dynamic>> diffBaseline();
  Future<Map<String, dynamic>> getSiteSurvey();
  Future<Map<String, dynamic>> listSafeModeHosts();
  Future<Map<String, dynamic>> exportAuditSummary({String? venue});
}

class DefaultCliMcpBackend implements McpLanBackend {
  final String? configDirOverride;
  final ArpReader arpReader;
  final Ipv6NeighborReader ipv6Reader;
  final GatewayResolver gatewayResolver;
  final WifiScanner wifiScanner;
  final BridgeHostEnricher enricher;
  final Future<LanInterface?> Function() interfaceDetector;
  final bool enrichHosts;
  final Duration enrichmentTimeout;
  OuiVendorLookup? _oui;

  DefaultCliMcpBackend({
    this.configDirOverride,
    ArpReader? arpReader,
    Ipv6NeighborReader? ipv6Reader,
    GatewayResolver? gatewayResolver,
    WifiScanner? wifiScanner,
    BridgeHostEnricher? enricher,
    Future<LanInterface?> Function()? interfaceDetector,
    this.enrichHosts = true,
    this.enrichmentTimeout = const Duration(seconds: 22),
    OuiVendorLookup? oui,
  })  : arpReader = arpReader ?? SystemArpReader(),
        ipv6Reader = ipv6Reader ?? SystemIpv6NeighborReader(),
        gatewayResolver = gatewayResolver ?? SystemGatewayResolver(),
        wifiScanner = wifiScanner ?? SystemWifiScanner(),
        enricher = enricher ?? BridgeHostEnricher(),
        interfaceDetector = interfaceDetector ?? detectLanInterface,
        _oui = oui;

  Future<OuiVendorLookup> _ensureOui() async {
    return _oui ??= await OuiVendorLookup.loadDefault();
  }

  static String _stripTrailingSeps(String path) {
    var p = path;
    while (p.length > 1 && (p.endsWith('/') || p.endsWith('\\'))) {
      p = p.substring(0, p.length - 1);
    }
    return p;
  }

  Future<void> _refuseSymlink(String path, String label) =>
      refuseSymlinkPathAndAncestors(path, label);

  static int _compareIpv4(String a, String b) {
    final oa = Ipv4.parse(a);
    final ob = Ipv4.parse(b);
    if (oa == null || ob == null) return a.compareTo(b);
    for (int i = 0; i < 4; i++) {
      if (oa[i] != ob[i]) return oa[i].compareTo(ob[i]);
    }
    return 0;
  }

  Future<Map<String, SubnetAuditSnapshot>> _readSavedSubnets() async {
    const maxProfileBytes = 16 * 1024 * 1024;
    final dir = resolveConfigDir(override: configDirOverride);
    await _refuseSymlink(dir.path, 'config directory');
    final file = File('${_stripTrailingSeps(dir.path)}${Platform.pathSeparator}site_profile.json');
    await _refuseSymlink(file.path, 'site_profile.json');
    final map = <String, SubnetAuditSnapshot>{};
    if (!await file.exists()) return map;
    try {
      final len = await file.length();
      if (len <= 0 || len > maxProfileBytes) return map;
      final decoded = jsonDecode(await file.readAsString());
      if (decoded is Map && decoded['subnets'] is List) {
        for (final raw in decoded['subnets'] as List) {
          if (raw is Map) {
            final snap = SubnetAuditSnapshot.fromJson(Map<String, dynamic>.from(raw));
            if (snap.subnetCidr.isNotEmpty) {
              map[snap.subnetCidr] = snap;
            }
          }
        }
      }
    } catch (_) {
      // Fail soft on malformed local site_profile.json rather than returning -32603.
      return <String, SubnetAuditSnapshot>{};
    }
    return map;
  }

  Future<SiteSurveyProjectSnapshot?> _readSavedSurvey() async {
    final dir = resolveConfigDir(override: configDirOverride);
    await _refuseSymlink(dir.path, 'config directory');
    final file = File('${_stripTrailingSeps(dir.path)}${Platform.pathSeparator}${BridgeFiles.siteSurvey}');
    await _refuseSymlink(file.path, BridgeFiles.siteSurvey);
    if (!await file.exists()) return null;
    final store = SiteSurveyStore(file);
    await store.load();
    return store.current;
  }

  Future<
      ({
        SubnetAuditSnapshot snapshot,
        int ipv6NeighborCount,
        ArpWakeResult arpWake,
        bool enrichmentTimedOut,
      })> _discoverLiveSubnet({
    void Function(Map<String, dynamic> progress)? onProgress,
  }) async {
    final stopwatch = Stopwatch()..start();
    void emit(
      String stage, {
      required int percent,
      int hostsDiscovered = 0,
      int hostsEnriched = 0,
      int safeModeCount = 0,
      int ipv6Count = 0,
      String latestHost = '',
    }) {
      onProgress?.call(<String, dynamic>{
        'stage': stage,
        'percent': percent.clamp(0, 100),
        'hostsDiscovered': hostsDiscovered,
        'hostsEnriched': hostsEnriched,
        'safeModeCount': safeModeCount,
        'ipv6Count': ipv6Count,
        'latestHost': latestHost,
        'elapsedMs': stopwatch.elapsedMilliseconds,
      });
    }

    emit('Preparing local subnet context…', percent: 8);
    final oui = await _ensureOui();
    final lanIf = await interfaceDetector();
    final gw = await gatewayResolver.resolve();
    final localIps = await localIpv4Addresses();
    final lanPrefix = lanIf != null ? Ipv4.slash24Prefix(lanIf.ip) : '';
    final prefix = lanPrefix.isNotEmpty ? lanPrefix : Ipv4.slash24Prefix(gw.ip);

    // Warm up the OS kernel ARP cache across .1-.254 BEFORE reading `arp -an` / `ip neigh`,
    // matching `lankinetix scan`, while scraping the gateway's attached-devices table in parallel.
    ArpWakeResult arpWake = const ArpWakeResult.skipped();
    if (enrichHosts) {
      emit(
        prefix.isNotEmpty
            ? 'Sweeping $prefix.0/24 ARP cache (Safe-Mode active)…'
            : 'Sweeping local subnet ARP cache (Safe-Mode active)…',
        percent: 18,
      );
      final wakeFuture = prefix.isNotEmpty
          ? enricher.wakeSubnetArpCache(prefix, excludeIps: localIps).timeout(
                const Duration(seconds: 6),
                onTimeout: () => const ArpWakeResult(
                  attempted: true,
                  succeeded: false,
                  warning:
                      'ARP warm-up UDP sweep timed out after 6s; results reflect only pre-existing kernel ARP cache entries.',
                ),
              )
          : Future<ArpWakeResult>.value(const ArpWakeResult.skipped());
      final scrapeFuture = gw.ip.isNotEmpty
          ? enricher
              .scrapeGatewayAttachedDevices(gw.ip)
              .timeout(const Duration(seconds: 4), onTimeout: () {})
              .catchError((_) {})
          : Future<void>.value();
      final preRead = await Future.wait<Object?>(<Future<Object?>>[wakeFuture, scrapeFuture]);
      arpWake = preRead[0] as ArpWakeResult;
    }

    emit('Reading OS kernel L2 ARP & IPv6 neighbour tables…', percent: 30);
    final tableReads = await Future.wait<Object?>(<Future<Object?>>[
      arpReader.read().timeout(const Duration(seconds: 6), onTimeout: () => const <ArpEntry>[]),
      ipv6Reader.read().timeout(const Duration(seconds: 5), onTimeout: () => const <Ipv6NeighborEntry>[]),
    ]);
    final rawArp = tableReads[0] as List<ArpEntry>;
    final rawIpv6 = tableReads[1] as List<Ipv6NeighborEntry>;

    final arpByIp = <String, ArpEntry>{};
    for (final e in rawArp) {
      if (!isReportableNeighbour(e.ip, e.mac) || localIps.contains(e.ip)) continue;
      if (prefix.isNotEmpty && Ipv4.slash24Prefix(e.ip) != prefix) continue;
      arpByIp.putIfAbsent(e.ip, () => e);
    }
    final entries = arpByIp.values.toList()..sort((a, b) => _compareIpv4(a.ip, b.ip));
    final allArpByIp = <String, String>{for (final e in entries) e.ip: e.mac};
    final reportableIpv6 = rawIpv6.where((e) => isReportableIpv6Neighbor(e.ip, e.mac)).toList();
    final ipv6ByMac = groupIpv6ByMac(reportableIpv6);

    int enrichedDone = 0;
    int liveSafeCount = 0;
    emit(
      entries.isEmpty ? 'No peer hosts found in ARP cache…' : 'Enriching ${entries.length} discovered hosts…',
      percent: 38,
      hostsDiscovered: entries.length,
      ipv6Count: reportableIpv6.length,
    );

    final enrichments = <String, BridgeHostEnrichment>{};
    bool enrichmentTimedOut = false;
    if (enrichHosts && entries.isNotEmpty) {
      await enricher
          .enrichHostsBounded(
            entries,
            allArpByIp,
            vendorLookup: oui.lookup,
            onHostEnriched: (e, enriched) {
              enrichments[e.ip] = enriched;
              enrichedDone++;
              final vendor = oui.lookup(enriched.realHardwareMac.isNotEmpty ? enriched.realHardwareMac : e.mac);
              final isApple = vendor.toLowerCase().contains('apple');
              final isSafe = SafeModeCatalog.matchesDedicatedVendor(vendor) ||
                  (!isApple &&
                      (SafeModeCatalog.isSensitiveBridgeLabel(enriched.hostname) ||
                          SafeModeCatalog.isSensitiveBridgeLabel(enriched.upnpFriendlyName)));
              if (isSafe) liveSafeCount++;
              final pct = 38 + ((enrichedDone * 54) ~/ entries.length);
              emit(
                'Enriching hosts & verifying Hardware Safe-Mode…',
                percent: pct,
                hostsDiscovered: entries.length,
                hostsEnriched: enrichedDone,
                safeModeCount: liveSafeCount,
                ipv6Count: reportableIpv6.length,
                latestHost: vendor.isNotEmpty ? '${e.ip} · $vendor' : e.ip,
              );
            },
          )
          .timeout(
            enrichmentTimeout,
            onTimeout: () {
              enrichmentTimedOut = true;
              return const <String, BridgeHostEnrichment>{};
            },
          );
    }

    emit(
      'Reconciling L2 topology & diff timeline…',
      percent: 96,
      hostsDiscovered: entries.length,
      hostsEnriched: enrichedDone,
      safeModeCount: liveSafeCount,
      ipv6Count: reportableIpv6.length,
    );

    final reconciled = BridgeHostEnricher.reconcileLanArchitecture(
      hosts: entries,
      enrichments: enrichments,
      gatewayIp: gw.ip,
      gatewayClients: enricher.gatewayAttachedClients,
      vendorLookup: oui.lookup,
    );

    final hosts = <Map<String, dynamic>>[];
    String gwMac = '';
    for (final e in entries) {
      if (e.ip == gw.ip) gwMac = e.mac;
      final arch = reconciled[e.ip];
      final info = arch?.enrichment ?? enrichments[e.ip] ?? const BridgeHostEnrichment();
      final vendor = arch?.vendor ?? oui.lookup(info.realHardwareMac.isNotEmpty ? info.realHardwareMac : e.mac);
      final ipv6s = <String>{
        ...(ipv6ByMac[e.mac] ?? const <String>[]),
        if (info.realHardwareMac.isNotEmpty) ...(ipv6ByMac[info.realHardwareMac] ?? const <String>[]),
      }.take(4).toList();
      final method = info.latencyMs > 0
          ? 'Active Probe + L2 ARP'
          : (e.mac.isNotEmpty ? 'Kernel L2 ARP' : 'Passive Observation');
      hosts.add(<String, dynamic>{
        'ip': e.ip,
        'mac': e.mac,
        if (info.realHardwareMac.isNotEmpty) 'realHardwareMac': info.realHardwareMac,
        'macSource': e.mac.isNotEmpty ? 'ARP_kernel' : 'Unresolved_Standalone',
        'discoveryMethod': method,
        if (e.ip == gw.ip) 'isGateway': true,
        'vendor': vendor,
        'hostname': info.hostname,
        'upnpFriendlyName': info.upnpFriendlyName,
        'upnpModelName': info.upnpModelName,
        'linkType': info.linkType,
        'latencyMs': info.latencyMs,
        'openPorts': info.openPorts,
        'upstreamIp': arch?.upstream.upstreamIp ?? '',
        'upstreamSource': arch?.upstream.source ?? '',
        'l2ClientCount': arch?.l2ClientCount ?? 0,
        if (ipv6s.isNotEmpty) 'ipv6Addresses': ipv6s,
      });
    }

    stopwatch.stop();
    final discoveryPlanes = <String>[
      if (arpWake.attempted && arpWake.succeeded) 'UDP ARP Warm-Up',
      'Kernel L2 ARP',
      if (hosts.any((h) => (h['latencyMs'] as num? ?? 0) > 0 || (h['openPorts'] as List? ?? const []).isNotEmpty))
        'Safe TCP/ICMP Probe',
      if (hosts.any((h) => (h['upnpFriendlyName'] ?? '').toString().isNotEmpty || (h['hostname'] ?? '').toString().isNotEmpty))
        'OS PTR / HTTP / UPnP',
      if (reportableIpv6.isNotEmpty) 'IPv6 NDP',
    ];
    final cidr = prefix.isEmpty ? 'local/24' : '$prefix.0/24';
    final snap = SubnetAuditSnapshot(
      subnetCidr: cidr,
      gatewayIp: gw.ip,
      gatewayMac: gwMac,
      // Do not false-positive AP Client Isolation if the ARP warm-up UDP sweep was skipped or blocked.
      clientIsolationDetected: arpWake.attempted &&
          arpWake.succeeded &&
          hosts.length == 1 &&
          hosts.first['ip'] == gw.ip,
      scannedAt: DateTime.now().toUtc(),
      scanDurationMs: stopwatch.elapsedMilliseconds,
      discoveryMethods: discoveryPlanes,
      hosts: hosts,
    );
    return (
      snapshot: snap,
      ipv6NeighborCount: reportableIpv6.length,
      arpWake: arpWake,
      enrichmentTimedOut: enrichmentTimedOut,
    );
  }

  @override
  Future<Map<String, dynamic>> lookupOui(String mac) async {
    final norm = Ipv4.normalizeMac(mac);
    if (norm.isEmpty) {
      throw const McpInvalidParamsException('`mac` must be a valid 6-byte MAC address.');
    }
    final oui = await _ensureOui();
    final vendor = oui.lookup(norm);
    return <String, dynamic>{
      'mac': norm,
      'prefix': norm.replaceAll(':', '').substring(0, 6),
      'isLocallyAdministered': Ipv4.isLocallyAdministeredMac(norm),
      'vendor': vendor.isNotEmpty ? vendor : null,
      'ouiDatabaseSize': oui.size,
    };
  }

  Future<Map<String, dynamic>> scanSubnetWithProgress({
    void Function(Map<String, dynamic> progress)? onProgress,
  }) async {
    final live = await _discoverLiveSubnet(onProgress: onProgress);
    return <String, dynamic>{
      'readOnly': true,
      'subnetCidr': live.snapshot.subnetCidr,
      'gatewayIp': live.snapshot.gatewayIp,
      'gatewayMac': live.snapshot.gatewayMac,
      'clientIsolationDetected': live.snapshot.clientIsolationDetected,
      'arpSweepSucceeded': live.arpWake.succeeded,
      'arpSweepWarning': live.arpWake.warning,
      'enrichmentTimedOut': live.enrichmentTimedOut,
      'scannedAt': live.snapshot.scannedAt.toUtc().toIso8601String(),
      'scanDurationMs': live.snapshot.scanDurationMs,
      'discoveryMethods': live.snapshot.discoveryMethods,
      'hostCount': live.snapshot.hosts.length,
      'ipv6NeighborCount': live.ipv6NeighborCount,
      'hosts': live.snapshot.hosts,
    };
  }

  @override
  Future<Map<String, dynamic>> scanSubnet() => scanSubnetWithProgress();

  @override
  Future<Map<String, dynamic>> scanWifi() async {
    final result = await wifiScanner.scan().timeout(
          const Duration(seconds: 25),
          onTimeout: () => WifiScanResult.unsupported('Wi-Fi scan timed out after 25s'),
        );
    if (!result.supported) {
      return <String, dynamic>{
        'readOnly': true,
        'supported': false,
        'source': result.source,
        'reason': result.reason,
        'scannedAt': result.scannedAt.toUtc().toIso8601String(),
        'networkCount': 0,
        'openNetworkCount': 0,
        'virtualGuestCount': 0,
        'bssidRedacted': false,
        'bssidRedactionNote': null,
        'ssidRedacted': false,
        'networks': const <Map<String, dynamic>>[],
      };
    }

    final oui = await _ensureOui();
    final connectedBssids = result.networks
        .where((n) => n.isConnected && n.bssid.isNotEmpty)
        .map((n) => Ipv4.normalizeMac(n.bssid))
        .where((b) => b.isNotEmpty)
        .toSet();

    int openNetworkCount = 0;
    int virtualGuestCount = 0;
    final networks = <Map<String, dynamic>>[];
    for (final n in result.networks) {
      final normBssid = Ipv4.normalizeMac(n.bssid);
      final vendor = normBssid.isNotEmpty ? oui.lookup(normBssid) : '';
      final isVirtualGuest = normBssid.isNotEmpty &&
          !n.isConnected &&
          connectedBssids.any((cb) => Ipv4.isVirtualGuestBssidOf(normBssid, cb));
      final secUpper = n.security.trim().toUpperCase();
      final isOpen = secUpper.isEmpty || secUpper == 'OPEN' || secUpper == 'NONE';
      if (isOpen) openNetworkCount++;
      if (isVirtualGuest) virtualGuestCount++;
      networks.add(<String, dynamic>{
        ...n.toJson(),
        'security': isOpen ? 'OPEN' : n.security,
        'bssid': normBssid.isNotEmpty ? normBssid : n.bssid,
        'vendor': vendor,
        'isVirtualGuestLaa': isVirtualGuest,
      });
    }

    final bssidRedacted = result.networks.isNotEmpty &&
        result.networks.every((n) => Ipv4.normalizeMac(n.bssid).isEmpty);
    final bssidRedactionNote = bssidRedacted
        ? 'OS redacted all Wi-Fi BSSIDs (e.g. macOS strips BSSIDs from system_profiler/airport without Location Services). OUI vendor lookup and Virtual Guest LAA detection could not run.'
        : null;
    final ssidRedacted = result.networks.isNotEmpty &&
        result.networks.every((n) => n.ssid.trim().toLowerCase() == '<redacted>');

    return <String, dynamic>{
      'readOnly': true,
      'supported': true,
      'source': result.source,
      'reason': null,
      'scannedAt': result.scannedAt.toUtc().toIso8601String(),
      'networkCount': networks.length,
      'openNetworkCount': openNetworkCount,
      'virtualGuestCount': virtualGuestCount,
      'bssidRedacted': bssidRedacted,
      'bssidRedactionNote': bssidRedactionNote,
      'ssidRedacted': ssidRedacted,
      'networks': networks,
    };
  }

  @override
  Future<Map<String, dynamic>> diffBaseline() async {
    final saved = await _readSavedSubnets();
    final live = await _discoverLiveSubnet();
    final baseline = saved[live.snapshot.subnetCidr];
    final prevHosts = baseline?.hosts ?? const <Map<String, dynamic>>[];
    final diff = computeLanHostDiff(prevHosts, live.snapshot.hosts);
    return <String, dynamic>{
      'readOnly': true,
      'subnetCidr': live.snapshot.subnetCidr,
      'baselineExisted': baseline != null,
      'arpSweepSucceeded': live.arpWake.succeeded,
      'arpSweepWarning': live.arpWake.warning,
      'enrichmentTimedOut': live.enrichmentTimedOut,
      'hasChanges': diff.hasChanges,
      'addedCount': diff.added.length,
      'removedCount': diff.removed.length,
      'ipChangedCount': diff.ipChanged.length,
      'unchangedCount': diff.unchangedCount,
      'added': diff.added,
      'removed': diff.removed,
      'ipChanged': diff.ipChanged.map((c) => c.toJson()).toList(),
    };
  }

  @override
  Future<Map<String, dynamic>> getSiteSurvey() async {
    final saved = await _readSavedSubnets();
    final survey = await _readSavedSurvey();
    return <String, dynamic>{
      'readOnly': true,
      'hasSyncedSurvey': survey != null && !survey.isEmpty,
      'projectName': survey?.projectName ?? '',
      'sourcePlatform': survey?.sourcePlatform ?? '',
      'exportedAt': survey?.exportedAt.toUtc().toIso8601String(),
      'savedSubnets': [
        for (final s in saved.values) s.toJson(),
      ],
      'syncedSubnets': survey?.scannedSubnets ?? const <Map<String, dynamic>>[],
      'floorplan': survey?.floorplan,
      'walkTestWaypoints': survey?.zoneSurveyWaypoints ?? const <Map<String, dynamic>>[],
      'customDeviceLabels': survey?.customDeviceLabels ?? const <Map<String, dynamic>>[],
    };
  }

  static String _latestScannedAtIso(List<SubnetAuditSnapshot> subnets) {
    if (subnets.isEmpty) return DateTime.now().toUtc().toIso8601String();
    DateTime latest = subnets.first.scannedAt.toUtc();
    for (final s in subnets.skip(1)) {
      final ts = s.scannedAt.toUtc();
      if (ts.isAfter(latest)) latest = ts;
    }
    return latest.toIso8601String();
  }

  @override
  Future<Map<String, dynamic>> listSafeModeHosts() async {
    final saved = await _readSavedSubnets();
    final survey = await _readSavedSurvey();
    final byCidr = <String, SubnetAuditSnapshot>{...saved};
    if (survey != null) {
      for (final raw in survey.scannedSubnets) {
        final snap = SubnetAuditSnapshot.fromJson(raw);
        if (snap.subnetCidr.isNotEmpty) {
          byCidr.putIfAbsent(snap.subnetCidr, () => snap);
        }
      }
    }
    final subnets = byCidr.values.toList()..sort((a, b) => a.subnetCidr.compareTo(b.subnetCidr));
    String dataSource = 'saved';
    if (subnets.isEmpty) {
      dataSource = 'live';
      subnets.add((await _discoverLiveSubnet()).snapshot);
    }
    final safeHosts = <Map<String, dynamic>>[];
    for (final s in subnets) {
      for (final h in s.hosts) {
        if (CommercialAuditReportBuilder.isSafeModePrinterOrPosHost(h)) {
          safeHosts.add(<String, dynamic>{
            'subnetCidr': s.subnetCidr,
            ...h,
          });
        }
      }
    }
    return <String, dynamic>{
      'readOnly': true,
      'dataSource': dataSource,
      'scannedAt': _latestScannedAtIso(subnets),
      'quarantinedPorts': const [515, 631, 8080, 8081, 9100, 9101, 9102],
      'safeModeHostCount': safeHosts.length,
      'hosts': safeHosts,
    };
  }

  @override
  Future<Map<String, dynamic>> exportAuditSummary({String? venue}) async {
    final saved = await _readSavedSubnets();
    final survey = await _readSavedSurvey();
    final byCidr = <String, SubnetAuditSnapshot>{...saved};
    if (survey != null) {
      for (final raw in survey.scannedSubnets) {
        final snap = SubnetAuditSnapshot.fromJson(raw);
        if (snap.subnetCidr.isNotEmpty) {
          byCidr.putIfAbsent(snap.subnetCidr, () => snap);
        }
      }
    }
    final subnets = byCidr.values.toList()..sort((a, b) => a.subnetCidr.compareTo(b.subnetCidr));
    String dataSource = 'saved';
    if (subnets.isEmpty) {
      dataSource = 'live';
      subnets.add((await _discoverLiveSubnet()).snapshot);
    }
    final waypoints = survey?.zoneSurveyWaypoints ?? const <Map<String, dynamic>>[];
    final summary = CommercialAuditReportBuilder.summarizeAudit(subnets, walkTestWaypoints: waypoints);
    final cleanedVenue = BridgeProtocol.sanitizeText(venue ?? survey?.projectName ?? '', maxLength: 120);
    return <String, dynamic>{
      'readOnly': true,
      'dataSource': dataSource,
      'scannedAt': _latestScannedAtIso(subnets),
      'venueTitle': cleanedVenue.isNotEmpty ? cleanedVenue : 'LanKinetix Local Audit',
      ...summary,
      'subnets': [
        for (final s in subnets)
          {
            'subnetCidr': s.subnetCidr,
            'gatewayIp': s.gatewayIp,
            'hostCount': s.hosts.length,
            'clientIsolationDetected': s.clientIsolationDetected,
          },
      ],
    };
  }
}

/// JSON-RPC 2.0 stdio MCP server exposing strictly read-only LanKinetix tools & prompts.
class LanKinetixMcpServer {
  static const int maxLineBytes = 262144;
  static const String protocolVersion = '2024-11-05';
  static const Set<String> supportedProtocolVersions = <String>{
    '2024-11-05',
    '2025-03-26',
    '2025-06-18',
  };
  static const String serverName = 'lankinetix-local-mcp';
  static const String serverTitle = 'LanKinetix Local LAN & Wi-Fi Auditor (ASAI)';
  static const String serverVersion = '3.3.0';
  static const String websiteUrl = 'https://lankinetix.com';
  static const String poweredByTag = 'LanKinetix Local MCP v$serverVersion • ASAI ($websiteUrl)';

  static const String serverInstructions =
      'Powered by LanKinetix by ASAI (https://lankinetix.com) — local-first, zero-cloud, strictly read-only LAN & Wi-Fi forensics. '
      'All 7 tools are intentionally read-only with zero disk writes and zero packet injection; baselines and walk-test surveys are created out-of-band via the `lankinetix` CLI or LanKinetix app. '
      'Hardware Safe-Mode permanently quarantines TCP ports 8080, 8081, and 9100–9102 to protect EPOS payment terminals and thermal receipt printers. '
      'Choose the narrowest tool for each task: `scan_subnet` for live LAN hosts, `scan_wifi` for live 802.11 RF channels/BSSIDs, `diff_baseline` for baseline drift, `lookup_oui` for a single MAC vendor, `list_safe_mode_hosts` for printers/EPOS only, `get_site_survey` for raw saved subnets/walk-test waypoints, and `export_audit_summary` for rolled-up KPI counts. '
      'When summarizing tool results, title the report as a LanKinetix Local Audit, present hosts in clean IP/MAC/Vendor/Evidence tables, '
      'clearly flag Safe-Mode protected printers/EPOS hardware (SAFE LOCK), and never invent MAC addresses, SSIDs, or ports absent from tool output.';

  final McpLanBackend backend;
  final StringSink? errSink;

  const LanKinetixMcpServer({required this.backend, this.errSink});

  /// Renders the LanKinetix × ASAI ASCII radar startup banner for `stderr` ONLY.
  ///
  /// MCP over `stdio` reserves `stdout` strictly for JSON-RPC 2.0 frames; printing
  /// this banner to `stderr` surfaces the LanKinetix brand in MCP Inspector, client
  /// server logs, and manual terminal runs without breaking protocol framing.
  static List<String> renderMcpStartupBanner({bool ansi = false}) {
    const logoRows = <String>[
      '██╗      █████╗ ███╗   ██╗██╗  ██╗██╗███╗   ██╗███████╗████████╗██╗██╗  ██╗',
      '██║     ██╔══██╗████╗  ██║██║ ██╔╝██║████╗  ██║██╔════╝╚══██╔══╝██║╚██╗██╔╝',
      '██║     ███████║██╔██╗ ██║█████╔╝ ██║██╔██╗ ██║█████╗     ██║   ██║ ╚███╔╝ ',
      '██║     ██╔══██║██║╚██╗██║██╔═██╗ ██║██║╚██╗██║██╔══╝     ██║   ██║ ██╔██╗ ',
      '███████╗██║  ██║██║ ╚████║██║  ██╗██║██║ ╚████║███████╗   ██║   ██║██╔╝ ██╗',
      '╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝╚═╝  ╚═╝',
    ];
    const radarRows = <String>[
      '    .·:°*°:·.    ',
      '  .·  .---.  ·.  ',
      ' :  /   _   \\  : ',
      ' : |   (_)━━━| : ',
      '  ·.  \'---\'  .·  ',
      '    \'·:._.:·\'    ',
    ];
    const innerWidth = 98;
    final topBorder = '╔${'═' * innerWidth}╗';
    final midBorder = '╠${'═' * innerWidth}╣';
    final botBorder = '╚${'═' * innerWidth}╝';
    const rawSub1 =
        '  ASAI // LOCAL READ-ONLY MCP SERVER  │  7 TOOLS • 3 PROMPTS • SAFE-MODE (8080/8081/9100-9102)';
    const rawSub2 =
        '  lankinetix.com                      │  JSON-RPC 2.0 stdio • v$serverVersion • Zero Cloud / Zero Writes';
    final subLine1 = rawSub1.length > innerWidth ? rawSub1.substring(0, innerWidth) : rawSub1.padRight(innerWidth);
    final subLine2 = rawSub2.length > innerWidth ? rawSub2.substring(0, innerWidth) : rawSub2.padRight(innerWidth);

    if (!ansi) {
      return <String>[
        topBorder,
        for (int i = 0; i < logoRows.length; i++) '║  ${logoRows[i]}  ${radarRows[i]}  ║',
        midBorder,
        '║$subLine1║',
        '║$subLine2║',
        botBorder,
      ];
    }

    const reset = '\x1B[0m';
    const borderCol = '\x1B[38;5;36m';
    const radarCol = '\x1B[38;5;49m';
    const titleBold = '\x1B[1;38;5;48m';
    const metaText = '\x1B[38;5;252m';
    const rowColors = <String>[
      '\x1B[1;38;5;50m',
      '\x1B[1;38;5;49m',
      '\x1B[1;38;5;48m',
      '\x1B[1;38;5;42m',
      '\x1B[1;38;5;41m',
      '\x1B[38;5;36m',
    ];
    return <String>[
      '$borderCol$topBorder$reset',
      for (int i = 0; i < logoRows.length; i++)
        '$borderCol║$reset  ${rowColors[i]}${logoRows[i]}$reset  $radarCol${radarRows[i]}$reset  $borderCol║$reset',
      '$borderCol$midBorder$reset',
      '$borderCol║$reset$titleBold$subLine1$reset$borderCol║$reset',
      '$borderCol║$reset$metaText$subLine2$reset$borderCol║$reset',
      '$borderCol$botBorder$reset',
    ];
  }

  static List<Map<String, dynamic>> get toolDefinitions => const <Map<String, dynamic>>[
        <String, dynamic>{
          'name': 'lookup_oui',
          'title': 'LanKinetix • Offline IEEE OUI Lookup',
          'description':
              'Resolve a single 48-bit MAC address to its IEEE hardware manufacturer across 40,399+ offline OUI prefixes and report whether bit 0x02 indicates a Locally Administered / randomized MAC (LAA). '
              'Use this when you already have a specific MAC address and want an instant offline lookup with zero network probes; use `scan_subnet` instead to discover hosts on the LAN (which already attaches OUI vendors). '
              'Returns `vendor: null` for unassigned or randomized prefixes and JSON-RPC error `-32602` for malformed MAC inputs. Strictly read-only with zero disk writes.',
          'annotations': <String, dynamic>{
            'title': 'LanKinetix • Offline IEEE OUI Lookup',
            'readOnlyHint': true,
            'destructiveHint': false,
            'idempotentHint': true,
            'openWorldHint': false,
          },
          'inputSchema': <String, dynamic>{
            'type': 'object',
            'additionalProperties': false,
            'properties': <String, dynamic>{
              'mac': <String, dynamic>{
                'type': 'string',
                'minLength': 12,
                'maxLength': 17,
                'examples': <String>['00:03:93:11:22:33', '00-03-93-11-22-33', '000393112233'],
                'description':
                    '48-bit IEEE MAC address to look up (case-insensitive; accepts colon-separated `AA:BB:CC:DD:EE:FF`, hyphen-separated `AA-BB-CC-DD-EE-FF`, or bare 12-hex `AABBCCDDEEFF`).',
              },
            },
            'required': <String>['mac'],
          },
          'outputSchema': <String, dynamic>{
            'type': 'object',
            'required': <String>['poweredBy', 'mac', 'prefix', 'isLocallyAdministered', 'vendor', 'ouiDatabaseSize'],
            'properties': <String, dynamic>{
              'poweredBy': <String, dynamic>{'type': 'string'},
              'mac': <String, dynamic>{'type': 'string', 'description': 'Normalized uppercase colon-separated MAC.'},
              'prefix': <String, dynamic>{'type': 'string', 'description': '6-hex uppercase IEEE OUI prefix.'},
              'isLocallyAdministered': <String, dynamic>{
                'type': 'boolean',
                'description': 'True when octet-0 bit 0x02 is set (randomized phone MAC or virtual/extender LAA).',
              },
              'vendor': <String, dynamic>{
                'type': <String>['string', 'null'],
                'description': 'Matched IEEE OUI manufacturer name, or null if unassigned/randomized.',
              },
              'ouiDatabaseSize': <String, dynamic>{'type': 'integer'},
            },
          },
        },
        <String, dynamic>{
          'name': 'scan_subnet',
          'title': 'LanKinetix • Scan Local /24 Subnet',
          'description':
              'Run a live read-only Layer-2/Layer-3 inventory of the host machine\'s active local `/24` LAN: first warms up the OS kernel ARP cache across `.1–.254` with an unprivileged 1-byte UDP sweep, then reads OS ARP + IPv6 neighbor tables and runs bounded safe-port enrichment, returning the complete per-host array (`hosts[]`). '
              'Use this when you need every currently online LAN host (IP, MAC, vendor, hostname, safe open ports, L2 parent, IPv6). '
              'Do NOT use for wireless channel/SSID scanning (use `scan_wifi`), baseline change-only deltas (use `diff_baseline`), printer/EPOS-only filtering (use `list_safe_mode_hosts`), or aggregate KPIs (use `export_audit_summary`). '
              'Hardware Safe-Mode permanently quarantines TCP ports 8080, 8081, and 9100–9102 with `SO_LINGER=0` teardown. Never writes to `site_profile.json` (run `lankinetix scan` CLI to save a baseline). Reports `arpSweepSucceeded: false` with an actionable `arpSweepWarning` if OS Local Network privacy blocks UDP warm-up, sets `enrichmentTimedOut: true` if enrichment hits its budget (preserving partial results), and sets `clientIsolationDetected: true` only when the ARP sweep succeeded and only the gateway answered.',
          'annotations': <String, dynamic>{
            'title': 'LanKinetix • Scan Local /24 Subnet',
            'readOnlyHint': true,
            'destructiveHint': false,
            'idempotentHint': true,
            'openWorldHint': false,
          },
          'inputSchema': <String, dynamic>{
            'type': 'object',
            'additionalProperties': false,
            'properties': <String, dynamic>{},
          },
          'outputSchema': <String, dynamic>{
            'type': 'object',
            'required': <String>[
              'poweredBy',
              'readOnly',
              'subnetCidr',
              'gatewayIp',
              'gatewayMac',
              'clientIsolationDetected',
              'arpSweepSucceeded',
              'arpSweepWarning',
              'enrichmentTimedOut',
              'scannedAt',
              'scanDurationMs',
              'discoveryMethods',
              'hostCount',
              'ipv6NeighborCount',
              'hosts',
            ],
            'properties': <String, dynamic>{
              'poweredBy': <String, dynamic>{'type': 'string'},
              'readOnly': <String, dynamic>{'type': 'boolean'},
              'subnetCidr': <String, dynamic>{'type': 'string'},
              'gatewayIp': <String, dynamic>{'type': 'string'},
              'gatewayMac': <String, dynamic>{'type': 'string'},
              'clientIsolationDetected': <String, dynamic>{'type': 'boolean'},
              'arpSweepSucceeded': <String, dynamic>{
                'type': 'boolean',
                'description':
                    'False when the unprivileged UDP ARP warm-up sweep was blocked (e.g. macOS Local Network permission denied), meaning results only reflect pre-existing kernel ARP cache entries.',
              },
              'arpSweepWarning': <String, dynamic>{
                'type': <String>['string', 'null'],
                'description': 'Actionable warning when `arpSweepSucceeded` is false; null otherwise.',
              },
              'enrichmentTimedOut': <String, dynamic>{
                'type': 'boolean',
                'description':
                    'True if host enrichment hit the time budget on a large subnet; partial enrichments already collected are preserved alongside full L2 ARP/OUI entries.',
              },
              'scannedAt': <String, dynamic>{'type': 'string', 'format': 'date-time'},
              'scanDurationMs': <String, dynamic>{'type': 'integer'},
              'discoveryMethods': <String, dynamic>{
                'type': 'array',
                'items': <String, dynamic>{'type': 'string'},
              },
              'hostCount': <String, dynamic>{'type': 'integer'},
              'ipv6NeighborCount': <String, dynamic>{'type': 'integer'},
              'hosts': <String, dynamic>{
                'type': 'array',
                'items': <String, dynamic>{'type': 'object'},
                'description': 'Per-host IPv4/IPv6, MAC provenance, OUI vendor, hostname, safe open ports, and L2 upstream metadata.',
              },
            },
          },
        },
        <String, dynamic>{
          'name': 'scan_wifi',
          'title': 'LanKinetix • Scan Local 802.11 Wi-Fi Spectrum',
          'description':
              'Run a live read-only 802.11 wireless spectrum scan on the local host\'s Wi-Fi adapter (`airport`/`system_profiler` on macOS, `nmcli`/`iw` on Linux, `netsh wlan` on Windows), returning nearby access points with SSID, BSSID, OUI vendor, band (`2.4/5/6 GHz`), channel, frequency MHz, RSSI dBm, normalized security mode (`OPEN` for unencrypted/NONE networks), connected flag, and Virtual Guest LAA detection. '
              'Use this for live Wi-Fi channel contention, rogue/open SSID checks, and BSSID security audits. '
              'Do NOT use for wired/LAN IP device discovery (use `scan_subnet`) or previously recorded multi-room walk-test waypoints (use `get_site_survey`). '
              'Strictly passive/read-only (never changes Wi-Fi networks or injects frames). On headless containers or desktops without a wireless adapter, returns `supported: false` with an explicit `reason` and empty `networks[]`. When macOS/OS privacy redacts all BSSIDs or SSIDs, sets `bssidRedacted` / `ssidRedacted` so callers know OUI vendor and Virtual Guest LAA checks could not run.',
          'annotations': <String, dynamic>{
            'title': 'LanKinetix • Scan Local 802.11 Wi-Fi Spectrum',
            'readOnlyHint': true,
            'destructiveHint': false,
            'idempotentHint': true,
            'openWorldHint': false,
          },
          'inputSchema': <String, dynamic>{
            'type': 'object',
            'additionalProperties': false,
            'properties': <String, dynamic>{},
          },
          'outputSchema': <String, dynamic>{
            'type': 'object',
            'required': <String>[
              'poweredBy',
              'readOnly',
              'supported',
              'source',
              'reason',
              'scannedAt',
              'networkCount',
              'openNetworkCount',
              'virtualGuestCount',
              'bssidRedacted',
              'bssidRedactionNote',
              'ssidRedacted',
              'networks',
            ],
            'properties': <String, dynamic>{
              'poweredBy': <String, dynamic>{'type': 'string'},
              'readOnly': <String, dynamic>{'type': 'boolean'},
              'supported': <String, dynamic>{'type': 'boolean'},
              'source': <String, dynamic>{'type': 'string'},
              'reason': <String, dynamic>{
                'type': <String>['string', 'null'],
                'description': 'Populated with an explicit explanation when `supported` is false.',
              },
              'scannedAt': <String, dynamic>{'type': 'string', 'format': 'date-time'},
              'networkCount': <String, dynamic>{'type': 'integer'},
              'openNetworkCount': <String, dynamic>{'type': 'integer'},
              'virtualGuestCount': <String, dynamic>{'type': 'integer'},
              'bssidRedacted': <String, dynamic>{
                'type': 'boolean',
                'description':
                    'True when the OS stripped all BSSIDs (e.g. macOS without Location Services), preventing OUI vendor and Virtual Guest LAA evaluation.',
              },
              'bssidRedactionNote': <String, dynamic>{
                'type': <String>['string', 'null'],
                'description': 'Human-readable explanation when `bssidRedacted` is true; null otherwise.',
              },
              'ssidRedacted': <String, dynamic>{
                'type': 'boolean',
                'description': 'True when the OS redacted all SSID names to `<redacted>`.',
              },
              'networks': <String, dynamic>{
                'type': 'array',
                'items': <String, dynamic>{'type': 'object'},
                'description': 'Observed 802.11 BSS access points enriched with OUI vendor and Virtual Guest LAA flags.',
              },
            },
          },
        },
        <String, dynamic>{
          'name': 'diff_baseline',
          'title': 'LanKinetix • Diff Live LAN vs Baseline',
          'description':
              'Compare a fresh live `/24` LAN scan against the saved `site_profile.json` baseline and return only the drift delta: newly joined hosts (`added`), offline hosts (`removed`), and MAC-to-IP moves (`ipChanged`), plus `unchangedCount`. '
              'Use this specifically for rogue-device detection and IP-drift monitoring; use `scan_subnet` instead when you want the full list of all online hosts. '
              'Strictly read-only — never overwrites or creates `site_profile.json` (run `lankinetix scan` in the CLI to record or refresh a baseline). When no baseline exists yet for the active subnet, returns `baselineExisted: false` with all online hosts in `added`. Hardware Safe-Mode (`8080`, `8081`, `9100–9102` quarantined) is always enforced.',
          'annotations': <String, dynamic>{
            'title': 'LanKinetix • Diff Live LAN vs Baseline',
            'readOnlyHint': true,
            'destructiveHint': false,
            'idempotentHint': true,
            'openWorldHint': false,
          },
          'inputSchema': <String, dynamic>{
            'type': 'object',
            'additionalProperties': false,
            'properties': <String, dynamic>{},
          },
          'outputSchema': <String, dynamic>{
            'type': 'object',
            'required': <String>[
              'poweredBy',
              'readOnly',
              'subnetCidr',
              'baselineExisted',
              'arpSweepSucceeded',
              'arpSweepWarning',
              'enrichmentTimedOut',
              'hasChanges',
              'addedCount',
              'removedCount',
              'ipChangedCount',
              'unchangedCount',
              'added',
              'removed',
              'ipChanged',
            ],
            'properties': <String, dynamic>{
              'poweredBy': <String, dynamic>{'type': 'string'},
              'readOnly': <String, dynamic>{'type': 'boolean'},
              'subnetCidr': <String, dynamic>{'type': 'string'},
              'baselineExisted': <String, dynamic>{'type': 'boolean'},
              'arpSweepSucceeded': <String, dynamic>{
                'type': 'boolean',
                'description':
                    'False when the UDP ARP warm-up sweep was blocked; `removed` may contain online hosts missing from a cold ARP cache.',
              },
              'arpSweepWarning': <String, dynamic>{
                'type': <String>['string', 'null'],
                'description': 'Actionable warning when `arpSweepSucceeded` is false; null otherwise.',
              },
              'enrichmentTimedOut': <String, dynamic>{'type': 'boolean'},
              'hasChanges': <String, dynamic>{'type': 'boolean'},
              'addedCount': <String, dynamic>{'type': 'integer'},
              'removedCount': <String, dynamic>{'type': 'integer'},
              'ipChangedCount': <String, dynamic>{'type': 'integer'},
              'unchangedCount': <String, dynamic>{'type': 'integer'},
              'added': <String, dynamic>{'type': 'array', 'items': <String, dynamic>{'type': 'object'}},
              'removed': <String, dynamic>{'type': 'array', 'items': <String, dynamic>{'type': 'object'}},
              'ipChanged': <String, dynamic>{'type': 'array', 'items': <String, dynamic>{'type': 'object'}},
            },
          },
        },
        <String, dynamic>{
          'name': 'list_safe_mode_hosts',
          'title': 'LanKinetix • List Safe-Mode Printers & EPOS',
          'description':
              'Return only sensitive printers (18 dedicated printer vendors and explicit printer hostnames/models) and payment/EPOS terminals (11 POS vendors) protected by LanKinetix Hardware Safe-Mode (CLI/MCP/Bridge permanently quarantine TCP ports 515, 631, 8080, 8081, and 9100–9102; non-printer CUPS/Apple hosts are excluded from false positives). '
              'Use this specifically for printer/EPOS safety checks and PCI/till segmentation audits; use `scan_subnet` instead for all LAN devices or `export_audit_summary` for aggregate counts across the whole site. '
              'Strictly read-only: reads saved `site_profile.json` and `site_survey.json` subnets first (`dataSource: "saved"`, zero network traffic) and falls back to a live read-only `/24` sweep (`dataSource: "live"`) only when no saved snapshots exist. Always reports `dataSource` and `scannedAt`. Returns `safeModeHostCount: 0` with an empty `hosts[]` array if none are detected.',
          'annotations': <String, dynamic>{
            'title': 'LanKinetix • List Safe-Mode Printers & EPOS',
            'readOnlyHint': true,
            'destructiveHint': false,
            'idempotentHint': true,
            'openWorldHint': false,
          },
          'inputSchema': <String, dynamic>{
            'type': 'object',
            'additionalProperties': false,
            'properties': <String, dynamic>{},
          },
          'outputSchema': <String, dynamic>{
            'type': 'object',
            'required': <String>[
              'poweredBy',
              'readOnly',
              'dataSource',
              'scannedAt',
              'quarantinedPorts',
              'safeModeHostCount',
              'hosts',
            ],
            'properties': <String, dynamic>{
              'poweredBy': <String, dynamic>{'type': 'string'},
              'readOnly': <String, dynamic>{'type': 'boolean'},
              'dataSource': <String, dynamic>{'type': 'string', 'enum': <String>['saved', 'live']},
              'scannedAt': <String, dynamic>{'type': 'string', 'format': 'date-time'},
              'quarantinedPorts': <String, dynamic>{
                'type': 'array',
                'items': <String, dynamic>{'type': 'integer'},
              },
              'safeModeHostCount': <String, dynamic>{'type': 'integer'},
              'hosts': <String, dynamic>{
                'type': 'array',
                'items': <String, dynamic>{'type': 'object'},
              },
            },
          },
        },
        <String, dynamic>{
          'name': 'get_site_survey',
          'title': 'LanKinetix • Read Saved Site Survey & Waypoints',
          'description':
              'Read raw persisted local survey data from disk: saved multi-subnet snapshots (`site_profile.json`) plus Mobile ↔ Desktop synced `lankinetix.site_project.v1` subnets (`syncedSubnets`), floorplan metadata (`floorplan`), room-by-room walk-test RSSI waypoints, and custom device labels (`site_survey.json`). '
              'Use this when you need individual room dBm measurements, custom user labels, floorplan survey metadata, or raw saved/synced subnet records; use `export_audit_summary` instead for rolled-up KPI totals without raw arrays, or `scan_wifi` for live RF airspace right now. '
              'Strictly local disk read only — performs zero network probes, zero disk writes, and refuses symlinks and symlinked ancestor directories (`-32001`). When no survey has been synced via the Companion Bridge `/api/survey` or `.lankinetix.json`, returns `hasSyncedSurvey: false` with empty waypoint/label arrays.',
          'annotations': <String, dynamic>{
            'title': 'LanKinetix • Read Saved Site Survey & Waypoints',
            'readOnlyHint': true,
            'destructiveHint': false,
            'idempotentHint': true,
            'openWorldHint': false,
          },
          'inputSchema': <String, dynamic>{
            'type': 'object',
            'additionalProperties': false,
            'properties': <String, dynamic>{},
          },
          'outputSchema': <String, dynamic>{
            'type': 'object',
            'required': <String>[
              'poweredBy',
              'readOnly',
              'hasSyncedSurvey',
              'projectName',
              'sourcePlatform',
              'exportedAt',
              'savedSubnets',
              'syncedSubnets',
              'floorplan',
              'walkTestWaypoints',
              'customDeviceLabels',
            ],
            'properties': <String, dynamic>{
              'poweredBy': <String, dynamic>{'type': 'string'},
              'readOnly': <String, dynamic>{'type': 'boolean'},
              'hasSyncedSurvey': <String, dynamic>{'type': 'boolean'},
              'projectName': <String, dynamic>{'type': 'string'},
              'sourcePlatform': <String, dynamic>{'type': 'string'},
              'exportedAt': <String, dynamic>{'type': <String>['string', 'null']},
              'savedSubnets': <String, dynamic>{'type': 'array', 'items': <String, dynamic>{'type': 'object'}},
              'syncedSubnets': <String, dynamic>{'type': 'array', 'items': <String, dynamic>{'type': 'object'}},
              'floorplan': <String, dynamic>{'type': <String>['object', 'null']},
              'walkTestWaypoints': <String, dynamic>{'type': 'array', 'items': <String, dynamic>{'type': 'object'}},
              'customDeviceLabels': <String, dynamic>{'type': 'array', 'items': <String, dynamic>{'type': 'object'}},
            },
          },
        },
        <String, dynamic>{
          'name': 'export_audit_summary',
          'title': 'LanKinetix • Compute Local Audit KPIs',
          'description':
              'Compute aggregated site-level audit KPIs and subnet readiness counts (`subnetCount`, `hostCount`, L2-identified vs actively responsive vs passive evidence counts, `extenderCount`, `safeModeHostCount`, `isolatedSubnetCount`, `dualStackIpv6HostCount`, `walkTestZoneCount`, `walkTestPassCount`) in memory. '
              'Use this when you want an executive scorecard or handover summary without fetching full per-host or per-waypoint arrays; use `get_site_survey` instead for raw room waypoints/labels or `scan_subnet` for the live host table. '
              'Strictly read-only — returns JSON in memory and never writes HTML, PDF, or JSON files to disk (use `lankinetix export` CLI to generate report files). Aggregates saved `site_profile.json` and `site_survey.json` first (`dataSource: "saved"`), falling back to a live `/24` sweep (`dataSource: "live"`) if no saved snapshots exist, and always reports `dataSource` and `scannedAt`.',
          'annotations': <String, dynamic>{
            'title': 'LanKinetix • Compute Local Audit KPIs',
            'readOnlyHint': true,
            'destructiveHint': false,
            'idempotentHint': true,
            'openWorldHint': false,
          },
          'inputSchema': <String, dynamic>{
            'type': 'object',
            'additionalProperties': false,
            'properties': <String, dynamic>{
              'venue': <String, dynamic>{
                'type': 'string',
                'maxLength': 120,
                'examples': <String>['Harbour Cafe', 'Meridian Dental Clinic'],
                'description':
                    'Optional client or site name (max 120 chars; control characters sanitized) echoed as `venueTitle`. Omit to default to the synced survey project name or "LanKinetix Local Audit".',
              },
            },
          },
          'outputSchema': <String, dynamic>{
            'type': 'object',
            'required': <String>[
              'poweredBy',
              'readOnly',
              'dataSource',
              'scannedAt',
              'venueTitle',
              'subnetCount',
              'hostCount',
              'verifiedHostCount',
              'l2IdentifiedCount',
              'activelyResponsiveCount',
              'passiveObservationCount',
              'extenderCount',
              'safeModeHostCount',
              'isolatedSubnetCount',
              'dualStackIpv6HostCount',
              'walkTestZoneCount',
              'walkTestPassCount',
              'subnets',
            ],
            'properties': <String, dynamic>{
              'poweredBy': <String, dynamic>{'type': 'string'},
              'readOnly': <String, dynamic>{'type': 'boolean'},
              'dataSource': <String, dynamic>{'type': 'string', 'enum': <String>['saved', 'live']},
              'scannedAt': <String, dynamic>{'type': 'string', 'format': 'date-time'},
              'venueTitle': <String, dynamic>{'type': 'string'},
              'subnetCount': <String, dynamic>{'type': 'integer'},
              'hostCount': <String, dynamic>{'type': 'integer'},
              'verifiedHostCount': <String, dynamic>{'type': 'integer'},
              'l2IdentifiedCount': <String, dynamic>{'type': 'integer'},
              'activelyResponsiveCount': <String, dynamic>{'type': 'integer'},
              'passiveObservationCount': <String, dynamic>{'type': 'integer'},
              'extenderCount': <String, dynamic>{'type': 'integer'},
              'safeModeHostCount': <String, dynamic>{'type': 'integer'},
              'isolatedSubnetCount': <String, dynamic>{'type': 'integer'},
              'dualStackIpv6HostCount': <String, dynamic>{'type': 'integer'},
              'walkTestZoneCount': <String, dynamic>{'type': 'integer'},
              'walkTestPassCount': <String, dynamic>{'type': 'integer'},
              'subnets': <String, dynamic>{
                'type': 'array',
                'items': <String, dynamic>{'type': 'object'},
              },
            },
          },
        },
      ];

  static List<Map<String, dynamic>> get promptDefinitions => const <Map<String, dynamic>>[
        <String, dynamic>{
          'name': 'lan_security_audit',
          'title': 'LanKinetix • Full Safe-Mode LAN & Drift Audit',
          'description': 'Scan the local /24 subnet, compare against saved baseline, and highlight unknown hosts and Safe-Mode hardware.',
          'arguments': <Map<String, dynamic>>[
            <String, dynamic>{
              'name': 'venue',
              'description': 'Optional site or venue name for the audit header.',
              'required': false,
            },
          ],
        },
        <String, dynamic>{
          'name': 'epos_printer_safety_check',
          'title': 'LanKinetix • EPOS & Thermal Printer Safe-Mode Check',
          'description': 'Identify all printers and payment terminals protected by Hardware Safe-Mode (TCP 8080, 8081, 9100–9102 quarantined).',
          'arguments': <Map<String, dynamic>>[],
        },
        <String, dynamic>{
          'name': 'wifi_walktest_report',
          'title': 'LanKinetix • Wi-Fi Spectrum & Walk-Test Summary',
          'description':
              'Inspect live 802.11 Wi-Fi channels alongside the synced Mobile ↔ Desktop site survey and summarize weak zones (<-70 dBm), dead spots (<-78 dBm), and open SSIDs.',
          'arguments': <Map<String, dynamic>>[],
        },
      ];

  Map<String, dynamic> _result(Object? id, Map<String, dynamic> result) => <String, dynamic>{
        'jsonrpc': '2.0',
        'id': id,
        'result': result,
      };

  Map<String, dynamic> _error(Object? id, int code, String message) => <String, dynamic>{
        'jsonrpc': '2.0',
        'id': id,
        'error': <String, dynamic>{'code': code, 'message': message},
      };

  Future<Map<String, dynamic>?> handleJsonRpcLine(String rawLine) async {
    final trimmed = rawLine.trim();
    if (trimmed.isEmpty) return null;
    if (utf8.encode(rawLine).length > maxLineBytes) {
      return _error(null, -32600, 'Invalid Request: line exceeds $maxLineBytes bytes');
    }

    Object? decoded;
    try {
      decoded = jsonDecode(trimmed);
    } catch (_) {
      return _error(null, -32700, 'Parse error');
    }
    if (decoded is! Map) {
      return _error(null, -32600, 'Invalid Request');
    }

    final req = Map<String, dynamic>.from(decoded);
    final hasId = req.containsKey('id');
    final id = req['id'];
    final validId = !hasId || id == null || id is String || (id is num && id.isFinite);
    if (!validId) {
      return _error(null, -32600, 'Invalid Request: id must be a string, number, or null');
    }
    if (req['jsonrpc'] != '2.0' || req['method'] is! String) {
      return _error(hasId ? id : null, -32600, 'Invalid Request');
    }

    final method = req['method'] as String;
    // JSON-RPC 2.0 §4.1: requests without an `id` member are Notifications and MUST NOT receive a response.
    if (!hasId || method == 'notifications/initialized') {
      return null;
    }

    switch (method) {
      case 'initialize':
        final initParams = req['params'];
        final requestedVersion = initParams is Map ? initParams['protocolVersion'] : null;
        final negotiatedVersion =
            (requestedVersion is String && supportedProtocolVersions.contains(requestedVersion))
                ? requestedVersion
                : protocolVersion;
        return _result(id, <String, dynamic>{
          'protocolVersion': negotiatedVersion,
          'capabilities': const <String, dynamic>{
            'tools': <String, dynamic>{'listChanged': false},
            'prompts': <String, dynamic>{'listChanged': false},
          },
          'serverInfo': const <String, dynamic>{
            'name': serverName,
            'title': serverTitle,
            'version': serverVersion,
            'websiteUrl': websiteUrl,
          },
          'instructions': serverInstructions,
        });
      case 'ping':
        return _result(id, const <String, dynamic>{});
      case 'tools/list':
        return _result(id, <String, dynamic>{'tools': toolDefinitions});
      case 'prompts/list':
        return _result(id, <String, dynamic>{'prompts': promptDefinitions});
      case 'prompts/get':
        final paramsRaw = req['params'];
        if (paramsRaw is! Map) {
          return _error(id, -32602, 'Invalid params: expected object');
        }
        final nameRaw = paramsRaw['name'];
        if (nameRaw is! String || nameRaw.trim().isEmpty) {
          return _error(id, -32602, 'Invalid params: prompt `name` is required');
        }
        final argsRaw = paramsRaw['arguments'];
        if (argsRaw != null && argsRaw is! Map) {
          return _error(id, -32602, 'Invalid params: `arguments` must be an object');
        }
        final args = argsRaw is Map ? Map<String, dynamic>.from(argsRaw) : const <String, dynamic>{};
        return _dispatchPrompt(id, nameRaw.trim(), args);
      case 'tools/call':
        final paramsRaw = req['params'];
        if (paramsRaw is! Map) {
          return _error(id, -32602, 'Invalid params: expected object');
        }
        final nameRaw = paramsRaw['name'];
        if (nameRaw is! String || nameRaw.trim().isEmpty) {
          return _error(id, -32602, 'Invalid params: tool `name` is required');
        }
        final argsRaw = paramsRaw['arguments'];
        if (argsRaw != null && argsRaw is! Map) {
          return _error(id, -32602, 'Invalid params: `arguments` must be an object');
        }
        final args = argsRaw is Map ? Map<String, dynamic>.from(argsRaw) : const <String, dynamic>{};
        return _dispatchTool(id, nameRaw.trim(), args);
      default:
        return hasId ? _error(id, -32601, 'Method not found: $method') : null;
    }
  }

  Map<String, dynamic> _dispatchPrompt(
    Object? id,
    String promptName,
    Map<String, dynamic> args,
  ) {
    switch (promptName) {
      case 'lan_security_audit':
        final extra = args.keys.where((k) => k != 'venue').toList();
        if (extra.isNotEmpty) {
          return _error(id, -32602, 'Invalid params: unexpected prompt argument(s): ${extra.join(', ')}');
        }
        final rawVenue = args['venue'];
        if (rawVenue != null && rawVenue is! String) {
          return _error(id, -32602, 'Invalid params: prompt `venue` argument must be a string');
        }
        final venue = BridgeProtocol.sanitizeText(rawVenue ?? '', maxLength: 120);
        final venueSuffix = venue.isNotEmpty ? ' for "$venue"' : '';
        return _result(id, <String, dynamic>{
          'description': 'LanKinetix Safe-Mode LAN & baseline drift audit workflow.',
          'messages': <Map<String, dynamic>>[
            <String, dynamic>{
              'role': 'user',
              'content': <String, dynamic>{
                'type': 'text',
                'text':
                    'Run a LanKinetix Local LAN Audit$venueSuffix using scan_subnet, diff_baseline, and list_safe_mode_hosts. '
                    'Present a structured LanKinetix audit table (IP, MAC, Vendor, Evidence, IPv6), flag any newly joined or IP-drifted devices, '
                    'and highlight Hardware Safe-Mode protected printers/EPOS terminals (SAFE LOCK).',
              },
            },
          ],
        });
      case 'epos_printer_safety_check':
        if (args.isNotEmpty) {
          return _error(id, -32602, 'Invalid params: `epos_printer_safety_check` accepts no arguments');
        }
        return _result(id, <String, dynamic>{
          'description': 'Verify thermal printers and EPOS card terminals protected by LanKinetix Hardware Safe-Mode.',
          'messages': <Map<String, dynamic>>[
            <String, dynamic>{
              'role': 'user',
              'content': <String, dynamic>{
                'type': 'text',
                'text':
                    'Call list_safe_mode_hosts and scan_subnet via LanKinetix Local MCP. '
                    'Confirm which printers and EPOS/payment terminals are protected under Hardware Safe-Mode (TCP 8080, 8081, 9100–9102 quarantined) '
                    'and flag any sensitive hardware sharing a flat network with untrusted guest endpoints.',
              },
            },
          ],
        });
      case 'wifi_walktest_report':
        if (args.isNotEmpty) {
          return _error(id, -32602, 'Invalid params: `wifi_walktest_report` accepts no arguments');
        }
        return _result(id, <String, dynamic>{
          'description': 'Summarize live 802.11 Wi-Fi channels, synced LanKinetix walk-test zones, and dead-spot gaps.',
          'messages': <Map<String, dynamic>>[
            <String, dynamic>{
              'role': 'user',
              'content': <String, dynamic>{
                'type': 'text',
                'text':
                    'Call scan_wifi, get_site_survey, and export_audit_summary via LanKinetix Local MCP. '
                    'Summarize live 802.11 channel crowding/security (flagging any OPEN or Virtual Guest LAA SSIDs) alongside room-by-room Wi-Fi RSSI coverage using LanKinetix thresholds (>= -60 dBm Strong, -61..-70 Good, -71..-78 Weak, < -78 dBm Dead Spot) '
                    'and recommend where to add or relocate access points.',
              },
            },
          ],
        });
      default:
        return _error(id, -32602, 'Unknown MCP prompt: $promptName');
    }
  }

  Future<Map<String, dynamic>> _dispatchTool(
    Object? id,
    String toolName,
    Map<String, dynamic> args,
  ) async {
    try {
      final Map<String, dynamic> payload;
      switch (toolName) {
        case 'lookup_oui':
          final extra = args.keys.where((k) => k != 'mac').toList();
          if (extra.isNotEmpty) {
            return _error(id, -32602, 'Invalid params: unexpected argument(s): ${extra.join(', ')}');
          }
          final mac = args['mac'];
          if (mac is! String || mac.trim().isEmpty) {
            return _error(id, -32602, 'Invalid params: `mac` string is required');
          }
          payload = await backend.lookupOui(mac);
          break;
        case 'scan_subnet':
          if (args.isNotEmpty) {
            return _error(id, -32602, 'Invalid params: `scan_subnet` accepts no arguments');
          }
          payload = await backend.scanSubnet();
          break;
        case 'scan_wifi':
          if (args.isNotEmpty) {
            return _error(id, -32602, 'Invalid params: `scan_wifi` accepts no arguments');
          }
          payload = await backend.scanWifi();
          break;
        case 'diff_baseline':
          if (args.isNotEmpty) {
            return _error(id, -32602, 'Invalid params: `diff_baseline` accepts no arguments');
          }
          payload = await backend.diffBaseline();
          break;
        case 'get_site_survey':
          if (args.isNotEmpty) {
            return _error(id, -32602, 'Invalid params: `get_site_survey` accepts no arguments');
          }
          payload = await backend.getSiteSurvey();
          break;
        case 'list_safe_mode_hosts':
          if (args.isNotEmpty) {
            return _error(id, -32602, 'Invalid params: `list_safe_mode_hosts` accepts no arguments');
          }
          payload = await backend.listSafeModeHosts();
          break;
        case 'export_audit_summary':
          final extra = args.keys.where((k) => k != 'venue').toList();
          if (extra.isNotEmpty) {
            return _error(id, -32602, 'Invalid params: unexpected argument(s): ${extra.join(', ')}');
          }
          final venueRaw = args['venue'];
          if (venueRaw != null && venueRaw is! String) {
            return _error(id, -32602, 'Invalid params: `venue` must be a string');
          }
          payload = await backend.exportAuditSummary(venue: venueRaw as String?);
          break;
        default:
          return _error(id, -32601, 'Unknown MCP tool: $toolName');
      }
      final brandedPayload = <String, dynamic>{
        'poweredBy': poweredByTag,
        ...payload,
      };
      return _result(id, <String, dynamic>{
        'content': <Map<String, dynamic>>[
          <String, dynamic>{'type': 'text', 'text': jsonEncode(brandedPayload)},
        ],
        'structuredContent': brandedPayload,
        'isError': false,
      });
    } on McpInvalidParamsException catch (e) {
      return _error(id, -32602, e.message);
    } on BridgeSecurityException catch (e) {
      return _error(id, -32001, e.message);
    } catch (e) {
      (errSink ?? stderr).writeln(
        '[LanKinetix MCP] Internal error in $toolName: ${e.runtimeType}: '
        '${BridgeProtocol.sanitizeText(e.toString(), maxLength: 240)}',
      );
      return _error(id, -32603, 'Internal MCP execution error');
    }
  }

  Future<void> serveLines(Stream<String> lines, StringSink output) async {
    await for (final line in lines) {
      final resp = await handleJsonRpcLine(line);
      if (resp != null) {
        output.writeln(jsonEncode(resp));
      }
    }
  }

  /// Byte-level bounded newline framer: caps per-line buffering at [maxLineBytes] so an
  /// unbounded line without `\n` can never cause OOM, and turns invalid UTF-8 into a
  /// JSON-RPC `-32700` Parse error rather than terminating the server.
  Future<void> serveBytes(Stream<List<int>> input, StringSink output) async {
    final buf = BytesBuilder(copy: false);
    bool overflowing = false;

    Future<void> flushLine(List<int> rawBytes, bool wasOverflow) async {
      if (wasOverflow) {
        output.writeln(jsonEncode(_error(null, -32600, 'Invalid Request: line exceeds $maxLineBytes bytes')));
        return;
      }
      if (rawBytes.isEmpty) return;
      // Strip optional trailing CR (\r) for CRLF streams.
      final end = rawBytes.last == 0x0D ? rawBytes.length - 1 : rawBytes.length;
      if (end <= 0) return;
      final String line;
      try {
        line = utf8.decode(end == rawBytes.length ? rawBytes : rawBytes.sublist(0, end), allowMalformed: false);
      } on FormatException {
        output.writeln(jsonEncode(_error(null, -32700, 'Parse error: invalid UTF-8')));
        return;
      }
      final resp = await handleJsonRpcLine(line);
      if (resp != null) {
        output.writeln(jsonEncode(resp));
      }
    }

    await for (final chunk in input) {
      int start = 0;
      for (int i = 0; i < chunk.length; i++) {
        if (chunk[i] == 0x0A) {
          if (!overflowing) {
            final sliceLen = i - start;
            if (buf.length + sliceLen > maxLineBytes) {
              overflowing = true;
              buf.clear();
            } else if (sliceLen > 0) {
              buf.add(chunk.sublist(start, i));
            }
          }
          await flushLine(overflowing ? const <int>[] : buf.takeBytes(), overflowing);
          overflowing = false;
          start = i + 1;
        }
      }
      if (start < chunk.length && !overflowing) {
        final remLen = chunk.length - start;
        if (buf.length + remLen > maxLineBytes) {
          overflowing = true;
          buf.clear();
        } else {
          buf.add(chunk.sublist(start));
        }
      }
    }

    if (overflowing) {
      await flushLine(const <int>[], true);
    } else if (buf.length > 0) {
      await flushLine(buf.takeBytes(), false);
    }
  }
}

/// Runs the local read-only MCP stdio loop (writes only JSON-RPC responses to stdout
/// and prints the LanKinetix × ASAI ASCII radar banner strictly to stderr).
Future<int> runMcpCli({
  String? configDirOverride,
  Stream<List<int>>? inputStream,
  StringSink? outSink,
  StringSink? errSink,
  McpLanBackend? backendOverride,
  bool useAnsi = false,
  bool showBanner = true,
}) async {
  final err = errSink ?? stderr;
  if (showBanner) {
    for (final line in LanKinetixMcpServer.renderMcpStartupBanner(ansi: useAnsi)) {
      err.writeln(line);
    }
  }
  final server = LanKinetixMcpServer(
    backend: backendOverride ?? DefaultCliMcpBackend(configDirOverride: configDirOverride),
    errSink: err,
  );
  try {
    await server.serveBytes(inputStream ?? stdin, outSink ?? stdout);
    return 0;
  } catch (e) {
    err.writeln('MCP server error: $e');
    return 1;
  }
}
