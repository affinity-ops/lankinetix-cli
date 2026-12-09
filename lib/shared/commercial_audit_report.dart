/// LanKinetix Multi-Subnet Network Audit Report Generator (HTML5 / Print-to-PDF & JSON).
///
/// Produces a self-contained, client-ready HTML5 & Print-to-PDF executive engineering report
/// combining multi-subnet LAN scans (e.g. Primary LAN + Isolated Guest/Extender VLANs),
/// Layer-2 Extender parent-child topology, Payment Hardware Safe-Mode verification,
/// and security/infrastructure findings across Android, iOS, macOS, Windows, and Linux.
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
library;

import 'dart:convert';

import 'floorplan_heatmap.dart';
import 'ipv4.dart';
import 'safe_mode_catalog.dart';

/// One scanned `/24` subnet snapshot stored inside a Multi-Subnet Site Profile.
class SubnetAuditSnapshot {
  final String subnetCidr;
  final String ssid;
  final String gatewayIp;
  final String gatewayMac;
  final bool clientIsolationDetected;
  final DateTime scannedAt;
  final int scanDurationMs;
  final List<String> discoveryMethods;
  final List<Map<String, dynamic>> hosts;

  const SubnetAuditSnapshot({
    required this.subnetCidr,
    this.ssid = '',
    required this.gatewayIp,
    this.gatewayMac = '',
    this.clientIsolationDetected = false,
    required this.scannedAt,
    this.scanDurationMs = 0,
    this.discoveryMethods = const [],
    required this.hosts,
  });

  Map<String, dynamic> toJson() => {
        'subnetCidr': subnetCidr,
        if (ssid.isNotEmpty) 'ssid': ssid,
        'gatewayIp': gatewayIp,
        if (gatewayMac.isNotEmpty) 'gatewayMac': gatewayMac,
        'clientIsolationDetected': clientIsolationDetected,
        'scannedAt': scannedAt.toUtc().toIso8601String(),
        if (scanDurationMs > 0) 'scanDurationMs': scanDurationMs,
        if (discoveryMethods.isNotEmpty) 'discoveryMethods': discoveryMethods,
        'hostCount': hosts.length,
        'hosts': hosts,
      };

  static int? _safeInt(Object? raw) {
    if (raw is int) return raw;
    if (raw is num && raw.isFinite) return raw.toInt();
    if (raw is String) return int.tryParse(raw.trim());
    return null;
  }

  factory SubnetAuditSnapshot.fromJson(Map<String, dynamic> json) {
    final rawHosts = json['hosts'];
    final parsedHosts = rawHosts is List
        ? rawHosts.whereType<Map>().map((m) => Map<String, dynamic>.from(m)).toList()
        : const <Map<String, dynamic>>[];
    final rawDuration = _safeInt(json['scanDurationMs']) ?? 0;
    final parsedDuration = rawDuration.clamp(0, 3600000);
    final parsedMethods = <String>[];
    final rawMethods = json['discoveryMethods'];
    if (rawMethods is List) {
      for (final item in rawMethods.take(16)) {
        final s = item.toString().trim();
        if (s.isNotEmpty && !parsedMethods.contains(s)) {
          parsedMethods.add(s);
        }
      }
    }
    return SubnetAuditSnapshot(
      subnetCidr: (json['subnetCidr'] ?? '').toString(),
      ssid: (json['ssid'] ?? '').toString(),
      gatewayIp: (json['gatewayIp'] ?? '').toString(),
      gatewayMac: (json['gatewayMac'] ?? '').toString(),
      clientIsolationDetected: json['clientIsolationDetected'] == true,
      scannedAt: DateTime.tryParse((json['scannedAt'] ?? '').toString()) ?? DateTime.now().toUtc(),
      scanDurationMs: parsedDuration,
      discoveryMethods: parsedMethods,
      hosts: parsedHosts,
    );
  }
}

/// Optional white-label branding block applied only on active Commercial (3-tech) licences.
class CommercialReportBranding {
  final bool whiteLabelEnabled;
  final String companyName;
  final String technicianName;
  final String contactDetails;
  final String licenceId;
  final String? logoDataUri;

  const CommercialReportBranding({
    this.whiteLabelEnabled = false,
    this.companyName = '',
    this.technicianName = '',
    this.contactDetails = '',
    this.licenceId = '',
    this.logoDataUri,
  });

  static const int maxRasterLogoPayloadLength = 200000;

  /// Only accepts base64 raster PNG, JPEG, or WebP data URIs to prevent SVG/script XSS.
  static bool isSafeRasterLogoDataUri(String? uri) =>
      FloorplanSurveyData.isSafeBase64RasterDataUri(
        uri,
        maxPayloadLength: maxRasterLogoPayloadLength,
      );

  String get safeLogoDataUri =>
      isSafeRasterLogoDataUri(logoDataUri) ? logoDataUri!.trim() : '';

  String get monogram {
    final words = companyName
        .trim()
        .split(RegExp(r'\s+'))
        .where((w) => w.isNotEmpty)
        .toList();
    final buf = StringBuffer();
    for (final w in words) {
      final m = RegExp(r'[A-Za-z0-9]').firstMatch(w);
      if (m != null) {
        buf.write(m.group(0)!.toUpperCase());
      }
      if (buf.length >= 2) break;
    }
    return buf.isNotEmpty ? buf.toString() : 'LK';
  }
}

/// Renders a standalone, zero-dependency, print-ready HTML/PDF commercial audit report.
class CommercialAuditReportBuilder {
  static String _esc(String raw) => const HtmlEscape().convert(raw);

  static String _truncate(String raw, int maxLen) {
    final normalized = raw.replaceAll(RegExp(r'\s+'), ' ').trim();
    if (normalized.length <= maxLen) return normalized;
    if (maxLen <= 1) return normalized.substring(0, maxLen);
    return '${normalized.substring(0, maxLen - 1)}…';
  }

  static int? _safeInt(Object? raw) {
    if (raw is int) return raw;
    if (raw is num && raw.isFinite) return raw.toInt();
    if (raw is String) return int.tryParse(raw.trim());
    return null;
  }

  static final RegExp _reportSafeModeNamePattern = RegExp(
    r'\b(epos|pos|pos\s*terminal|card[\s-]*reader|card\s*terminal|payment\s*terminal|pin\s*pad|pinpad|printer|print\s*server|laserjet|officejet|deskjet|envy|photosmart|smart\s*tank|pagewide|designjet|neverstop|ecotank|pixma|imageclass|workforce|receipt|thermal|safe\s*lock|hp[0-9a-f]{6}(?:[0-9a-f]{6})?|npi[0-9a-f]{6}|brw[0-9a-f]{12}|brn[0-9a-f]{12}|tm-[a-z0-9]+|tsp\d+|mfc-[a-z0-9]+|dcp-[a-z0-9]+|hl-[a-z0-9]+)\b',
    caseSensitive: false,
  );

  static Set<int> _parseHostPorts(Object? portsRaw) {
    final ports = <int>{};
    if (portsRaw is! List) return ports;
    for (final p in portsRaw) {
      final int? port = p is Map ? _safeInt(p['port']) : _safeInt(p);
      if (port != null && port >= 1 && port <= 65535) {
        ports.add(port);
      }
    }
    return ports;
  }

  /// Classifies whether a persisted/CLI audit host is a Hardware Safe-Mode printer or POS appliance.
  static bool isSafeModePrinterOrPosHost(Map<String, dynamic> host) {
    final vendor = (host['vendor'] ?? '').toString().toLowerCase();
    final combined = [
      host['hostname'] ?? '',
      host['upnpFriendlyName'] ?? '',
      host['upnpModelName'] ?? '',
      host['displayName'] ?? '',
      host['category'] ?? '',
      host['vendor'] ?? '',
    ].join(' ').toLowerCase();
    final sensitiveKind = (host['sensitiveHardwareKind'] ?? '').toString().toLowerCase();
    final ports = _parseHostPorts(host['openPorts']);

    final hasDedicatedRawPrintPort =
        ports.any((p) => p == 515 || (p >= 9100 && p <= 9102));
    final hasIppPort = ports.contains(631);
    final hasExplicitNameMatch = _reportSafeModeNamePattern.hasMatch(combined);
    final hasDedicatedVendor = SafeModeCatalog.matchesDedicatedVendor(vendor);
    final isHpOrPrinterVendor =
        hasDedicatedVendor ||
        RegExp(r'\b(hp|hewlett[\s-]?packard)\b', caseSensitive: false).hasMatch(vendor);

    // Guard Apple hosts exposing macOS CUPS sharing (TCP/631) from being flagged
    // as standalone printers unless raw printer ports or explicit printer names match.
    if (vendor.contains('apple') &&
        sensitiveKind != 'payment_terminal' &&
        sensitiveKind != 'operator_protected' &&
        !hasDedicatedRawPrintPort &&
        !hasExplicitNameMatch) {
      return false;
    }

    if (host['isSensitiveHardware'] == true || sensitiveKind.isNotEmpty) {
      return true;
    }
    if (hasDedicatedVendor ||
        hasDedicatedRawPrintPort ||
        (hasIppPort && isHpOrPrinterVendor) ||
        hasExplicitNameMatch) {
      return true;
    }
    return false;
  }

  static bool _isValidHardwareMac(String raw) {
    final trimmed = raw.trim();
    final head = trimmed.contains(' (via ') ? trimmed.split(' (via ').first.trim() : trimmed;
    final n = Ipv4.normalizeMac(head);
    return n.isNotEmpty && n != '00:00:00:00:00:00' && n != 'FF:FF:FF:FF:FF:FF';
  }

  /// Returns true when a host row carries a valid Layer-2 MAC address (direct or unmasked).
  static bool isL2IdentifiedHost(Map<String, dynamic> host) {
    final mac = (host['mac'] ?? '').toString().trim();
    final realMac = (host['realHardwareMac'] ?? '').toString().trim();
    return _isValidHardwareMac(mac) || _isValidHardwareMac(realMac);
  }

  /// Returns true when a host row answered an active probe (measured RTT > 0 or open safe TCP port).
  static bool isActivelyResponsiveHost(Map<String, dynamic> host) {
    final rtt = host['latencyMs'];
    if (rtt is num && rtt > 0) return true;
    return _parseHostPorts(host['openPorts']).isNotEmpty;
  }

  /// Returns true when a host has L2 identification or active probe response (vs. passive/DNS-only).
  static bool isVerifiedL2L3Host(Map<String, dynamic> host) {
    return isL2IdentifiedHost(host) ||
        isActivelyResponsiveHost(host) ||
        _isDesktopBridgeHost(host) ||
        host['isGateway'] == true;
  }

  /// Categorizes each host into an evidence tier instead of conflating MAC and RTT proof.
  static String resolveHostEvidenceTier(Map<String, dynamic> host) {
    final l2 = isL2IdentifiedHost(host);
    final active = isActivelyResponsiveHost(host);
    if (l2 && active) return 'L2 + Active';
    if (l2) return 'L2 Identified';
    if (active) return 'Actively Responsive';
    if (_isDesktopBridgeHost(host)) return 'Bridge Host';
    if (host['isGateway'] == true) return 'Gateway Observed';
    return 'Passive / DNS Observed';
  }

  static String _formatMacSourceLabel(String rawSource) {
    switch (rawSource.trim()) {
      case 'ARP_bridge':
        return 'Bridge ARP';
      case 'ARP_kernel':
        return 'Kernel ARP';
      case '80211_Radiotap':
        return '802.11 Radiotap';
      case 'Gateway_Guest_Table':
        return 'Gateway Table';
      case 'NetBIOS_NBSTAT':
        return 'NetBIOS NBSTAT';
      case 'UPnP_UUID':
        return 'UPnP UUID';
      case 'mDNS_TXT':
        return 'mDNS TXT';
      case 'Cached_Snapshot':
        return 'Cached Snapshot';
      case 'Unresolved_Standalone':
      case '':
        return '';
      default:
        return rawSource.trim();
    }
  }

  /// Resolves the actual discovery mechanism for a host row without falsely labeling
  /// `latencyMs == 0` ARP or DNS PTR hosts as `'Passive Multicast'`.
  static String resolveHostDiscoveryMethod(Map<String, dynamic> host) {
    final explicit = (host['discoveryMethod'] ?? '').toString().trim();
    if (explicit.isNotEmpty) return explicit;
    if (_isDesktopBridgeHost(host)) return 'Bridge Host';
    final hasRtt = host['latencyMs'] is num && (host['latencyMs'] as num) > 0;
    final hasL2 = isL2IdentifiedHost(host);
    if (hasRtt) {
      return hasL2 ? 'Active Probe + L2 ARP' : 'Active L3/L4 Probe';
    }
    if (_parseHostPorts(host['openPorts']).isNotEmpty) {
      return hasL2 ? 'Active TCP Probe + L2' : 'Active TCP Probe';
    }
    if (hasL2) {
      final src = _formatMacSourceLabel((host['macSource'] ?? '').toString());
      return src.isNotEmpty ? 'L2 Discovery ($src)' : 'L2 ARP / Bridge';
    }
    if ((host['hostname'] ?? '').toString().trim().isNotEmpty) {
      return 'Gateway DNS PTR / Hostname';
    }
    if ((host['upnpFriendlyName'] ?? '').toString().trim().isNotEmpty ||
        (host['upnpModelName'] ?? '').toString().trim().isNotEmpty) {
      return 'mDNS / SSDP Multicast';
    }
    return 'Passive Observation';
  }

  static List<String> _resolveSubnetDiscoveryMethods(SubnetAuditSnapshot s) {
    if (s.discoveryMethods.isNotEmpty) return s.discoveryMethods;
    final planes = <String>{};
    for (final h in s.hosts) {
      final macSrc = (h['macSource'] ?? '').toString().trim();
      if (macSrc == 'ARP_bridge') {
        planes.add('Bridge L2 ARP');
      } else if (macSrc == 'ARP_kernel') {
        planes.add('Kernel L2 ARP');
      } else if (isL2IdentifiedHost(h)) {
        planes.add('L2 ARP / MAC Discovery');
      }
      if (isActivelyResponsiveHost(h)) {
        planes.add('Safe TCP/ICMP Probe');
      }
      if (!isL2IdentifiedHost(h) && (h['hostname'] ?? '').toString().trim().isNotEmpty) {
        planes.add('Gateway DNS PTR');
      }
      if ((h['upnpFriendlyName'] ?? '').toString().trim().isNotEmpty) {
        planes.add('mDNS/SSDP');
      }
      final v6 = h['ipv6Addresses'];
      if (v6 is List && v6.isNotEmpty) {
        planes.add('IPv6 NDP');
      }
    }
    return planes.toList();
  }

  static String _formatScanDuration(int ms) {
    if (ms <= 0) return '';
    if (ms < 1000) return '$ms ms';
    return '${(ms / 1000.0).toStringAsFixed(1)} s';
  }

  static String _formatUtcTimestamp(DateTime dt) {
    final u = dt.toUtc();
    String p2(int v) => v.toString().padLeft(2, '0');
    return '${u.year}-${p2(u.month)}-${p2(u.day)} ${p2(u.hour)}:${p2(u.minute)}:${p2(u.second)} UTC';
  }

  /// Computes deterministic multi-subnet & walk-test KPI counts shared across
  /// the HTML5 report generator and read-only CLI/MCP audit summaries.
  static Map<String, dynamic> summarizeAudit(
    List<SubnetAuditSnapshot> subnets, {
    List<Map<String, dynamic>> walkTestWaypoints = const <Map<String, dynamic>>[],
  }) {
    int totalHosts = 0;
    int verifiedHostCount = 0;
    int l2IdentifiedCount = 0;
    int activelyResponsiveCount = 0;
    int passiveObservationCount = 0;
    int extenderCount = 0;
    int safeModeHostCount = 0;
    int isolatedSubnetCount = 0;
    int dualStackIpv6HostCount = 0;
    int walkPassedCount = 0;

    for (final w in walkTestWaypoints) {
      final v = _resolveWalkVerdict(w).toUpperCase();
      if (v.startsWith('PASS') || v.startsWith('GOOD')) {
        walkPassedCount++;
      }
    }

    for (final s in subnets) {
      totalHosts += s.hosts.length;
      if (s.clientIsolationDetected ||
          s.hosts.any((h) =>
              (h['linkType'] ?? '').toString().toLowerCase().contains('guest') ||
              (h['upnpFriendlyName'] ?? '').toString().toLowerCase().contains('guest vlan') ||
              (h['upnpFriendlyName'] ?? '').toString().toLowerCase().contains('guest subnet'))) {
        isolatedSubnetCount++;
      }
      for (final h in s.hosts) {
        if (isL2IdentifiedHost(h)) l2IdentifiedCount++;
        if (isActivelyResponsiveHost(h)) activelyResponsiveCount++;
        if (isVerifiedL2L3Host(h)) {
          verifiedHostCount++;
        } else {
          passiveObservationCount++;
        }
        final combined = [
          h['hostname'] ?? '',
          h['upnpFriendlyName'] ?? '',
          h['upnpModelName'] ?? '',
          h['displayName'] ?? '',
          h['category'] ?? '',
          h['vendor'] ?? '',
        ].join(' ').toLowerCase();
        final l2Count = _safeInt(h['l2ClientCount']) ?? 0;
        final isGatewayHost = (h['ip'] ?? '').toString().trim() == s.gatewayIp.trim();
        if (!isGatewayHost &&
            !isSafeModePrinterOrPosHost(h) &&
            (l2Count > 0 ||
                h['isExtender'] == true ||
                _isDesktopBridgeHost(h) ||
                combined.contains('extender') ||
                combined.contains('repeater'))) {
          extenderCount++;
        }
        if (isSafeModePrinterOrPosHost(h)) {
          safeModeHostCount++;
        }
        final v6 = h['ipv6Addresses'];
        if (v6 is List && v6.isNotEmpty) {
          dualStackIpv6HostCount++;
        }
      }
    }

    return <String, dynamic>{
      'subnetCount': subnets.length,
      'hostCount': totalHosts,
      'verifiedHostCount': verifiedHostCount,
      'l2IdentifiedCount': l2IdentifiedCount,
      'activelyResponsiveCount': activelyResponsiveCount,
      'passiveObservationCount': passiveObservationCount,
      'extenderCount': extenderCount,
      'safeModeHostCount': safeModeHostCount,
      'isolatedSubnetCount': isolatedSubnetCount,
      'dualStackIpv6HostCount': dualStackIpv6HostCount,
      'walkTestZoneCount': walkTestWaypoints.length,
      'walkTestPassCount': walkPassedCount,
    };
  }

  static String _formatBandLabel(int freqMhz, int linkMbps) {
    final parts = <String>[];
    if (freqMhz > 0) {
      if (freqMhz >= 5925) {
        parts.add('6 GHz ($freqMhz MHz)');
      } else if (freqMhz >= 4900) {
        parts.add('5 GHz ($freqMhz MHz)');
      } else {
        parts.add('2.4 GHz ($freqMhz MHz)');
      }
    }
    if (linkMbps > 0) {
      parts.add('$linkMbps Mbps');
    }
    return parts.isEmpty ? 'Auto' : parts.join(' • ');
  }

  static String _resolveWalkVerdict(Map<String, dynamic> wp) {
    final raw = (wp['verdict'] ?? '').toString().trim();
    if (raw.isNotEmpty) return raw;
    final rssi = _safeInt(wp['rssiDbm']) ?? 0;
    if (rssi >= 0) return 'UNKNOWN (RSSI not measured)';
    if (rssi >= -60) return 'PASS (Optimal Coverage)';
    if (rssi >= -70) return 'GOOD (Reliable Coverage)';
    if (rssi >= -78) return 'MARGINAL (Consider Extender / Mesh)';
    return 'FAIL (Dead Spot — Add AP)';
  }

  static String _severityBadgeClass(String severity) {
    final s = severity.trim().toUpperCase();
    if (s == 'CRITICAL' || s == 'HIGH' || s == 'ERROR' || s == 'FAIL') {
      return 'badge badge-red';
    }
    if (s == 'MEDIUM' || s == 'MED' || s == 'WARN' || s == 'WARNING' || s == 'MARGINAL') {
      return 'badge badge-amber';
    }
    return 'badge';
  }

  static String _lastOctet(String ip) {
    final parts = ip.trim().split('.');
    return parts.length == 4 ? parts[3] : '';
  }

  static String _combinedHostMetadata(Map<String, dynamic> h) {
    return [
      h['hostname'] ?? '',
      h['upnpFriendlyName'] ?? '',
      h['upnpModelName'] ?? '',
      h['displayName'] ?? '',
      h['linkType'] ?? '',
    ].join(' ').toLowerCase();
  }

  static bool _isDesktopBridgeHost(Map<String, dynamic> h) {
    if (h['isBridgeHost'] == true || h['isBridge'] == true) return true;
    if (_parseHostPorts(h['openPorts']).contains(8787)) return true;
    final combined = _combinedHostMetadata(h);
    return combined.contains('desktop bridge') ||
        combined.contains('l2 bridge') ||
        combined.contains(':8787');
  }

  static String _tier1RoleSubtitle(Map<String, dynamic> h) {
    if (_isDesktopBridgeHost(h)) return 'Desktop Bridge';
    final combined = _combinedHostMetadata(h);
    final isAp =
        combined.contains('u6-') ||
        combined.contains('ap-') ||
        combined.contains('access point');
    if (isAp &&
        h['isExtender'] != true &&
        !combined.contains('extender') &&
        !combined.contains('repeater')) {
      return 'Access Point';
    }
    return 'Extender / Mesh';
  }

  static bool _isTier1InfraNode(
    Map<String, dynamic> h,
    String gatewayIp,
    Set<String> referencedParents,
  ) {
    final ip = (h['ip'] ?? '').toString().trim();
    if (ip.isEmpty || ip == gatewayIp) return false;
    if (isSafeModePrinterOrPosHost(h)) return false;
    if (_isDesktopBridgeHost(h)) return true;
    final category = (h['category'] ?? '').toString().trim();
    if (category == 'meshOrExtender') return true;
    if (h['isExtender'] == true) return true;
    if ((_safeInt(h['l2ClientCount']) ?? 0) > 0) return true;
    if (referencedParents.contains(ip)) return true;
    final combined = _combinedHostMetadata(h);
    return combined.contains('extender') ||
        combined.contains('repeater') ||
        combined.contains('mesh') ||
        combined.contains('u6-') ||
        combined.contains('ap-') ||
        combined.contains('access point');
  }

  static String _pickHostShortTitle(Map<String, dynamic> h) {
    for (final raw in [
      h['displayName'],
      h['upnpFriendlyName'],
      h['hostname'],
      h['vendor'],
      h['ip'],
    ]) {
      final s = (raw ?? '').toString().trim();
      if (s.isNotEmpty) return s;
    }
    return 'Host';
  }

  static final RegExp _viaOctetPattern = RegExp(
    r'via\b[^.\d]*\.(\d{1,3})\b',
    caseSensitive: false,
  );

  static String _renderTopologyDiagramSvg({
    required List<SubnetAuditSnapshot> subnets,
    required List<Map<String, dynamic>> securityFindings,
  }) {
    final highRiskIps = <String>{};
    final mediumRiskIps = <String>{};
    for (final f in securityFindings) {
      final sev = (f['severity'] ?? '').toString().trim().toUpperCase();
      final target = (f['targetIp'] ?? '').toString().trim();
      if (target.isEmpty) continue;
      for (final match in RegExp(r'\b\d{1,3}(?:\.\d{1,3}){3}\b').allMatches(target)) {
        final ip = match.group(0)!;
        if (sev == 'CRITICAL' || sev == 'HIGH' || sev == 'ERROR' || sev == 'FAIL') {
          highRiskIps.add(ip);
        } else if (sev == 'MEDIUM' || sev == 'MED' || sev == 'WARN' || sev == 'WARNING') {
          mediumRiskIps.add(ip);
        }
      }
    }

    const int svgWidth = 960;
    const int boxX = 28;
    const int boxW = 916;
    const int boxCenterX = boxX + boxW ~/ 2; // 486
    const int wanW = 224;
    const int wanH = 32;
    const int wanX = boxCenterX - wanW ~/ 2;
    const int wanY = 12;
    const int wanBottomY = wanY + wanH; // 44

    const int gwW = 264;
    const int gwH = 42;
    const int t1W = 206;
    const int t1H = 44;
    const int t1Gap = 14;
    const int t2W = 210;
    const int t2H = 46;
    const int t2GapX = 12;
    const int t2GapY = 12;
    const int maxTier2PerSubnet = 16;

    final svgBody = StringBuffer();
    int curY = 58;

    for (int sIdx = 0; sIdx < subnets.length; sIdx++) {
      final s = subnets[sIdx];
      final hosts = s.hosts;
      final gwHost = hosts.firstWhere(
        (h) => (h['ip'] ?? '').toString().trim() == s.gatewayIp.trim(),
        orElse: () => <String, dynamic>{},
      );

      final referencedParents = <String>{};
      for (final h in hosts) {
        final p = (h['parentNodeIp'] ?? h['upstreamIp'] ?? '').toString().trim();
        if (p.isNotEmpty && p != s.gatewayIp.trim()) {
          referencedParents.add(p);
        }
      }

      final tier1 = <Map<String, dynamic>>[];
      final tier1Ips = <String>{};
      final tier1OctetToIp = <String, String>{};
      for (final h in hosts) {
        if (_isTier1InfraNode(h, s.gatewayIp.trim(), referencedParents)) {
          final ip = (h['ip'] ?? '').toString().trim();
          if (tier1Ips.contains(ip)) continue;
          tier1.add(h);
          tier1Ips.add(ip);
          final oct = _lastOctet(ip);
          if (oct.isNotEmpty && !tier1OctetToIp.containsKey(oct)) {
            tier1OctetToIp[oct] = ip;
          }
        }
      }

      String? resolveTier1ParentIp(Map<String, dynamic> h) {
        final direct = (h['parentNodeIp'] ?? h['upstreamIp'] ?? '').toString().trim();
        if (direct.isNotEmpty && tier1Ips.contains(direct)) return direct;
        final text = '${h['displayName'] ?? ''} ${h['linkType'] ?? ''}';
        final m = _viaOctetPattern.firstMatch(text);
        if (m != null) {
          final candidate = tier1OctetToIp[m.group(1)!];
          if (candidate != null) return candidate;
        }
        return null;
      }

      final tier2All = <Map<String, dynamic>>[];
      for (final h in hosts) {
        final ip = (h['ip'] ?? '').toString().trim();
        if (ip == s.gatewayIp.trim() || tier1Ips.contains(ip)) continue;
        tier2All.add(h);
      }

      tier2All.sort((a, b) {
        int score(Map<String, dynamic> h) {
          final ip = (h['ip'] ?? '').toString().trim();
          var pts = 0;
          if (highRiskIps.contains(ip)) pts += 100;
          if (resolveTier1ParentIp(h) != null) pts += 60;
          if (isSafeModePrinterOrPosHost(h)) pts += 40;
          if (mediumRiskIps.contains(ip)) pts += 20;
          return pts;
        }
        return score(b).compareTo(score(a));
      });

      final visibleTier2 = tier2All.take(maxTier2PerSubnet).toList();
      final overflowCount = tier2All.length - visibleTier2.length;

      final t1Rows = tier1.isEmpty ? 0 : ((tier1.length + 3) ~/ 4);
      final t2Rows = visibleTier2.isEmpty ? 0 : ((visibleTier2.length + 3) ~/ 4);

      int boxInnerH = 40 + gwH; // header + gateway
      if (t1Rows > 0) {
        boxInnerH += 22 + t1Rows * t1H + (t1Rows - 1) * 10;
      }
      if (t2Rows > 0) {
        boxInnerH += 24 + t2Rows * t2H + (t2Rows - 1) * t2GapY;
      }
      if (overflowCount > 0) {
        boxInnerH += 26;
      }
      boxInnerH += 14;

      final subL2 = hosts.where(isL2IdentifiedHost).length;
      final subActive = hosts.where(isActivelyResponsiveHost).length;
      final subVerified = hosts.where(isVerifiedL2L3Host).length;
      final subPassive = hosts.length - subVerified;

      final boxTop = curY;
      final isIsolated = s.clientIsolationDetected ||
          hosts.any((h) =>
              (h['linkType'] ?? '').toString().toLowerCase().contains('guest') ||
              (h['upnpFriendlyName'] ?? '').toString().toLowerCase().contains('guest vlan') ||
              (h['upnpFriendlyName'] ?? '').toString().toLowerCase().contains('guest subnet'));
      final subnetBoxClass = isIsolated ? 'topo-subnet-box topo-subnet-isolated' : 'topo-subnet-box';
      final headerTitle =
          'Subnet ${s.subnetCidr}${s.ssid.isNotEmpty ? ' • ${s.ssid}' : ''}';
      final countLabel = subPassive > 0
          ? '$subVerified VERIFIED ($subL2 L2/$subActive ACT) • $subPassive PASSIVE/DNS'
          : '$subVerified VERIFIED ($subL2 L2 / $subActive ACTIVE)';
      final headerStatus = isIsolated ? 'ISOLATED GUEST SUBNET • $countLabel' : countLabel;

      svgBody.writeln(
        '    <rect class="$subnetBoxClass" x="$boxX" y="$boxTop" width="$boxW" height="$boxInnerH" rx="10"/>',
      );
      svgBody.writeln(
        '    <text class="topo-subnet-label" x="${boxX + 14}" y="${boxTop + 22}">${_esc(_truncate(headerTitle, 46))}</text>',
      );
      svgBody.writeln(
        '    <text class="topo-subnet-meta" x="${boxX + boxW - 14}" y="${boxTop + 22}" text-anchor="end">${_esc(headerStatus)}</text>',
      );

      final gwX = boxCenterX - gwW ~/ 2;
      final gwY = boxTop + 36;
      final gwBottomY = gwY + gwH;

      // WAN / Inter-subnet trunk line without crossing inside earlier subnet boxes
      if (sIdx == 0) {
        svgBody.writeln(
          '    <path class="topo-edge-wan" d="M $boxCenterX $wanBottomY V $gwY" fill="none"/>',
        );
      } else {
        final railY = boxTop - 8;
        svgBody.writeln(
          '    <path class="topo-edge-wan" d="M $boxCenterX ${wanBottomY + 6} H 14 V $railY H $boxCenterX V $gwY" fill="none"/>',
        );
      }

      // Tier 1 coordinates
      final tier1Centers = <String, ({int cx, int topY, int bottomY, int idx})>{};
      int layoutY = gwBottomY;
      if (tier1.isNotEmpty) {
        layoutY += 22;
        for (int row = 0; row < t1Rows; row++) {
          final start = row * 4;
          final end = (start + 4 > tier1.length) ? tier1.length : start + 4;
          final count = end - start;
          final rowW = count * t1W + (count - 1) * t1Gap;
          final startX = boxCenterX - rowW ~/ 2;
          final nodeY = layoutY + row * (t1H + 10);
          for (int i = 0; i < count; i++) {
            final h = tier1[start + i];
            final ip = (h['ip'] ?? '').toString().trim();
            final nodeX = startX + i * (t1W + t1Gap);
            final cx = nodeX + t1W ~/ 2;
            tier1Centers[ip] = (cx: cx, topY: nodeY, bottomY: nodeY + t1H, idx: start + i);
            final midY = gwBottomY + 10;
            final upSrc = (h['upstreamSource'] ?? '').toString().trim().toLowerCase();
            final hasObservedGwL2 = upSrc.contains('extender') || upSrc.contains('attach_dev');
            final gwTier1EdgeClass = hasObservedGwL2 ? 'topo-edge-ext' : 'topo-edge';
            svgBody.writeln(
              '    <path class="$gwTier1EdgeClass" d="M $boxCenterX $gwBottomY V $midY H $cx V $nodeY" fill="none"/>',
            );
          }
        }
        layoutY += t1Rows * t1H + (t1Rows - 1) * 10;
      }

      // Tier 2 grid + parent edges (drawn before Tier 2 boxes so connectors sit cleanly behind cards)
      if (visibleTier2.isNotEmpty) {
        layoutY += 24;
        const int gridW = 4 * t2W + 3 * t2GapX;
        const int gridStartX = boxCenterX - gridW ~/ 2;
        final t2Positions = <({Map<String, dynamic> host, int x, int y, int cx})>[];

        for (int i = 0; i < visibleTier2.length; i++) {
          final col = i % 4;
          final row = i ~/ 4;
          final nodeX = gridStartX + col * (t2W + t2GapX);
          final nodeY = layoutY + row * (t2H + t2GapY);
          final cx = nodeX + t2W ~/ 2;
          final h = visibleTier2[i];
          t2Positions.add((host: h, x: nodeX, y: nodeY, cx: cx));

          final pIp = resolveTier1ParentIp(h);
          final pGeom = pIp != null ? tier1Centers[pIp] : null;
          if (pGeom != null) {
            final busY = layoutY - 12 + (pGeom.idx % 3) * 3;
            svgBody.writeln(
              '    <path class="topo-edge-ext" d="M ${pGeom.cx} ${pGeom.bottomY} V $busY H $cx V $nodeY" fill="none"/>',
            );
          } else {
            final busY = (tier1.isEmpty ? gwBottomY + 11 : layoutY - 14);
            svgBody.writeln(
              '    <path class="topo-edge" d="M $boxCenterX $gwBottomY V $busY H $cx V $nodeY" fill="none"/>',
            );
          }
        }

        for (final pos in t2Positions) {
          final h = pos.host;
          final ip = (h['ip'] ?? '').toString().trim();
          final isSafe = isSafeModePrinterOrPosHost(h);
          final isHigh = highRiskIps.contains(ip);
          final isMed = mediumRiskIps.contains(ip);
          final nodeCls = isHigh
              ? 'topo-node-risk'
              : (isSafe
                  ? 'topo-node-safe'
                  : (isMed ? 'topo-node-warn' : 'topo-node-host'));
          final tag = isHigh
              ? 'HIGH RISK'
              : (isSafe ? 'SAFE LOCK' : (isMed ? 'MEDIUM' : ''));
          final title = _pickHostShortTitle(h);
          final vendor = (h['vendor'] ?? '').toString().trim();
          final sub = vendor.isNotEmpty && vendor != 'Unknown OUI' ? '$ip • $vendor' : ip;

          svgBody.writeln(
            '    <rect class="$nodeCls" x="${pos.x}" y="${pos.y}" width="$t2W" height="$t2H" rx="7"/>',
          );
          if (tag.isNotEmpty) {
            final pillCls = isHigh
                ? 'topo-pill topo-pill-risk'
                : (isSafe ? 'topo-pill topo-pill-safe' : 'topo-pill topo-pill-warn');
            svgBody.writeln(
              '    <text class="$pillCls" x="${pos.x + t2W - 8}" y="${pos.y + 15}" text-anchor="end">${_esc(tag)}</text>',
            );
            svgBody.writeln(
              '    <text class="topo-title" x="${pos.x + 8}" y="${pos.y + 18}">${_esc(_truncate(title, 18))}</text>',
            );
          } else {
            svgBody.writeln(
              '    <text class="topo-title" x="${pos.x + 8}" y="${pos.y + 18}">${_esc(_truncate(title, 26))}</text>',
            );
          }
          svgBody.writeln(
            '    <text class="topo-sub" x="${pos.x + 8}" y="${pos.y + 34}">${_esc(_truncate(sub, 28))}</text>',
          );
        }

        layoutY += t2Rows * t2H + (t2Rows - 1) * t2GapY;
      }

      if (overflowCount > 0) {
        layoutY += 16;
        svgBody.writeln(
          '    <text class="topo-overflow" x="$boxCenterX" y="$layoutY" text-anchor="middle">+ $overflowCount additional endpoints listed in inventory table below</text>',
        );
      }

      // Draw Tier 1 cards cleanly above edge lines
      for (final h in tier1) {
        final ip = (h['ip'] ?? '').toString().trim();
        final geom = tier1Centers[ip]!;
        final nodeX = geom.cx - t1W ~/ 2;
        final title = _pickHostShortTitle(h);
        final sub = '$ip • ${_tier1RoleSubtitle(h)}';
        svgBody.writeln(
          '    <rect class="topo-node-ext" x="$nodeX" y="${geom.topY}" width="$t1W" height="$t1H" rx="7"/>',
        );
        svgBody.writeln(
          '    <text class="topo-title" x="${nodeX + 8}" y="${geom.topY + 18}">${_esc(_truncate(title, 25))}</text>',
        );
        svgBody.writeln(
          '    <text class="topo-sub" x="${nodeX + 8}" y="${geom.topY + 33}">${_esc(_truncate(sub, 32))}</text>',
        );
      }

      // Draw Tier 0 Gateway card last so edge junction sits behind it cleanly
      final gwTitle = gwHost.isNotEmpty
          ? _pickHostShortTitle(gwHost)
          : (s.gatewayIp.isNotEmpty ? 'Gateway ${s.gatewayIp}' : 'Subnet Gateway');
      final gwVendor = (gwHost['vendor'] ?? '').toString().trim();
      final gwSub = gwVendor.isNotEmpty
          ? '${s.gatewayIp} • $gwVendor'
          : 'Gateway Root • ${s.gatewayIp}';
      svgBody.writeln(
        '    <rect class="topo-node-gw" x="$gwX" y="$gwY" width="$gwW" height="$gwH" rx="8"/>',
      );
      svgBody.writeln(
        '    <text class="topo-pill topo-pill-gw" x="${gwX + gwW - 10}" y="${gwY + 15}" text-anchor="end">GATEWAY</text>',
      );
      svgBody.writeln(
        '    <text class="topo-title" x="${gwX + 10}" y="${gwY + 17}">${_esc(_truncate(gwTitle, 24))}</text>',
      );
      svgBody.writeln(
        '    <text class="topo-sub" x="${gwX + 10}" y="${gwY + 32}">${_esc(_truncate(gwSub, 34))}</text>',
      );

      curY = boxTop + boxInnerH + 16;
    }

    final totalHeight = curY - 4;
    return '''
    <div class="section topo-section">
      <div class="section-title">
        <span>2D Discovered &amp; Inferred Network Topology</span>
        <span class="badge">Observed L2 + Inferred L3 • ${subnets.length} Subnet${subnets.length == 1 ? '' : 's'}</span>
      </div>
      <div class="topo-wrap">
        <svg class="topo-svg" viewBox="0 0 $svgWidth $totalHeight" role="img" aria-label="2D Discovered &amp; Inferred Network Topology">
          <rect class="topo-node-wan" x="$wanX" y="$wanY" width="$wanW" height="$wanH" rx="16"/>
          <text class="topo-wan-text" x="$boxCenterX" y="${wanY + 20}" text-anchor="middle">WAN / ISP UPLINK</text>
${svgBody.toString().trimRight()}
        </svg>
      </div>
      <div class="topo-legend">
        <span><i class="topo-dot topo-dot-gw"></i>Gateway Router</span>
        <span><i class="topo-dot topo-dot-ext"></i>Extender / AP / Bridge</span>
        <span><i class="topo-dot topo-dot-safe"></i>Safe-Mode Printer / POS</span>
        <span><i class="topo-dot topo-dot-risk"></i>High-Risk Finding</span>
        <span><i class="topo-dot topo-dot-host"></i>Endpoint Host</span>
        <span><i class="topo-line topo-line-observed"></i>Observed L2 Parent Link (Proxy-MAC / Extender)</span>
        <span><i class="topo-line topo-line-inferred"></i>Inferred L3 Gateway Link</span>
      </div>
      <div class="topo-note">
        <strong>Topology Confidence Note:</strong> Solid teal links indicate observed Layer-2 parent evidence (extender proxy-MAC unmasking or gateway/extender association tables). Dashed slate links indicate inferred Layer-3 subnet connectivity via the default gateway. Physical Ethernet switch-port forwarding paths remain unverified without managed switch SNMP/LLDP access.
      </div>
    </div>''';
  }

  static String renderHtmlReport({
    required String venueTitle,
    required String platformLabel,
    required List<SubnetAuditSnapshot> subnets,
    List<Map<String, dynamic>> wifiNetworks = const [],
    List<Map<String, dynamic>> securityFindings = const [],
    List<Map<String, dynamic>> walkTestWaypoints = const [],
    FloorplanSurveyData? floorplan,
    CommercialReportBranding? branding,
    DateTime? generatedAt,
    bool includeTopologyDiagram = true,
    bool includeFloorplanHeatmap = true,
  }) {
    final ts = (generatedAt ?? DateTime.now().toUtc()).toIso8601String();
    final isWhiteLabel = branding != null &&
        branding.whiteLabelEnabled &&
        branding.companyName.trim().isNotEmpty;
    final wlCompany = isWhiteLabel ? branding.companyName.trim() : '';
    final wlTech = isWhiteLabel ? branding.technicianName.trim() : '';
    final wlContact = isWhiteLabel ? branding.contactDetails.trim() : '';
    final wlLicenceId = isWhiteLabel ? branding.licenceId.trim() : '';
    final wlLogo = isWhiteLabel ? branding.safeLogoDataUri : '';

    final summary = summarizeAudit(subnets, walkTestWaypoints: walkTestWaypoints);
    final totalHosts = summary['hostCount'] as int;
    final verifiedHostCount = summary['verifiedHostCount'] as int;
    final l2IdentifiedCount = summary['l2IdentifiedCount'] as int;
    final activelyResponsiveCount = summary['activelyResponsiveCount'] as int;
    final passiveObservationCount = summary['passiveObservationCount'] as int;
    final extenderCount = summary['extenderCount'] as int;
    final eposAndPosCount = summary['safeModeHostCount'] as int;
    final isolatedSubnets = summary['isolatedSubnetCount'] as int;
    final walkPassedCount = summary['walkTestPassCount'] as int;

    final docTitle = isWhiteLabel
        ? '${_esc(wlCompany)} Network & Wi-Fi Handover Report — ${_esc(venueTitle)}'
        : 'LanKinetix Commercial Network Audit — ${_esc(venueTitle)}';
    final headerBrandTag = isWhiteLabel
        ? '${_esc(wlCompany.toUpperCase())} // CLIENT NETWORK & WI-FI HANDOVER REPORT'
        : 'ASAI // AFFINITY SMART AI • LANKINETIX COMMERCIAL AUDIT';

    final signOffSpans = <String>[
      if (isWhiteLabel) '<span>Prepared by: <strong>${_esc(wlCompany)}</strong></span>',
      if (isWhiteLabel && wlTech.isNotEmpty)
        '<span>Lead Field Engineer: <strong>${_esc(wlTech)}</strong></span>',
      if (isWhiteLabel && wlContact.isNotEmpty) '<span>Contact: ${_esc(wlContact)}</span>',
      if (isWhiteLabel && wlLicenceId.isNotEmpty)
        '<span>Verified Commercial Licence: <code>${_esc(wlLicenceId)}</code></span>',
    ];

    final footerLeft = isWhiteLabel
        ? '${_esc(wlCompany)}${wlTech.isNotEmpty ? ' • Surveyed by ${_esc(wlTech)}' : ''} • Powered by LanKinetix Local-First RF &amp; LAN Engine${wlLicenceId.isNotEmpty ? ' (Licence ${_esc(wlLicenceId)})' : ''}'
        : 'LanKinetix Network Intelligence Suite • Developed by Patrick Matthews | ASAI (Affinity Smart AI)';
    final footerRight = isWhiteLabel && wlContact.isNotEmpty ? _esc(wlContact) : 'lankinetix.com';

    final sb = StringBuffer();
    sb.writeln('''<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'sha256-9RceoiyiqChVyRw7K+yG0Zi9oXj9mf47gv8Tw7S+Cko='; object-src 'none'; base-uri 'none'; form-action 'none';">
  <title>$docTitle</title>
  <style>
    :root {
      --bg: #080d14;
      --card: #0f1722;
      --border: #1e2d42;
      --mint: #00e5a3;
      --cyan: #00c8ff;
      --amber: #ffb020;
      --red: #ff5c5c;
      --text: #edf2f7;
      --muted: #8fa3bf;
    }
    * { box-sizing: border-box; }
    html, body { overflow-x: clip; }
    body {
      margin: 0;
      padding: 32px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    .container { max-width: 1180px; margin: 0 auto; }
    .header {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      border-bottom: 2px solid var(--mint);
      padding-bottom: 20px;
      margin-bottom: 24px;
    }
    .header-brand-row {
      display: flex;
      align-items: flex-start;
      gap: 14px;
    }
    .wl-logo {
      width: 48px;
      height: 48px;
      border-radius: 10px;
      object-fit: contain;
      border: 1px solid var(--border);
      background: var(--card);
      flex-shrink: 0;
    }
    .wl-monogram {
      width: 48px;
      height: 48px;
      border-radius: 10px;
      background: rgba(0, 229, 163, 0.14);
      border: 1px solid rgba(0, 229, 163, 0.45);
      color: var(--mint);
      display: flex;
      align-items: center;
      justify-content: center;
      font-weight: 800;
      font-size: 16px;
      letter-spacing: 1px;
      flex-shrink: 0;
    }
    .brand-tag {
      font-size: 11px;
      letter-spacing: 1.6px;
      text-transform: uppercase;
      color: var(--mint);
      font-weight: 700;
    }
    h1 { margin: 6px 0 4px 0; font-size: 26px; letter-spacing: -0.4px; }
    .subtitle { color: var(--muted); font-size: 13px; }
    .meta-row {
      margin-top: 8px;
      display: flex;
      flex-wrap: wrap;
      gap: 8px 18px;
      font-size: 12.5px;
      color: var(--text);
    }
    .print-btn {
      background: var(--mint);
      color: #04120d;
      border: none;
      border-radius: 6px;
      padding: 10px 18px;
      font-weight: 700;
      font-size: 13px;
      cursor: pointer;
      white-space: nowrap;
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 14px;
      margin-bottom: 26px;
    }
    .kpi-card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px 18px;
    }
    .kpi-value { font-size: 28px; font-weight: 800; color: var(--mint); }
    .kpi-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.8px; }
    .kpi-sub { font-size: 11px; color: var(--muted); margin-top: 4px; line-height: 1.35; }
    .section {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 20px;
      margin-bottom: 22px;
    }
    .section-title {
      margin: 0 0 12px 0;
      font-size: 16px;
      color: var(--cyan);
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
      break-after: avoid;
      page-break-after: avoid;
    }
    .kpi-card, .header {
      break-inside: avoid;
      page-break-inside: avoid;
    }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 600;
      background: rgba(0, 229, 163, 0.14);
      color: var(--mint);
      border: 1px solid rgba(0, 229, 163, 0.35);
    }
    .badge-amber {
      background: rgba(255, 176, 32, 0.15);
      color: var(--amber);
      border-color: rgba(255, 176, 32, 0.4);
    }
    .badge-red {
      background: rgba(255, 92, 92, 0.16);
      color: var(--red);
      border-color: rgba(255, 92, 92, 0.45);
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }
    .table-scroll {
      width: 100%;
      overflow-x: auto;
      -webkit-overflow-scrolling: touch;
    }
    thead {
      display: table-header-group;
    }
    tr {
      break-inside: avoid;
      page-break-inside: avoid;
    }
    th, td {
      text-align: left;
      padding: 9px 10px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }
    th {
      color: var(--muted);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.7px;
    }
    .nowrap {
      white-space: nowrap;
    }
    .col-ip, .col-mac {
      white-space: nowrap;
      width: 1%;
    }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
      color: var(--cyan);
    }
    .topo-section {
      break-inside: avoid;
      page-break-inside: avoid;
    }
    .topo-wrap {
      width: 100%;
      overflow-x: auto;
      -webkit-overflow-scrolling: touch;
    }
    .topo-svg {
      display: block;
      width: 100%;
      min-width: 640px;
      height: auto;
    }
    .topo-subnet-box {
      fill: rgba(8, 13, 20, 0.72);
      stroke: #1e2d42;
      stroke-width: 1.25;
    }
    .topo-subnet-isolated {
      stroke: rgba(255, 176, 32, 0.55);
      stroke-dasharray: 5 3;
    }
    .topo-subnet-label {
      fill: #00c8ff;
      font-size: 12px;
      font-weight: 700;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }
    .topo-subnet-meta {
      fill: #8fa3bf;
      font-size: 10.5px;
      font-weight: 700;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    .topo-edge { stroke: #475569; stroke-width: 1.4; stroke-dasharray: 4 3; }
    .topo-edge-ext { stroke: #2dd4bf; stroke-width: 1.8; }
    .topo-edge-wan { stroke: #00c8ff; stroke-width: 1.8; }
    .topo-node-wan { fill: rgba(0, 200, 255, 0.14); stroke: #00c8ff; stroke-width: 1.4; }
    .topo-wan-text { fill: #00c8ff; font-size: 11px; font-weight: 800; letter-spacing: 1px; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    .topo-node-gw { fill: #0c2233; stroke: #00c8ff; stroke-width: 1.6; }
    .topo-node-ext { fill: #0d2429; stroke: #2dd4bf; stroke-width: 1.5; }
    .topo-node-safe { fill: #0b241d; stroke: #00e5a3; stroke-width: 1.5; }
    .topo-node-risk { fill: #281016; stroke: #ff5c5c; stroke-width: 1.6; }
    .topo-node-warn { fill: #241b0c; stroke: #ffb020; stroke-width: 1.4; }
    .topo-node-host { fill: #121c2a; stroke: #263850; stroke-width: 1.2; }
    .topo-title { fill: #edf2f7; font-size: 11px; font-weight: 700; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
    .topo-sub { fill: #8fa3bf; font-size: 9.5px; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    .topo-pill { font-size: 8.5px; font-weight: 800; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    .topo-pill-gw { fill: #00c8ff; }
    .topo-pill-safe { fill: #00e5a3; }
    .topo-pill-risk { fill: #ff5c5c; }
    .topo-pill-warn { fill: #ffb020; }
    .topo-overflow { fill: #8fa3bf; font-size: 10.5px; font-style: italic; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
    .topo-legend {
      margin-top: 10px;
      display: flex;
      flex-wrap: wrap;
      gap: 10px 18px;
      font-size: 11.5px;
      color: var(--muted);
    }
    .topo-legend span { display: inline-flex; align-items: center; gap: 6px; }
    .topo-dot { display: inline-block; width: 10px; height: 10px; border-radius: 3px; border: 1.5px solid transparent; }
    .topo-dot-gw { background: #0c2233; border-color: #00c8ff; }
    .topo-dot-ext { background: #0d2429; border-color: #2dd4bf; }
    .topo-dot-safe { background: #0b241d; border-color: #00e5a3; }
    .topo-dot-risk { background: #281016; border-color: #ff5c5c; }
    .topo-dot-host { background: #121c2a; border-color: #263850; }
    .topo-line { display: inline-block; width: 18px; height: 0; border-top: 2px solid #475569; }
    .topo-line-observed { border-top-color: #2dd4bf; }
    .topo-line-inferred { border-top: 2px dashed #475569; }
    .topo-note, .scope-note {
      margin-top: 10px;
      padding: 9px 12px;
      border-radius: 7px;
      background: rgba(15, 23, 34, 0.55);
      border: 1px solid var(--border);
      font-size: 11.5px;
      line-height: 1.45;
      color: var(--muted);
    }
    .scope-note { margin-top: 0; margin-bottom: 18px; }
    .subnet-meta-strip {
      display: flex;
      flex-wrap: wrap;
      gap: 6px 16px;
      margin: -4px 0 12px 0;
      padding: 8px 12px;
      border-radius: 7px;
      background: rgba(8, 13, 20, 0.55);
      border: 1px solid var(--border);
      font-size: 11.5px;
      color: var(--muted);
    }
    .cell-meta {
      display: inline-block;
      font-size: 11px;
      color: var(--muted);
      margin-top: 2px;
    }
    .ev-pill {
      display: inline-block;
      padding: 1px 6px;
      border-radius: 4px;
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.3px;
      text-transform: uppercase;
      margin-top: 2px;
    }
    .ev-pill-verified {
      background: rgba(0, 229, 163, 0.12);
      color: var(--mint);
      border: 1px solid rgba(0, 229, 163, 0.32);
    }
    .ev-pill-passive {
      background: rgba(143, 163, 191, 0.12);
      color: var(--muted);
      border: 1px solid rgba(143, 163, 191, 0.32);
    }
    .fp-section {
      break-inside: avoid;
      page-break-inside: avoid;
    }
    .fp-delta-bar {
      display: flex;
      flex-wrap: wrap;
      gap: 8px 18px;
      margin-bottom: 12px;
      padding: 10px 14px;
      border-radius: 8px;
      border: 1px solid rgba(0, 229, 163, 0.35);
      background: rgba(0, 229, 163, 0.08);
      font-size: 12px;
      color: var(--text);
    }
    .fp-compare-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 14px;
    }
    @media screen and (max-width: 820px) {
      .fp-compare-grid { grid-template-columns: 1fr; }
    }
    .fp-sheet-card {
      width: 100%;
      overflow-x: auto;
      -webkit-overflow-scrolling: touch;
    }
    .fp-svg {
      display: block;
      width: 100%;
      height: auto;
    }
    .fp-bg { fill: #0a0f17; stroke: #1e2d42; stroke-width: 1.5; }
    .fp-grid { stroke: rgba(143, 163, 191, 0.08); stroke-width: 1; }
    .fp-blueprint-img { opacity: 0.90; }
    .fp-blueprint-clean { filter: grayscale(100%) contrast(155%) brightness(92%); }
    .fp-wall-ext { stroke: #94a3b8; stroke-width: 3.2; stroke-linecap: square; }
    .fp-wall-int { stroke: #475569; stroke-width: 1.8; }
    .fp-wall-dash { stroke: #64748b; stroke-width: 1.6; stroke-dasharray: 6 4; }
    .fp-door-arc { fill: none; stroke: rgba(143, 163, 191, 0.42); stroke-width: 1.1; stroke-dasharray: 3 2; }
    .fp-room-title { fill: #cbd5e1; font-size: 10px; font-weight: 800; letter-spacing: 0.6px; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    .fp-room-sub { fill: #64748b; font-size: 8.5px; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
    .fp-contour { fill: none; stroke-linecap: round; stroke-linejoin: round; }
    .fp-contour-60 { stroke: #00e5a3; stroke-width: 2.0; }
    .fp-contour-70 { stroke: #00c8ff; stroke-width: 1.8; stroke-dasharray: 7 4; }
    .fp-contour-78 { stroke: #ff5c5c; stroke-width: 1.8; stroke-dasharray: 2.5 4.5; }
    .fp-perimeter-line { fill: none; stroke: rgba(0, 229, 163, 0.55); stroke-width: 1.4; stroke-dasharray: 5 3; }
    .fp-pin-gw { fill: #0c2233; stroke: #00c8ff; stroke-width: 1.8; }
    .fp-pin-ap { fill: #0b241d; stroke: #00e5a3; stroke-width: 1.8; }
    .fp-pin-ext { fill: #0d2429; stroke: #2dd4bf; stroke-width: 1.6; }
    .fp-pin-prop { fill: rgba(255, 176, 32, 0.14); stroke: #ffb020; stroke-width: 1.8; stroke-dasharray: 4 3; }
    .fp-pin-code { fill: #edf2f7; font-size: 9px; font-weight: 800; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    .fp-pin-label { fill: #cbd5e1; font-size: 9px; font-weight: 700; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
    .fp-wp-ring { fill: #080d14; stroke-width: 2.2; }
    .fp-wp-num { fill: #ffffff; font-size: 10px; font-weight: 800; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    .fp-wp-dbm { font-size: 8.5px; font-weight: 800; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    .fp-hud-box { fill: rgba(8, 13, 20, 0.86); stroke: #1e2d42; stroke-width: 1.2; }
    .fp-hud-title, .fp-scale-text { fill: #00e5a3; font-size: 9.5px; font-weight: 800; letter-spacing: 0.7px; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    .fp-compass-arrow { fill: #00c8ff; }
    .fp-compass-n { fill: #8fa3bf; font-size: 8.5px; font-weight: 800; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    .fp-scale-bar { fill: none; stroke: #00e5a3; stroke-width: 2.0; }
    .fp-legend {
      margin-top: 10px;
      display: flex;
      flex-wrap: wrap;
      gap: 8px 16px;
      font-size: 11px;
      color: var(--muted);
    }
    .fp-legend span { display: inline-flex; align-items: center; gap: 6px; }
    .fp-swatch { display: inline-block; width: 11px; height: 11px; border-radius: 3px; border: 1.5px solid transparent; }
    .fp-swatch-mint { background: rgba(0, 229, 163, 0.32); border-color: #00e5a3; }
    .fp-swatch-cyan { background: rgba(0, 200, 255, 0.30); border-color: #00c8ff; }
    .fp-swatch-amber { background: rgba(255, 176, 32, 0.32); border-color: #ffb020; }
    .fp-swatch-red { background: rgba(255, 92, 92, 0.32); border-color: #ff5c5c; }
    .fp-swatch-prop { background: rgba(255, 176, 32, 0.14); border: 1.5px dashed #ffb020; border-radius: 999px; }
    .wp-num-badge {
      display: inline-block;
      min-width: 24px;
      padding: 1px 6px;
      margin-right: 6px;
      border-radius: 999px;
      font-size: 10.5px;
      font-weight: 800;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      background: rgba(0, 200, 255, 0.14);
      color: var(--cyan);
      border: 1px solid rgba(0, 200, 255, 0.42);
      text-align: center;
    }
    .footer {
      margin-top: 18px;
      padding-top: 12px;
      border-top: 1px solid var(--border);
      font-size: 12px;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
      break-inside: avoid;
      page-break-inside: avoid;
      break-before: avoid;
      page-break-before: avoid;
    }
    @page {
      margin: 10mm 11mm;
    }
    @media print {
      body {
        background: #ffffff;
        color: #111827;
        padding: 0;
        line-height: 1.4;
        -webkit-print-color-adjust: exact;
        print-color-adjust: exact;
      }
      .header {
        padding-bottom: 10px;
        margin-bottom: 12px;
      }
      .kpi-grid {
        grid-template-columns: repeat(3, minmax(0, 1fr));
        gap: 8px;
        margin-bottom: 12px;
      }
      .kpi-card { padding: 9px 12px; }
      .kpi-value { font-size: 22px; }
      .section {
        padding: 11px 13px;
        margin-bottom: 10px;
      }
      .section:last-of-type { margin-bottom: 6px; }
      .section, .kpi-card, .wl-logo, .wl-monogram { background: #ffffff; border-color: #d1d5db; }
      .print-btn { display: none; }
      table { font-size: 11px; }
      th, td { padding: 5px 7px; }
      .table-scroll, .topo-wrap, .fp-sheet-card { overflow: visible; }
      .topo-svg, .fp-svg { min-width: 0; }
      .fp-compare-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
      .fp-delta-bar { background: #f0fdfa; border-color: #99f6e4; color: #111827; }
      .fp-bg { fill: #ffffff; stroke: #cbd5e1; }
      .fp-grid { stroke: rgba(148, 163, 184, 0.22); }
      .fp-blueprint-clean { filter: grayscale(100%) contrast(175%) brightness(105%); }
      .fp-wall-ext { stroke: #1e293b; }
      .fp-wall-int { stroke: #64748b; }
      .fp-wall-dash { stroke: #94a3b8; }
      .fp-door-arc { stroke: #94a3b8; }
      .fp-room-title { fill: #0f172a; }
      .fp-room-sub { fill: #475569; }
      .fp-contour-60 { stroke: #059669; }
      .fp-contour-70 { stroke: #0284c7; }
      .fp-contour-78 { stroke: #dc2626; }
      .fp-perimeter-line { stroke: #0f766e; }
      .fp-pin-gw { fill: #e0f2fe; stroke: #0284c7; }
      .fp-pin-ap { fill: #d1fae5; stroke: #059669; }
      .fp-pin-ext { fill: #ccfbf1; stroke: #0d9488; }
      .fp-pin-prop { fill: #fef3c7; stroke: #d97706; }
      .fp-pin-code, .fp-pin-label { fill: #0f172a; }
      .fp-wp-ring { fill: #ffffff; }
      .fp-wp-num { fill: #0f172a; }
      .fp-hud-box { fill: rgba(248, 250, 252, 0.94); stroke: #cbd5e1; }
      .fp-hud-title, .fp-scale-text { fill: #0f766e; }
      .fp-compass-arrow { fill: #0284c7; }
      .fp-compass-n { fill: #475569; }
      .fp-scale-bar { stroke: #0f766e; }
      .wp-num-badge { background: #ecfeff; color: #0f766e; border-color: #99f6e4; }
      .topo-subnet-box { fill: #f8fafc; stroke: #cbd5e1; }
      .topo-subnet-isolated { stroke: #d97706; }
      .topo-subnet-label, .topo-wan-text, .topo-pill-gw { fill: #0f766e; }
      .topo-subnet-meta, .topo-sub, .topo-overflow { fill: #475569; }
      .topo-edge { stroke: #94a3b8; stroke-dasharray: 4 3; }
      .topo-edge-ext { stroke: #0d9488; }
      .topo-edge-wan { stroke: #0284c7; }
      .topo-line-observed { border-top-color: #0d9488; }
      .topo-line-inferred { border-top: 2px dashed #64748b; }
      .topo-note, .scope-note, .subnet-meta-strip {
        background: #f8fafc;
        border-color: #cbd5e1;
        color: #334155;
      }
      .kpi-sub, .cell-meta { color: #475569; }
      .ev-pill-verified { background: #ecfdf5; color: #065f46; border-color: #6ee7b7; }
      .ev-pill-passive { background: #f1f5f9; color: #475569; border-color: #cbd5e1; }
      .topo-node-wan, .topo-node-gw { fill: #f0fdfa; stroke: #0f766e; }
      .topo-node-ext { fill: #ecfeff; stroke: #0d9488; }
      .topo-node-safe { fill: #ecfdf5; stroke: #059669; }
      .topo-node-risk { fill: #fef2f2; stroke: #dc2626; }
      .topo-node-warn { fill: #fffbeb; stroke: #d97706; }
      .topo-node-host { fill: #ffffff; stroke: #cbd5e1; }
      .topo-title { fill: #111827; }
      .topo-pill-safe { fill: #047857; }
      .topo-pill-risk { fill: #b91c1c; }
      .topo-pill-warn { fill: #b45309; }
      .badge { color: #065f46; background: #ecfdf5; border-color: #6ee7b7; }
      .badge-amber { color: #92400e; background: #fffbeb; border-color: #fcd34d; }
      .badge-red { color: #991b1b; background: #fef2f2; border-color: #fca5a5; }
      code, .section-title, .kpi-value, .brand-tag, .wl-monogram { color: #0f766e !important; }
      th, .subtitle, .kpi-label, .footer, .topo-legend { color: #4b5563 !important; }
      .meta-row { color: #111827; }
      .footer {
        margin-top: 8px;
        padding-top: 7px;
        font-size: 10.5px;
      }
    }
    @media screen and (max-width: 640px) {
      body { padding: 14px 12px 32px; }
      h1 { font-size: 20px; line-height: 1.25; }
      .section { padding: 14px; }
      .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
      .kpi-card { padding: 12px; }
      .kpi-value { font-size: 22px; }
      .print-btn { width: 100%; text-align: center; min-height: 44px; }
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div class="header-brand-row">
        ${isWhiteLabel ? (wlLogo.isNotEmpty ? '<img class="wl-logo" src="$wlLogo" alt="${_esc(wlCompany)} Logo">' : '<div class="wl-monogram">${_esc(branding.monogram)}</div>') : ''}
        <div>
          <div class="brand-tag">$headerBrandTag</div>
          <h1>${_esc(venueTitle)}</h1>
          <div class="subtitle">Generated: ${_esc(ts)} • Engine: ${_esc(platformLabel)} • Hardware Safe-Mode Enforced</div>
          ${signOffSpans.isNotEmpty ? '<div class="meta-row">${signOffSpans.join('\n          ')}</div>' : ''}
        </div>
      </div>
      <button type="button" id="lk-print-btn" class="print-btn">Print / Save as PDF</button>
    </div>

    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-value">${subnets.length}</div>
        <div class="kpi-label">Subnets / SSIDs Audited</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-value">$verifiedHostCount</div>
        <div class="kpi-label">L2 / Active Verified Hosts</div>
        <div class="kpi-sub">L2 Identified: $l2IdentifiedCount • Active: $activelyResponsiveCount • Passive/DNS: $passiveObservationCount ($totalHosts total)</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-value">$extenderCount</div>
        <div class="kpi-label">Wi-Fi Range Extenders / Bridges</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-value">$eposAndPosCount</div>
        <div class="kpi-label">Safe-Mode Printers &amp; POS</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-value">$isolatedSubnets</div>
        <div class="kpi-label">Isolated Guest Subnets / SSIDs</div>
      </div>
      ${walkTestWaypoints.isNotEmpty ? '''
      <div class="kpi-card">
        <div class="kpi-value">$walkPassedCount/${walkTestWaypoints.length}</div>
        <div class="kpi-label">Walk-Test Zones Passed</div>
      </div>''' : ''}
    </div>
''');

    final showTopologyDiagram =
        includeTopologyDiagram && subnets.any((s) => s.hosts.isNotEmpty);
    if (showTopologyDiagram) {
      sb.writeln(
        _renderTopologyDiagramSvg(
          subnets: subnets,
          securityFindings: securityFindings,
        ),
      );
    }

    final mappedWaypoints = FloorplanHeatmapEngine.waypointsFromReportMaps([
      for (int i = 0; i < walkTestWaypoints.length; i++)
        <String, dynamic>{
          ...walkTestWaypoints[i],
          'waypointNumber': i + 1,
        },
    ]);
    final showFloorplanHeatmap = includeFloorplanHeatmap &&
        ((floorplan != null && floorplan.hasContent) || mappedWaypoints.isNotEmpty);
    if (showFloorplanHeatmap) {
      sb.writeln(
        FloorplanHeatmapEngine.renderFloorplanReportSectionHtml(
          survey: floorplan ?? const FloorplanSurveyData(),
          waypoints: mappedWaypoints,
        ),
      );
    }

    if (walkTestWaypoints.isNotEmpty) {
      final hasDualPhase = walkTestWaypoints
              .any((w) => FloorplanWaypoint.normalizePhase(w['surveyPhase']) == 'before') &&
          walkTestWaypoints
              .any((w) => FloorplanWaypoint.normalizePhase(w['surveyPhase']) == 'after');
      sb.writeln('''
    <div class="section">
      <div class="section-title">
        <span>Room-by-Room 1 Hz Wi-Fi Walk-Test Survey (${walkTestWaypoints.length} Zone${walkTestWaypoints.length == 1 ? '' : 's'})</span>
        <span class="badge">$walkPassedCount/${walkTestWaypoints.length} Pass/Good</span>
      </div>
      <div class="table-scroll">
      <table>
        <thead>
          <tr>
            <th>Room / Zone</th>
            <th>SSID &amp; BSSID</th>
            <th>Band / Link Rate</th>
            <th>Signal (RSSI)</th>
            <th>Engineering Verdict</th>
          </tr>
        </thead>
        <tbody>
''');
      final mappedNums = <int>{for (final w in mappedWaypoints) w.number};
      for (int i = 0; i < walkTestWaypoints.length; i++) {
        final wp = walkTestWaypoints[i];
        final zone = (wp['zoneName'] ?? 'Survey Point').toString();
        final ssid = (wp['ssid'] ?? '').toString();
        final bssid = (wp['bssid'] ?? '').toString();
        final rssi = _safeInt(wp['rssiDbm']);
        final freq = _safeInt(wp['frequencyMhz']) ?? 0;
        final linkMbps = _safeInt(wp['linkSpeedMbps']) ?? 0;
        final isMappedOnFloorplan = mappedNums.contains(i + 1);
        final phase = FloorplanWaypoint.normalizePhase(wp['surveyPhase']);
        final verdict = _resolveWalkVerdict(wp);
        final vUpper = verdict.toUpperCase();
        final badgeClass = vUpper.startsWith('FAIL')
            ? 'badge badge-red'
            : (vUpper.startsWith('MARGINAL') || vUpper.startsWith('UNKNOWN')
                ? 'badge badge-amber'
                : 'badge');
        final signalDisplay = (rssi != null && rssi < 0) ? '$rssi dBm' : 'N/A';
        final numPrefix = (showFloorplanHeatmap && isMappedOnFloorplan)
            ? '<span class="wp-num-badge">#${i + 1}</span>'
            : '';
        final phasePill = hasDualPhase
            ? ' <span class="badge${phase == 'after' ? '' : ' badge-amber'}">${phase.toUpperCase()}</span>'
            : '';
        sb.writeln('''
          <tr>
            <td>$numPrefix<strong>${_esc(zone)}</strong>$phasePill</td>
            <td>${ssid.isNotEmpty ? _esc(ssid) : '<em>Unknown SSID</em>'}${bssid.isNotEmpty ? '<br><code class="nowrap">${_esc(bssid)}</code>' : ''}</td>
            <td>${_esc(_formatBandLabel(freq, linkMbps))}</td>
            <td class="nowrap"><code>${_esc(signalDisplay)}</code></td>
            <td><span class="$badgeClass">${_esc(verdict)}</span></td>
          </tr>
''');
      }
      sb.writeln('''
        </tbody>
      </table>
      </div>
    </div>
''');
    }

    for (final s in subnets) {
      final ssidBadge = s.ssid.isNotEmpty ? 'SSID: ${_esc(s.ssid)}' : 'LAN Segment';
      final subL2 = s.hosts.where(isL2IdentifiedHost).length;
      final subActive = s.hosts.where(isActivelyResponsiveHost).length;
      final subVerified = s.hosts.where(isVerifiedL2L3Host).length;
      final subPassive = s.hosts.length - subVerified;
      final durLabel = _formatScanDuration(s.scanDurationMs);
      final planes = _resolveSubnetDiscoveryMethods(s);
      final countBadge = subPassive > 0
          ? '$subVerified Verified + $subPassive Passive/DNS'
          : '$subVerified Verified';
      sb.writeln('''
    <div class="section">
      <div class="section-title">
        <span>Subnet ${_esc(s.subnetCidr)} — Gateway ${_esc(s.gatewayIp)}${s.gatewayMac.isNotEmpty ? ' [${_esc(s.gatewayMac)}]' : ''}</span>
        <span class="badge${s.clientIsolationDetected ? ' badge-amber' : ''}">$ssidBadge • $countBadge</span>
      </div>
      <div class="subnet-meta-strip">
        <span><strong>Scanned:</strong> ${_esc(_formatUtcTimestamp(s.scannedAt))}</span>
        ${durLabel.isNotEmpty ? '<span><strong>Duration:</strong> ${_esc(durLabel)}</span>' : ''}
        <span><strong>Evidence:</strong> $subL2 L2 Identified • $subActive Actively Responsive • $subPassive Passive / DNS Observed</span>
        ${planes.isNotEmpty ? '<span><strong>Discovery Planes:</strong> ${_esc(planes.join(' • '))}</span>' : ''}
      </div>
      <div class="table-scroll">
      <table>
        <thead>
          <tr>
            <th>IP Address</th>
            <th>Layer-2 MAC &amp; Provenance</th>
            <th>Hardware Vendor (IEEE OUI)</th>
            <th>Identity, Role &amp; Uplink Path</th>
            <th>Open Safe Ports / Evidence</th>
          </tr>
        </thead>
        <tbody>
''');
      for (final h in s.hosts) {
        final ip = (h['ip'] ?? '').toString();
        final mac = (h['mac'] ?? '').toString().trim();
        final realMac = (h['realHardwareMac'] ?? '').toString().trim();
        final rawVendor = (h['vendor'] ?? '').toString().trim();
        final vendor = rawVendor.isNotEmpty ? rawVendor : 'Unknown OUI';
        final host = (h['hostname'] ?? '').toString();
        final upnpF = (h['upnpFriendlyName'] ?? h['displayName'] ?? '').toString();
        final upnpM = (h['upnpModelName'] ?? '').toString();
        final link = (h['linkType'] ?? '').toString();
        final portsRaw = h['openPorts'];
        final ports = portsRaw is List
            ? portsRaw
                .map((p) => p is Map ? (p['port'] ?? '').toString() : p.toString())
                .where((p) => p.isNotEmpty)
                .join(', ')
            : '';
        final rtt = h['latencyMs'];
        final evidenceTier = resolveHostEvidenceTier(h);
        final discoveryMethod = resolveHostDiscoveryMethod(h);
        final tierCls = isVerifiedL2L3Host(h) ? 'ev-pill ev-pill-verified' : 'ev-pill ev-pill-passive';
        final evidenceCellHtml = (rtt is num && rtt > 0)
            ? '${ports.isNotEmpty ? '<code>TCP/${_esc(ports)}</code> • ' : ''}${rtt.toStringAsFixed(1)} ms<br><span class="$tierCls">${_esc(evidenceTier)}</span> <small class="cell-meta">${_esc(discoveryMethod)}</small>'
            : '${ports.isNotEmpty ? '<code>TCP/${_esc(ports)}</code> • ' : ''}<span class="$tierCls">${_esc(evidenceTier)}</span><br><small class="cell-meta">${_esc(discoveryMethod)}</small>';
        final identityParts = <String>[
          if (host.isNotEmpty) host,
          if (upnpF.isNotEmpty && upnpF != host) upnpF,
          if (upnpM.isNotEmpty && upnpM != upnpF && upnpM != host) upnpM,
          if (link.isNotEmpty) '($link)',
        ];
        final provLabel = _formatMacSourceLabel((h['macSource'] ?? '').toString());
        final normMac = mac.isNotEmpty ? Ipv4.normalizeMac(mac.split(' ').first) : '';
        final isLaa = normMac.isNotEmpty && Ipv4.isLocallyAdministeredMac(normMac);
        final provTags = <String>[
          if (provLabel.isNotEmpty) provLabel,
          if (isLaa && realMac.isNotEmpty) 'Extender Proxy LAA',
          if (isLaa && realMac.isEmpty) 'LAA / Randomized',
        ];
        final String macDisplay;
        if (!_isValidHardwareMac(mac) && !_isValidHardwareMac(realMac)) {
          macDisplay = '<span class="cell-meta">No L2 MAC Observed</span>';
        } else if (!_isValidHardwareMac(mac)) {
          final provLine = provTags.isNotEmpty
              ? '<br><small class="cell-meta">${_esc(provTags.join(' • '))}</small>'
              : '';
          macDisplay = '<code>${_esc(realMac)}</code>$provLine';
        } else {
          final baseCode = '<code>${_esc(mac)}</code>';
          final realLine = _isValidHardwareMac(realMac) && !mac.contains(realMac)
              ? '<br><small>RealMAC: <code>${_esc(realMac)}</code></small>'
              : '';
          final provLine = provTags.isNotEmpty
              ? '<br><small class="cell-meta">${_esc(provTags.join(' • '))}</small>'
              : '';
          macDisplay = '$baseCode$realLine$provLine';
        }
        final rawIpv6 = h['ipv6Addresses'];
        final ipv6List = rawIpv6 is List
            ? rawIpv6.map((e) => e.toString().trim()).where((s) => s.contains(':') && s.length <= 64).toList()
            : const <String>[];
        final ipDisplay = ipv6List.isNotEmpty
            ? '<code>${_esc(ip)}</code><br><small>IPv6: <code>${_esc(ipv6List.first)}</code>${ipv6List.length > 1 ? ' (+${ipv6List.length - 1})' : ''}</small>'
            : '<code>${_esc(ip)}</code>';
        final identityText = identityParts.join(' • ');
        final isSafeModeHost = isSafeModePrinterOrPosHost(h);
        final hasSafeLockInIdentity = identityText.toUpperCase().contains('SAFE LOCK');
        final identityCellHtml = isSafeModeHost && !hasSafeLockInIdentity
            ? (identityText.isNotEmpty
                ? '${_esc(identityText)} <span class="badge">SAFE LOCK</span>'
                : '<span class="badge">SAFE LOCK</span>')
            : _esc(identityText);
        sb.writeln('''
          <tr>
            <td class="col-ip">$ipDisplay</td>
            <td class="col-mac">$macDisplay</td>
            <td>${_esc(vendor)}</td>
            <td>$identityCellHtml</td>
            <td>$evidenceCellHtml</td>
          </tr>
''');
      }
      sb.writeln('''
        </tbody>
      </table>
      </div>
    </div>
''');
    }

    if (subnets.isNotEmpty) {
      sb.writeln('''
    <div class="scope-note">
      <strong>Audit Scope &amp; Hardware Safe-Mode Note:</strong> Listed open safe ports reflect observed non-intrusive TCP handshake responses on standard service ports only. <strong>Hardware Safe-Mode</strong> permanently quarantines raw printing and EPOS ports (<code>TCP 8080, 8081, 9100–9102</code>) to prevent receipt paper dumps or terminal lockups. This handover document is a local client-side network visibility audit — not a credentialed vulnerability scan, penetration test, or managed switch SNMP/LLDP port dump.
    </div>
''');
    }

    if (wifiNetworks.isNotEmpty) {
      final allBssidsRedacted = wifiNetworks.every(
        (n) => Ipv4.normalizeMac((n['bssid'] ?? '').toString()).isEmpty,
      );
      final openWifiCount = wifiNetworks.where((n) {
        final sec = (n['security'] ?? '').toString().trim().toUpperCase();
        return sec.isEmpty || sec == 'OPEN' || sec == 'NONE';
      }).length;
      sb.writeln('''
    <div class="section">
      <div class="section-title">
        <span>802.11 Wi-Fi Spectrum &amp; Channel Inventory (${wifiNetworks.length} Radio${wifiNetworks.length == 1 ? '' : 's'})</span>
        <span class="badge${openWifiCount > 0 ? ' badge-amber' : ''}">${openWifiCount > 0 ? '$openWifiCount Open SSID${openWifiCount == 1 ? '' : 's'}' : 'All Encrypted'}</span>
      </div>
      ${allBssidsRedacted ? '<div class="subnet-meta-strip"><span><strong>Privacy Note:</strong> Host OS redacted 802.11 BSSIDs (Location Services / OS restriction); OUI vendor and Virtual Guest LAA checks were unavailable for these radios.</span></div>' : ''}
      <div class="table-scroll">
      <table>
        <thead>
          <tr>
            <th>SSID</th>
            <th>BSSID &amp; Vendor</th>
            <th>Band &amp; Channel</th>
            <th>Signal (RSSI)</th>
            <th>Security &amp; Status</th>
          </tr>
        </thead>
        <tbody>
''');
      for (final w in wifiNetworks) {
        final rawSsid = (w['ssid'] ?? '').toString().trim();
        final ssidDisplay = rawSsid.isEmpty ? '<Hidden SSID>' : rawSsid;
        final rawBssid = (w['bssid'] ?? '').toString().trim();
        final normBssid = Ipv4.normalizeMac(rawBssid);
        final bssidDisplay = normBssid.isNotEmpty ? normBssid : (rawBssid.isNotEmpty ? rawBssid : 'Redacted');
        final wVendor = (w['vendor'] ?? '').toString().trim();
        final band = (w['band'] ?? '').toString().trim();
        final ch = _safeInt(w['channel']);
        final freq = _safeInt(w['frequencyMhz']);
        final width = _safeInt(w['channelWidthMhz']);
        final chParts = <String>[
          if (ch != null && ch > 0) 'Ch $ch',
          if (band.isNotEmpty) band,
          if (width != null && width > 0) '$width MHz',
        ];
        final chDisplay = chParts.isNotEmpty ? chParts.join(' • ') : '—';
        final freqSub = (freq != null && freq > 0) ? '<br><small class="cell-meta">$freq MHz</small>' : '';
        final rssi = _safeInt(w['rssiDbm']);
        final rssiEst = w['rssiEstimated'] == true;
        final rssiDisplay = rssi != null ? '$rssi dBm${rssiEst ? ' (est.)' : ''}' : '—';
        final secRaw = (w['security'] ?? '').toString().trim();
        final secUpper = secRaw.toUpperCase();
        final isOpen = secUpper.isEmpty || secUpper == 'OPEN' || secUpper == 'NONE';
        final secLabel = isOpen ? 'OPEN' : secRaw;
        final isConnected = w['isConnected'] == true;
        final isVirtualGuest = w['isVirtualGuestLaa'] == true;
        final badges = <String>[
          if (isConnected) '<span class="badge">CONNECTED</span>',
          if (isVirtualGuest) '<span class="badge badge-amber">VIRTUAL GUEST LAA</span>',
          if (isOpen) '<span class="badge badge-amber">OPEN</span>',
        ];
        sb.writeln('''
          <tr>
            <td><strong>${_esc(ssidDisplay)}</strong></td>
            <td class="col-mac"><code>${_esc(bssidDisplay)}</code>${wVendor.isNotEmpty ? '<br><small class="cell-meta">${_esc(wVendor)}</small>' : ''}</td>
            <td class="nowrap">${_esc(chDisplay)}$freqSub</td>
            <td class="nowrap">${_esc(rssiDisplay)}</td>
            <td>${_esc(secLabel)}${badges.isNotEmpty ? ' ${badges.join(' ')}' : ''}</td>
          </tr>
''');
      }
      sb.writeln('''
        </tbody>
      </table>
      </div>
    </div>
''');
    }

    if (securityFindings.isNotEmpty) {
      sb.writeln('''
    <div class="section">
      <div class="section-title">
        <span>Security &amp; Infrastructure Posture Findings (${securityFindings.length})</span>
        <span class="badge badge-amber">Actionable Audit</span>
      </div>
      <div class="table-scroll">
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>Target Host</th>
            <th>Finding</th>
            <th>Engineering Recommendation</th>
          </tr>
        </thead>
        <tbody>
''');
      for (final f in securityFindings) {
        final sev = (f['severity'] ?? 'INFO').toString();
        final sevClass = _severityBadgeClass(sev);
        sb.writeln('''
          <tr>
            <td class="nowrap"><span class="$sevClass">${_esc(sev)}</span></td>
            <td class="nowrap"><code>${_esc((f['targetIp'] ?? '').toString())}</code></td>
            <td><strong>${_esc((f['title'] ?? '').toString())}</strong><br><small>${_esc((f['description'] ?? '').toString())}</small></td>
            <td>${_esc((f['recommendation'] ?? '').toString())}</td>
          </tr>
''');
      }
      sb.writeln('''
        </tbody>
      </table>
      </div>
    </div>
''');
    }

    sb.writeln('''
    <div class="footer">
      <span>$footerLeft</span>
      <span>$footerRight</span>
    </div>
  </div>
  <script>document.getElementById('lk-print-btn')?.addEventListener('click',function(){window.print();});</script>
</body>
</html>
''');
    return sb.toString();
  }
}
