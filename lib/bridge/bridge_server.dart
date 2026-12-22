/// LanKinetix Desktop Bridge: HTTP(S)/WebSocket + UDP discovery server (protocol v3).
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
///
/// Pure Dart (no Flutter imports). `bin/lankinetix_desktop_bridge.dart` is a thin `main()`
/// around [runBridgeCli]; tests start [BridgeServer] in-process with fake probes.
///
/// ## What the bridge does (and does not do)
/// It READS the host OS neighbour (ARP) table, routing table and Wi-Fi scan results and serves
/// them to paired LanKinetix apps, and it stores a shared Quarantine List. It runs bounded,
/// safe-port TCP/HTTP/UPnP enrichment probes against ARP neighbours (`BridgeHostEnricher`,
/// skipping quarantined printer/payment ports) and never injects packets (no ARP spoofing / blocking).
///
/// ## Endpoints (every request must carry valid `BridgeProtocol.signRequest` headers)
/// | Method | Path              | Response |
/// |--------|-------------------|----------|
/// | GET    | `/api/status`     | status object (below) |
/// | GET    | `/api/arp`        | snapshot object (below) |
/// | GET    | `/api/wifi`       | `{ok, supported, source?, reason?, scannedAt, wifiSpectrum:[WifiNetwork]}` |
/// | GET    | `/api/quarantine` | `{ok:true, entries:[QuarantineEntry]}` |
/// | POST   | `/api/quarantine` | body `QuarantineRequest` (`add`/`remove`), returns `{ok:true, entries}` |
/// | GET    | `/api/survey`     | `{ok:true, hasSurvey:bool, project:SiteSurveyProjectSnapshot?}` |
/// | POST   | `/api/survey`     | body `SiteSurveyProjectSnapshot` (`lankinetix.site_project.v1`), returns `{ok:true, ...}` |
/// | GET    | `/api/throughput/download` | signed LAN download stream (`?bytes=0..8388608`, `application/octet-stream`) |
/// | POST   | `/api/throughput/upload`   | signed bounded LAN upload sink (`<= 2097152` bytes, zero disk writes) |
/// | GET    | `/ws`             | signed WebSocket upgrade; pushes snapshots every 5 s; `{"type":"ping"}` → `{"type":"pong","ts":ms}` |
///
/// Errors are always `{"ok":false,"error":"<CODE>"}` with generic codes:
/// 401 `UNAUTHORIZED` | `CLOCK_SKEW` (any path, checked first), 404 `NOT_FOUND`, 405 `METHOD_NOT_ALLOWED`,
/// 400 `BODY_NOT_JSON` | `BODY_NOT_ALLOWED` | `ACTION_NOT_ALLOWED` | `IP_INVALID` | `MAC_INVALID` |
/// `EXPIRES_INVALID` | `EXPIRES_IN_PAST` | `BODY_NOT_OBJECT`, 403 `PROTECTED_INFRASTRUCTURE` | `FORBIDDEN_SOURCE`,
/// 408 `REQUEST_TIMEOUT`, 411 `LENGTH_REQUIRED`, 413 `PAYLOAD_TOO_LARGE`, 426 `UPGRADE_REQUIRED`,
/// 429 `RATE_LIMITED`, 503 `TOO_MANY_WEBSOCKETS`, 507 `QUARANTINE_LIST_FULL`, 500 `INTERNAL_ERROR`.
///
/// ## Snapshot JSON contract (`GET /api/arp` and every WebSocket push) — keys are STABLE
/// ```json
/// {
///   "type": "snapshot",
///   "protocol": "lankinetix.bridge.v3",
///   "bridgeVersion": "3.0.0",
///   "bridgeIp": "192.168.1.20",          // advertised LAN IP of the bridge host
///   "bridgeHostname": "my-mac",
///   "bridgePlatform": "macos|linux|windows",
///   "gatewayIp": "192.168.1.254",        // from the OS routing table, '' if unknown
///   "generatedAt": "2026-01-01T12:00:00.000Z",
///   "hostCount": 1,
///   "hosts": [ {"ip": "192.168.1.5", "mac": "AA:BB:CC:DD:EE:FF", "interface": "en0", "vendor": ""} ],
///   "wifiSupported": true
/// }
/// ```
/// `hosts` excludes the bridge's own addresses, incomplete entries, multicast/broadcast IPs and
/// group/all-zero MACs; it is sorted numerically by IP. `vendor` is '' when unknown.
///
/// ## Status JSON (`GET /api/status`)
/// `{"ok":true,"protocol":..,"bridgeVersion":..,"bridgeHostname":..,"bridgePlatform":..,"hostCount":n,"tls":bool,"quarantineCount":n}`
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import '../shared/bridge_protocol.dart';
import '../shared/ipv4.dart';
import 'bridge_credentials.dart';
import 'platform_parsers.dart';
import 'quarantine_store.dart';
import 'site_survey_store.dart';
import 'system_probes.dart';

const String bridgeVersion = '3.0.0';
const String bridgeProtocolId = 'lankinetix.bridge.v3';

/// Lower-case platform identifier used in the snapshot/status contract.
String currentPlatformName() {
  if (Platform.isMacOS) return 'macos';
  if (Platform.isLinux) return 'linux';
  if (Platform.isWindows) return 'windows';
  return Platform.operatingSystem;
}

/// Immutable server configuration. Tests use port 0 (ephemeral) and a temp [configDir].
class BridgeConfig {
  final String token;
  final Directory configDir;
  final InternetAddress bindAddress;
  final int httpPort;

  /// UDP discovery port; null disables the responder.
  final int? udpPort;

  /// LAN IP advertised in announcements/snapshots and protected from quarantine.
  final String advertisedIp;
  final String hostname;
  final String platformName;

  /// TLS material; null => plaintext (only when the operator passed `--allow-plaintext-lan`).
  final BridgeCertificate? certificate;
  final String Function(String mac) vendorLookup;

  final Duration snapshotInterval;
  final Duration requestReadTimeout;
  final Duration idleTimeout;
  final Duration wifiCacheTtl;
  final int maxWebSocketClients;
  final int maxWebSocketMessageBytes;
  final int httpRequestsPerWindow;
  final int udpRepliesPerWindow;
  final Duration rateWindow;
  final int maxQuarantineEntries;
  final DateTime Function()? clock;

  BridgeConfig({
    required this.token,
    required this.configDir,
    InternetAddress? bindAddress,
    this.httpPort = BridgeProtocol.defaultHttpPort,
    this.udpPort = BridgeProtocol.discoveryUdpPort,
    required this.advertisedIp,
    String? hostname,
    String? platformName,
    this.certificate,
    String Function(String mac)? vendorLookup,
    this.snapshotInterval = const Duration(seconds: 5),
    this.requestReadTimeout = const Duration(seconds: 10),
    this.idleTimeout = const Duration(seconds: 30),
    this.wifiCacheTtl = const Duration(seconds: 20),
    this.maxWebSocketClients = 8,
    this.maxWebSocketMessageBytes = 4096,
    this.httpRequestsPerWindow = 120,
    this.udpRepliesPerWindow = 5,
    this.rateWindow = const Duration(seconds: 10),
    this.maxQuarantineEntries = QuarantineStore.defaultMaxEntries,
    this.clock,
  })  : bindAddress = bindAddress ?? InternetAddress.anyIPv4,
        hostname = BridgeProtocol.sanitizeText(hostname ?? Platform.localHostname, maxLength: 64),
        platformName = platformName ?? currentPlatformName(),
        vendorLookup = vendorLookup ?? ((_) => '');

  bool get tls => certificate != null;
  String get certPin => certificate?.pin ?? '';
}

/// Fixed-window per-key rate limiter with a bounded key table (fails closed when full).
class _RateLimiter {
  final int maxPerWindow;
  final Duration window;
  final int maxKeys;
  final Map<String, (int start, int count)> _w = {};

  _RateLimiter(this.maxPerWindow, this.window, {this.maxKeys = 4096});

  bool allow(String key) {
    final now = DateTime.now().millisecondsSinceEpoch;
    final wMs = window.inMilliseconds;
    final cur = _w[key];
    if (cur == null || now - cur.$1 >= wMs) {
      if (cur == null && _w.length >= maxKeys) {
        _w.removeWhere((_, v) => now - v.$1 >= wMs);
        if (_w.length >= maxKeys) return false;
      }
      _w[key] = (now, 1);
      return true;
    }
    if (cur.$2 >= maxPerWindow) return false;
    _w[key] = (cur.$1, cur.$2 + 1);
    return true;
  }
}

enum _BodyStatus { ok, tooLarge, timeout }

class BridgeServer {
  final BridgeConfig config;
  final ArpReader arpReader;
  final Ipv6NeighborReader ipv6Reader;
  final WifiScanner wifiScanner;
  final GatewayResolver gatewayResolver;
  final AirspaceClientScanner airspaceScanner;
  final void Function(String line) _logSink;

  BridgeServer({
    required this.config,
    ArpReader? arpReader,
    Ipv6NeighborReader? ipv6Reader,
    WifiScanner? wifiScanner,
    GatewayResolver? gateway,
    AirspaceClientScanner? airspaceScanner,
    void Function(String line)? log,
  })  : arpReader = arpReader ?? SystemArpReader(),
        ipv6Reader = ipv6Reader ?? SystemIpv6NeighborReader(),
        wifiScanner = wifiScanner ?? SystemWifiScanner(),
        gatewayResolver = gateway ?? SystemGatewayResolver(),
        airspaceScanner = airspaceScanner ?? SystemAirspaceClientScanner(),
        _logSink = log ?? ((l) => stdout.writeln(l));

  static const Map<String, Set<String>> _routes = {
    BridgeProtocol.pathStatus: {'GET'},
    BridgeProtocol.pathArp: {'GET'},
    BridgeProtocol.pathWifi: {'GET'},
    BridgeProtocol.pathAirspace: {'GET'},
    BridgeProtocol.pathWs: {'GET'},
    BridgeProtocol.pathQuarantine: {'GET', 'POST'},
    BridgeProtocol.pathSurvey: {'GET', 'POST'},
    BridgeProtocol.pathThroughputDown: {'GET'},
    BridgeProtocol.pathThroughputUp: {'POST'},
  };

  /// Reusable non-compressible 64 KiB payload chunk for bounded local LAN throughput tests.
  static final Uint8List _throughputChunk = Uint8List.fromList(
    List<int>.generate(65536, (i) => ((i * 131 + 17) ^ (i >> 3)) & 0xFF, growable: false),
  );

  final BridgeNonceReplayGuard _guard = BridgeNonceReplayGuard();
  late final QuarantineStore _quarantine = QuarantineStore(
    File('${config.configDir.path}${Platform.pathSeparator}${BridgeFiles.quarantine}'),
    maxEntries: config.maxQuarantineEntries,
    clock: config.clock,
  );
  late final SiteSurveyStore _survey = SiteSurveyStore(
    File('${config.configDir.path}${Platform.pathSeparator}${BridgeFiles.siteSurvey}'),
  );
  late final _RateLimiter _httpLimiter = _RateLimiter(config.httpRequestsPerWindow, config.rateWindow);
  late final _RateLimiter _udpLimiter = _RateLimiter(config.udpRepliesPerWindow, config.rateWindow);

  HttpServer? _http;
  RawDatagramSocket? _udp;
  Timer? _pushTimer;
  bool _stopping = false;
  final Set<WebSocket> _wsClients = {};
  int _wsPending = 0;
  Set<String> _localIps = {};

  List<ArpEntry> _arp = const [];
  List<Ipv6NeighborEntry> _ipv6Neighbors = const [];
  Map<String, List<String>> _ipv6ByMac = const {};
  final BridgeHostEnricher _enricher = BridgeHostEnricher();
  final Map<String, BridgeHostEnrichment> _hostEnrichments = {};
  final Map<String, DateTime> _hostEnrichedAt = {};
  final Set<String> _enrichingIps = {};
  final Set<String> _inflightLargeBodyIps = {};
  ArpWakeResult _lastArpWake = const ArpWakeResult.skipped();
  Map<String, dynamic>? _snapshot;
  Future<void>? _snapshotInflight;
  GatewayInfo _gateway = GatewayInfo.none;
  DateTime _gatewayAt = DateTime.fromMillisecondsSinceEpoch(0);
  DateTime _lastForcedArpRefresh = DateTime.fromMillisecondsSinceEpoch(0);

  WifiScanResult? _wifi;
  Future<WifiScanResult>? _wifiInflight;
  AirspaceScanResult? _airspace;
  DateTime _airspaceAt = DateTime.fromMillisecondsSinceEpoch(0);
  Future<AirspaceScanResult>? _airspaceInflight;

  int _authFailures = 0;
  DateTime _lastAuthLog = DateTime.fromMillisecondsSinceEpoch(0);

  int get httpPort => _http?.port ?? 0;
  int get udpPort => _udp?.port ?? 0;
  int get webSocketClientCount => _wsClients.length;
  Map<String, dynamic> get latestSnapshot => _snapshot ?? _buildSnapshot();

  Future<void> _readNeighbors({required Duration arpTimeout}) async {
    try {
      final entries = await arpReader.read().timeout(arpTimeout);
      _arp = entries.where((e) => isReportableNeighbour(e.ip, e.mac) && !_localIps.contains(e.ip)).toList();
    } catch (_) {
      // keep previous table
    }
    try {
      final rawV6 = await ipv6Reader.read().timeout(const Duration(seconds: 5));
      final v6 = rawV6.where((e) => isReportableIpv6Neighbor(e.ip, e.mac)).toList();
      _ipv6Neighbors = v6;
      _ipv6ByMac = groupIpv6ByMac(v6);
    } catch (_) {
      // keep previous IPv6 neighbor table
    }
  }

  Future<Map<String, dynamic>> refreshQuickArpAndGetSnapshot() async {
    await _readNeighbors(arpTimeout: const Duration(seconds: 4));
    await _currentGateway();
    _snapshot = _buildSnapshot();
    return _snapshot!;
  }

  void _log(String msg) => _logSink('[LanKinetix Bridge] ${BridgeProtocol.sanitizeText(msg, maxLength: 300)}');

  /// Binds HTTP(S) (+ UDP discovery) and starts the snapshot refresh/push loop.
  Future<void> start() async {
    _stopping = false;
    await _quarantine.load();
    await _survey.load();
    _localIps = {...await localIpv4Addresses(), if (config.advertisedIp.isNotEmpty) config.advertisedIp};
    final initialWifi = _scanWifi();
    await _refreshSnapshot().timeout(const Duration(seconds: 15), onTimeout: () {});
    await initialWifi.timeout(
      const Duration(milliseconds: 250),
      onTimeout: () => _wifi ?? WifiScanResult.unsupported('pending'),
    );
    _snapshot = _buildSnapshot();

    final http = config.certificate != null
        ? await HttpServer.bindSecure(config.bindAddress, config.httpPort, config.certificate!.toSecurityContext())
        : await HttpServer.bind(config.bindAddress, config.httpPort);
    http.idleTimeout = config.idleTimeout;
    http.autoCompress = false;
    // Each request is handled concurrently: a slow client can never stall the others.
    // Ignore SocketException / HandshakeException caused by raw TCP port-reachability probes on :8787.
    http.listen(
      (req) => unawaited(_handleGuarded(req)),
      onError: (Object e) {
        if (e is SocketException || e is HandshakeException || e is TlsException) return;
        _log('HTTP listener error: ${e.runtimeType}');
      },
    );
    _http = http;

    if (config.udpPort != null) {
      try {
        // Broadcasts are only delivered to wildcard-bound sockets; loopback binds stay loopback.
        final udpBind = config.bindAddress.isLoopback ? config.bindAddress : InternetAddress.anyIPv4;
        final udp = await RawDatagramSocket.bind(udpBind, config.udpPort!);
        udp.listen(
          (ev) {
            if (ev != RawSocketEvent.read) return;
            try {
              Datagram? dg;
              while ((dg = udp.receive()) != null) {
                _onDatagram(udp, dg!);
              }
            } catch (_) {}
          },
          onError: (Object _) {},
          cancelOnError: false,
        );
        _udp = udp;
      } on SocketException catch (e) {
        _log('UDP discovery disabled (cannot bind :${config.udpPort}): ${e.osError?.message ?? e.message}');
      }
    }

    _pushTimer = Timer.periodic(config.snapshotInterval, (_) async {
      await _refreshSnapshot();
      _pushSnapshot();
    });
  }

  Future<void> stop() async {
    _stopping = true;
    _pushTimer?.cancel();
    _pushTimer = null;
    final http = _http;
    _http = null;
    await http?.close(force: true);
    final udp = _udp;
    _udp = null;
    try {
      udp?.close();
    } catch (_) {}
    for (final ws in _wsClients.toList()) {
      try {
        await ws.close(WebSocketStatus.goingAway).timeout(const Duration(seconds: 1));
      } catch (_) {}
    }
    _wsClients.clear();
  }

  // -------------------------------------------------------------------------
  // UDP discovery
  // -------------------------------------------------------------------------

  static final List<int> _discoverBytes = utf8.encode(BridgeProtocol.discoverMessage);

  void _onDatagram(RawDatagramSocket udp, Datagram dg) {
    final d = dg.data;
    if (d.length != _discoverBytes.length) return;
    for (int i = 0; i < d.length; i++) {
      if (d[i] != _discoverBytes[i]) return;
    }
    final src = dg.address.address;
    if (!_isLanSource(src)) return;
    if (!_udpLimiter.allow(src)) return;
    final announce = BridgeAnnounce(
      ip: config.advertisedIp,
      port: httpPort,
      hostname: config.hostname,
      fingerprint: BridgeProtocol.tokenFingerprint(config.token),
      certSha256: config.certPin,
      hostCount: (_snapshot?['hostCount'] as int?) ?? 0,
    );
    try {
      udp.send(utf8.encode(jsonEncode(announce.toJson())), dg.address, dg.port);
    } catch (_) {}
  }

  /// RFC 1918 / link-local peers (and loopback, i.e. this host) only.
  bool _isLanSource(String ip) => Ipv4.isRfc1918(ip) || Ipv4.isLinkLocal(ip) || Ipv4.isLoopback(ip);

  // -------------------------------------------------------------------------
  // Snapshot / probes
  // -------------------------------------------------------------------------

  Future<GatewayInfo> _currentGateway() async {
    if (DateTime.now().difference(_gatewayAt) < const Duration(seconds: 30)) return _gateway;
    try {
      _gateway = await gatewayResolver.resolve().timeout(const Duration(seconds: 5));
    } catch (_) {
      // keep the last known value
    }
    _gatewayAt = DateTime.now();
    return _gateway;
  }

  Future<void> _refreshSnapshot() {
    return _snapshotInflight ??= () async {
      final isLiveLan = arpReader is SystemArpReader &&
          !config.bindAddress.isLoopback &&
          config.advertisedIp != '127.0.0.1';
      if (isLiveLan) {
        _lastArpWake = await _enricher.wakeSubnetArpCache(
          Ipv4.slash24Prefix(config.advertisedIp),
          excludeIps: _localIps,
        );
      }
      await _readNeighbors(arpTimeout: const Duration(seconds: 8));
      await _currentGateway();
      if (isLiveLan) {
        try {
          if (_gateway.ip.isNotEmpty) {
            await _enricher.scrapeGatewayAttachedDevices(_gateway.ip);
          }
          final now = DateTime.now();
          final allArpByIp = <String, String>{for (final e in _arp) e.ip: e.mac};
          // Prune stale enrichment cache entries for departed IPs (> 15 min) to prevent unbounded growth.
          _hostEnrichedAt.removeWhere((ip, ts) {
            final stale = !allArpByIp.containsKey(ip) && now.difference(ts) > const Duration(minutes: 15);
            if (stale) _hostEnrichments.remove(ip);
            return stale;
          });
          final toEnrich = _arp.where((e) {
            if (_enrichingIps.contains(e.ip)) return false;
            final last = _hostEnrichedAt[e.ip];
            return last == null || now.difference(last) > const Duration(seconds: 30);
          }).toList();
          if (toEnrich.isNotEmpty) {
            final batchIps = toEnrich.map((e) => e.ip).toList(growable: false);
            _enrichingIps.addAll(batchIps);
            final enrichFuture = _enricher
                .enrichHostsBounded(
                  toEnrich,
                  allArpByIp,
                  vendorLookup: _vendor,
                  onHostEnriched: (e, info) {
                    _hostEnrichments[e.ip] = info;
                    _hostEnrichedAt[e.ip] = DateTime.now();
                  },
                )
                .whenComplete(() => _enrichingIps.removeAll(batchIps));
            await enrichFuture.timeout(const Duration(seconds: 9), onTimeout: () => const {});
          }
        } catch (_) {}
      }
      _snapshot = _buildSnapshot();
    }()
        .whenComplete(() => _snapshotInflight = null);
  }

  Map<String, dynamic> _buildSnapshot() {
    int key(String ip) {
      final o = Ipv4.parse(ip)!;
      return (o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3];
    }

    final seen = <String>{};
    final hosts = _arp.where((e) => seen.add(e.ip)).toList()..sort((a, b) => key(a.ip).compareTo(key(b.ip)));
    final reconciled = BridgeHostEnricher.reconcileLanArchitecture(
      hosts: hosts,
      enrichments: _hostEnrichments,
      gatewayIp: _gateway.ip,
      gatewayClients: _enricher.gatewayAttachedClients,
      vendorLookup: _vendor,
    );
    return {
      'type': 'snapshot',
      'protocol': bridgeProtocolId,
      'bridgeVersion': bridgeVersion,
      'bridgeIp': config.advertisedIp,
      'bridgeHostname': config.hostname,
      'bridgePlatform': config.platformName,
      'gatewayIp': _gateway.ip,
      'generatedAt': DateTime.now().toUtc().toIso8601String(),
      'hostCount': hosts.length,
      'arpSweepSucceeded': _lastArpWake.succeeded,
      'arpSweepWarning': _lastArpWake.warning,
      'clientIsolationDetected': _lastArpWake.attempted &&
          _lastArpWake.succeeded &&
          hosts.length == 1 &&
          hosts.first.ip == _gateway.ip,
      'hosts': [
        for (final h in hosts) _serializeHost(h, reconciled[h.ip]),
      ],
      'ipv6NeighborCount': _ipv6Neighbors.length,
      'ipv6Neighbors': [
        for (final n in _ipv6Neighbors) n.toJson(),
      ],
      'guestVlanHosts': [
        for (final g in _enricher.gatewayGuestClientsFor(config.advertisedIp))
          {
            'ip': g.ip,
            'mac': g.mac,
            'name': g.name,
            'linkType': g.linkType,
            'vendor': _vendor(g.mac),
          },
      ],
      'wifiSupported': _wifi?.supported ?? false,
      'wifiScanPending': _wifi == null,
    };
  }

  Map<String, dynamic> _serializeHost(ArpEntry h, ReconciledHostArchitecture? arch) {
    final hasRawEnrichment = _hostEnrichments.containsKey(h.ip);
    final info = arch?.enrichment;
    final upstream = arch?.upstream ?? const L2UpstreamResolution('', '');
    final l2ClientCount = arch?.l2ClientCount ?? 0;
    final vendor = arch?.vendor ?? _vendor(h.mac);
    final includeEnrichment = hasRawEnrichment ||
        (info != null &&
            (info.realHardwareMac.isNotEmpty ||
                info.linkType.isNotEmpty ||
                info.upnpFriendlyName.isNotEmpty ||
                info.upnpModelName.isNotEmpty));
    final ipv6Set = <String>{
      ...(_ipv6ByMac[h.mac] ?? const <String>[]),
      if (info != null && info.realHardwareMac.isNotEmpty)
        ...(_ipv6ByMac[info.realHardwareMac] ?? const <String>[]),
    };
    final ipv6List = ipv6Set.length > 4 ? ipv6Set.take(4).toList() : ipv6Set.toList();
    return {
      'ip': h.ip,
      'mac': h.mac,
      'interface': h.interface,
      'vendor': vendor,
      'upstreamIp': upstream.upstreamIp,
      'upstreamSource': upstream.source,
      'l2ClientCount': l2ClientCount,
      if (ipv6List.isNotEmpty) 'ipv6Addresses': ipv6List,
      if (includeEnrichment && info != null) ...{
        'hostname': info.hostname,
        'linkType': info.linkType,
        'realHardwareMac': info.realHardwareMac,
        'openPorts': info.openPorts,
        'latencyMs': info.latencyMs,
        'httpPageTitle': info.httpPageTitle,
        'httpServerHeader': info.httpServerHeader,
        'upnpFriendlyName': info.upnpFriendlyName,
        'upnpModelName': info.upnpModelName,
        'upnpManufacturer': info.upnpManufacturer,
        'extraForensicNote': info.extraForensicNote,
      },
    };
  }

  String _vendor(String mac) {
    try {
      return BridgeProtocol.sanitizeText(config.vendorLookup(mac), maxLength: 96);
    } catch (_) {
      return '';
    }
  }

  Future<WifiScanResult> _scanWifi() {
    return _wifiInflight ??= () async {
      WifiScanResult r;
      try {
        r = await wifiScanner.scan().timeout(const Duration(seconds: 30));
      } on TimeoutException {
        r = _wifi ?? WifiScanResult.unsupported('Wi-Fi scan timed out');
      } catch (_) {
        r = _wifi ?? WifiScanResult.unsupported('Wi-Fi scan failed');
      }
      _wifi = r;
      if (!_stopping && _http != null) {
        _snapshot = _buildSnapshot();
        _pushSnapshot();
      }
      return r;
    }()
        .whenComplete(() => _wifiInflight = null);
  }

  void _pushSnapshot() {
    if (_wsClients.isEmpty) return;
    final msg = jsonEncode(latestSnapshot);
    for (final ws in _wsClients.toList()) {
      if (ws.readyState == WebSocket.open) {
        try {
          ws.add(msg);
        } catch (_) {}
      }
    }
  }

  // -------------------------------------------------------------------------
  // HTTP
  // -------------------------------------------------------------------------

  Future<void> _handleGuarded(HttpRequest req) async {
    try {
      await _handle(req);
    } catch (e) {
      _log('Request handler error: ${e.runtimeType}');
      try {
        await _send(req, HttpStatus.internalServerError, 'INTERNAL_ERROR', closeConnection: true);
      } catch (_) {}
    }
  }

  Future<void> _send(HttpRequest req, int status, Object codeOrBody,
      {bool closeConnection = false, Map<String, String> headers = const {}}) async {
    final resp = req.response;
    try {
      resp.statusCode = status;
      resp.headers.contentType = ContentType.json;
      resp.headers.set(HttpHeaders.cacheControlHeader, 'no-store');
      resp.headers.set('X-Content-Type-Options', 'nosniff');
      headers.forEach(resp.headers.set);
      if (closeConnection) resp.persistentConnection = false;
      final body = codeOrBody is String ? {'ok': false, 'error': codeOrBody} : codeOrBody;
      resp.write(jsonEncode(body));
      await resp.close().timeout(const Duration(seconds: 5));
    } catch (_) {
      // client went away
    }
  }

  String? _header(HttpRequest req, String name) {
    try {
      return req.headers.value(name); // throws when the header is repeated → treated as missing
    } catch (_) {
      return null;
    }
  }

  /// Reads at most [expected] bytes (≤ [maxBytes]) within the read timeout.
  Future<(_BodyStatus, List<int>)> _readBody(
    HttpRequest req,
    int expected, {
    required int maxBytes,
  }) async {
    final done = Completer<(_BodyStatus, List<int>)>();
    final b = BytesBuilder(copy: false);
    late final StreamSubscription<List<int>> sub;
    sub = req.listen(
      (chunk) {
        if (b.length + chunk.length > expected || b.length + chunk.length > maxBytes) {
          sub.cancel();
          if (!done.isCompleted) done.complete((_BodyStatus.tooLarge, const <int>[]));
        } else {
          b.add(chunk);
        }
      },
      onDone: () {
        if (!done.isCompleted) done.complete((_BodyStatus.ok, b.takeBytes()));
      },
      onError: (Object _) {
        if (!done.isCompleted) done.complete((_BodyStatus.timeout, const <int>[]));
      },
      cancelOnError: true,
    );
    return done.future.timeout(config.requestReadTimeout, onTimeout: () {
      sub.cancel();
      return (_BodyStatus.timeout, const <int>[]);
    });
  }

  /// Streams a POST body directly into a chunked SHA-256 hasher without buffering
  /// the payload in RAM (prevents 2 MiB pre-auth memory amplification on `/api/throughput/upload`).
  Future<(_BodyStatus, String, int)> _streamBodySha256(
    HttpRequest req,
    int expected, {
    required int maxBytes,
  }) async {
    final done = Completer<(_BodyStatus, String, int)>();
    int total = 0;
    Digest? finalDigest;
    final digestSink = _SingleDigestSink((d) => finalDigest = d);
    final hashInput = sha256.startChunkedConversion(digestSink);
    late final StreamSubscription<List<int>> sub;
    sub = req.listen(
      (chunk) {
        if (total + chunk.length > expected || total + chunk.length > maxBytes) {
          sub.cancel();
          if (!done.isCompleted) done.complete((_BodyStatus.tooLarge, '', 0));
        } else {
          total += chunk.length;
          hashInput.add(chunk);
        }
      },
      onDone: () {
        hashInput.close();
        if (!done.isCompleted) {
          done.complete((_BodyStatus.ok, (finalDigest?.toString() ?? '').toUpperCase(), total));
        }
      },
      onError: (Object _) {
        if (!done.isCompleted) done.complete((_BodyStatus.timeout, '', 0));
      },
      cancelOnError: true,
    );
    return done.future.timeout(config.requestReadTimeout, onTimeout: () {
      sub.cancel();
      return (_BodyStatus.timeout, '', 0);
    });
  }

  Future<void> _handle(HttpRequest req) async {
    final remote = req.connectionInfo?.remoteAddress.address ?? '';
    if (!_isLanSource(remote)) {
      return _send(req, HttpStatus.forbidden, 'FORBIDDEN_SOURCE', closeConnection: true);
    }
    // Fail-closed CSRF guard: reject any request with Origin (even duplicated) or
    // disallowed/duplicated Sec-Fetch-Site headers.
    final originValues = req.headers['origin'];
    if (originValues != null && originValues.isNotEmpty) {
      return _send(req, HttpStatus.forbidden, 'FORBIDDEN_ORIGIN', closeConnection: true);
    }
    final secFetchValues = req.headers['sec-fetch-site'];
    if (secFetchValues != null && secFetchValues.isNotEmpty) {
      final invalidSecFetch = secFetchValues.length > 1 ||
          secFetchValues.any((raw) {
            final v = raw.trim().toLowerCase();
            return v.isNotEmpty && v != 'none' && v != 'same-origin';
          });
      if (invalidSecFetch) {
        return _send(req, HttpStatus.forbidden, 'FORBIDDEN_ORIGIN', closeConnection: true);
      }
    }
    if (!_httpLimiter.allow(remote)) {
      return _send(req, HttpStatus.tooManyRequests, 'RATE_LIMITED', closeConnection: true);
    }

    final method = req.method.toUpperCase();
    final path = req.uri.path;
    final hasBody = req.contentLength > 0 || req.headers.chunkedTransferEncoding;

    // 1. Cheap pre-body auth header validation (presence, timestamp skew, nonce syntax,
    //    signature syntax, and replay check) BEFORE allocating/reading any POST body.
    final precheck = _guard.precheckHeaders(headerLookup: (n) => _header(req, n));
    if (!precheck.ok) {
      _noteAuthFailure(remote, precheck.reason);
      final code = precheck == BridgeAuthResult.timestampSkew ? 'CLOCK_SKEW' : 'UNAUTHORIZED';
      return _send(req, HttpStatus.unauthorized, code, closeConnection: hasBody);
    }

    // 2. Bounded body read (POST only), Content-Length mandatory.
    //    For `/api/throughput/upload`, stream-hash in O(1) memory instead of buffering 2 MiB.
    List<int> body = const [];
    String? streamedBodySha256;
    int streamedByteCount = 0;
    if (method == 'POST') {
      final cl = req.contentLength;
      final maxBodyBytes = BridgeProtocol.maxBodyBytesForPath(path);
      if (cl < 0) return _send(req, HttpStatus.lengthRequired, 'LENGTH_REQUIRED', closeConnection: true);
      if (cl > maxBodyBytes) {
        return _send(req, HttpStatus.requestEntityTooLarge, 'PAYLOAD_TOO_LARGE', closeConnection: true);
      }
      final isLargeBody = cl > BridgeProtocol.maxRequestBodyBytes;
      if (isLargeBody && !_inflightLargeBodyIps.add(remote)) {
        return _send(req, HttpStatus.tooManyRequests, 'RATE_LIMITED', closeConnection: true);
      }
      try {
        if (cl > 0) {
          if (path == BridgeProtocol.pathThroughputUp) {
            final (status, digestHex, count) = await _streamBodySha256(req, cl, maxBytes: maxBodyBytes);
            if (status == _BodyStatus.tooLarge) {
              return _send(req, HttpStatus.requestEntityTooLarge, 'PAYLOAD_TOO_LARGE', closeConnection: true);
            }
            if (status == _BodyStatus.timeout) {
              return _send(req, HttpStatus.requestTimeout, 'REQUEST_TIMEOUT', closeConnection: true);
            }
            streamedBodySha256 = digestHex;
            streamedByteCount = count;
          } else {
            final (status, bytes) = await _readBody(req, cl, maxBytes: maxBodyBytes);
            if (status == _BodyStatus.tooLarge) {
              return _send(req, HttpStatus.requestEntityTooLarge, 'PAYLOAD_TOO_LARGE', closeConnection: true);
            }
            if (status == _BodyStatus.timeout) {
              return _send(req, HttpStatus.requestTimeout, 'REQUEST_TIMEOUT', closeConnection: true);
            }
            body = bytes;
          }
        }
      } finally {
        if (isLargeBody) _inflightLargeBodyIps.remove(remote);
      }
    } else if (hasBody) {
      return _send(req, HttpStatus.badRequest, 'BODY_NOT_ALLOWED', closeConnection: true);
    }

    // 3. HMAC + single-use nonce verification over the RAW bytes (or streamed SHA-256), before any parsing.
    final auth = _guard.verify(
      token: config.token,
      method: method,
      path: path,
      headerLookup: (n) => _header(req, n),
      bodyBytes: body,
      bodySha256Hex: streamedBodySha256,
    );
    if (!auth.ok) {
      _noteAuthFailure(remote, auth.reason);
      final code = auth == BridgeAuthResult.timestampSkew ? 'CLOCK_SKEW' : 'UNAUTHORIZED';
      return _send(req, HttpStatus.unauthorized, code);
    }

    // 4. Routing (only reachable when authenticated, so it is not an existence oracle).
    final allowed = _routes[path];
    if (allowed == null) return _send(req, HttpStatus.notFound, 'NOT_FOUND');
    if (!allowed.contains(method)) {
      return _send(req, HttpStatus.methodNotAllowed, 'METHOD_NOT_ALLOWED', headers: {'Allow': allowed.join(', ')});
    }

    switch (path) {
      case BridgeProtocol.pathStatus:
        return _send(req, HttpStatus.ok, {
          'ok': true,
          'protocol': bridgeProtocolId,
          'bridgeVersion': bridgeVersion,
          'bridgeHostname': config.hostname,
          'bridgePlatform': config.platformName,
          'hostCount': latestSnapshot['hostCount'],
          'tls': config.tls,
          'quarantineCount': _quarantine.count,
          'hasSyncedSurvey': _survey.hasSnapshot,
          'surveySubnetCount': _survey.subnetCount,
          'surveyWaypointCount': _survey.waypointCount,
        });
      case BridgeProtocol.pathArp:
        final forceRefresh = req.uri.queryParameters['refresh'] == '1';
        final now = DateTime.now();
        final cooldownOk = now.difference(_lastForcedArpRefresh) >= const Duration(seconds: 1);
        if (_snapshot == null || (forceRefresh && cooldownOk)) {
          if (forceRefresh) _lastForcedArpRefresh = now;
          await _refreshSnapshot();
        }
        return _send(req, HttpStatus.ok, latestSnapshot);
      case BridgeProtocol.pathWifi:
        final cached = _wifi;
        final fresh = cached != null && DateTime.now().toUtc().difference(cached.scannedAt) < config.wifiCacheTtl;
        final result = fresh ? cached : await _scanWifi();
        return _send(req, HttpStatus.ok, result.toJson());
      case BridgeProtocol.pathAirspace:
        final airspace = await _scanAirspaceCoalesced();
        return _send(req, HttpStatus.ok, airspace.toJson());
      case BridgeProtocol.pathQuarantine:
        return method == 'POST' ? _handleQuarantinePost(req, body) : _sendQuarantine(req);
      case BridgeProtocol.pathSurvey:
        return method == 'POST' ? _handleSurveyPost(req, body) : _sendSurvey(req);
      case BridgeProtocol.pathThroughputDown:
        return _handleThroughputDown(req);
      case BridgeProtocol.pathThroughputUp:
        return _handleThroughputUp(req, streamedBodySha256 != null ? streamedByteCount : body.length);
      case BridgeProtocol.pathWs:
        return _handleWebSocket(req);
    }
  }

  Future<AirspaceScanResult> _scanAirspaceCoalesced() {
    final cached = _airspace;
    if (cached != null && DateTime.now().difference(_airspaceAt) < const Duration(seconds: 5)) {
      return Future<AirspaceScanResult>.value(cached);
    }
    return _airspaceInflight ??= () async {
      final knownBssids = <String>{
        for (final n in _wifi?.networks ?? const <WifiNetwork>[])
          if (Ipv4.normalizeMac(n.bssid).isNotEmpty) Ipv4.normalizeMac(n.bssid),
        for (final h in _arp)
          if (h.ip == _gateway.ip && Ipv4.normalizeMac(h.mac).isNotEmpty) Ipv4.normalizeMac(h.mac),
      };
      final result = await airspaceScanner.scan(
        knownApBssids: knownBssids,
        vendorLookup: _vendor,
      );
      _airspace = result;
      _airspaceAt = DateTime.now();
      return result;
    }()
        .whenComplete(() => _airspaceInflight = null);
  }

  void _noteAuthFailure(String remote, String reason) {
    _authFailures++;
    final now = DateTime.now();
    if (now.difference(_lastAuthLog) >= const Duration(seconds: 10)) {
      _log('Rejected $_authFailures unauthenticated request(s); latest from $remote ($reason).');
      _authFailures = 0;
      _lastAuthLog = now;
    }
  }

  // -------------------------------------------------------------------------
  // Quarantine List
  // -------------------------------------------------------------------------

  Future<void> _sendQuarantine(HttpRequest req) async {
    final entries = await _quarantine.list();
    return _send(req, HttpStatus.ok, {'ok': true, 'entries': entries.map((e) => e.toJson()).toList()});
  }

  Future<void> _sendSurvey(HttpRequest req) async {
    return _send(req, HttpStatus.ok, {
      'ok': true,
      'hasSurvey': _survey.hasSnapshot,
      'project': _survey.current?.toJson(),
    });
  }

  Future<void> _handleThroughputDown(HttpRequest req) async {
    final rawBytes = req.uri.queryParameters['bytes'];
    final int requestedBytes;
    if (rawBytes == null || rawBytes.trim().isEmpty) {
      requestedBytes = BridgeProtocol.defaultThroughputDownloadBytes;
    } else {
      final parsed = int.tryParse(rawBytes.trim());
      if (parsed == null || parsed < 0) {
        return _send(req, HttpStatus.badRequest, 'INVALID_BYTES');
      }
      if (parsed > BridgeProtocol.maxThroughputDownloadBytes) {
        return _send(req, HttpStatus.requestEntityTooLarge, 'PAYLOAD_TOO_LARGE');
      }
      requestedBytes = parsed;
    }

    final resp = req.response;
    try {
      resp.statusCode = HttpStatus.ok;
      resp.headers.contentType = ContentType.binary;
      resp.headers.contentLength = requestedBytes;
      resp.headers.set(HttpHeaders.cacheControlHeader, 'no-store');
      resp.headers.set('X-Content-Type-Options', 'nosniff');
      resp.headers.set('X-LanKinetix-Throughput-Bytes', '$requestedBytes');
      int remaining = requestedBytes;
      int chunksSinceFlush = 0;
      while (remaining > 0) {
        final take = remaining >= _throughputChunk.length ? _throughputChunk.length : remaining;
        resp.add(take == _throughputChunk.length
            ? _throughputChunk
            : Uint8List.sublistView(_throughputChunk, 0, take));
        remaining -= take;
        chunksSinceFlush++;
        if (chunksSinceFlush >= 4 && remaining > 0) {
          await resp.flush().timeout(const Duration(seconds: 10));
          chunksSinceFlush = 0;
        }
      }
      await resp.close().timeout(const Duration(seconds: 10));
    } catch (_) {
      // client went away
    }
  }

  Future<void> _handleThroughputUp(HttpRequest req, int receivedBytes) async {
    // Discard uploaded benchmark bytes immediately without touching disk.
    return _send(req, HttpStatus.ok, {
      'ok': true,
      'receivedBytes': receivedBytes,
      'serverTsMs': DateTime.now().millisecondsSinceEpoch,
    });
  }

  Future<void> _handleSurveyPost(HttpRequest req, List<int> body) async {
    Object? json;
    try {
      json = jsonDecode(utf8.decode(body));
    } catch (_) {
      return _send(req, HttpStatus.badRequest, 'BODY_NOT_JSON');
    }
    String code = 'BAD_REQUEST';
    final parsed = SiteSurveyProjectSnapshot.parse(json, onError: (c) => code = c);
    if (parsed == null) {
      return _send(req, HttpStatus.badRequest, code);
    }
    try {
      await _survey.save(parsed);
    } on FormatException {
      return _send(req, HttpStatus.requestEntityTooLarge, 'PAYLOAD_TOO_LARGE');
    }
    _log(
      'Site Survey Project synced: ${parsed.scannedSubnets.length} subnet(s), '
      '${parsed.zoneSurveyWaypoints.length} walk-test zone(s) from '
      '${parsed.sourcePlatform.isEmpty ? 'client' : parsed.sourcePlatform}.',
    );
    return _send(req, HttpStatus.ok, {
      'ok': true,
      'savedAt': parsed.exportedAt.toUtc().toIso8601String(),
      'subnetCount': parsed.scannedSubnets.length,
      'waypointCount': parsed.zoneSurveyWaypoints.length,
      'labelCount': parsed.customDeviceLabels.length,
    });
  }

  Future<void> _handleQuarantinePost(HttpRequest req, List<int> body) async {
    Object? json;
    try {
      json = jsonDecode(utf8.decode(body));
    } catch (_) {
      return _send(req, HttpStatus.badRequest, 'BODY_NOT_JSON');
    }
    String code = 'BAD_REQUEST';
    final r = QuarantineRequest.parse(json, onError: (c) => code = c);
    if (r == null) return _send(req, HttpStatus.badRequest, code);

    if (r.action == 'add') {
      if (await _isProtectedInfrastructure(r)) {
        return _send(req, HttpStatus.forbidden, 'PROTECTED_INFRASTRUCTURE');
      }
      final res = await _quarantine.add(r);
      switch (res) {
        case QuarantineAddResult.full:
          return _send(req, 507, 'QUARANTINE_LIST_FULL');
        case QuarantineAddResult.expiresInPast:
          return _send(req, HttpStatus.badRequest, 'EXPIRES_IN_PAST');
        case QuarantineAddResult.added:
        case QuarantineAddResult.updated:
          _log('Quarantine List: ${res.name} ${r.ip}${r.mac.isEmpty ? '' : ' (${r.mac})'}'
              '${r.expiresAt == null ? '' : ' until ${r.expiresAt!.toIso8601String()}'} (record only; enforce on your router)');
      }
    } else {
      if (await _quarantine.remove(r.ip)) _log('Quarantine List: removed ${r.ip}');
    }
    return _sendQuarantine(req);
  }

  /// The bridge host itself and the OS default gateway can never be quarantined.
  /// Attribute-based (routing table + ARP), never IP-suffix or literal-MAC based.
  Future<bool> _isProtectedInfrastructure(QuarantineRequest r) async {
    if (r.ip == config.advertisedIp || _localIps.contains(r.ip)) return true;
    final gw = await _currentGateway();
    if (!gw.isKnown) return false;
    if (r.ip == gw.ip) return true;
    String gwMac = '';
    for (final e in _arp) {
      if (e.ip == gw.ip) gwMac = e.mac;
    }
    if (gwMac.isEmpty) return false;
    if (r.mac.isNotEmpty && r.mac == gwMac) return true;
    // Another IP alias currently answering with the gateway's MAC is the gateway too.
    return _arp.any((e) => e.ip == r.ip && e.mac == gwMac);
  }

  // -------------------------------------------------------------------------
  // WebSocket
  // -------------------------------------------------------------------------

  Future<void> _handleWebSocket(HttpRequest req) async {
    if (!WebSocketTransformer.isUpgradeRequest(req)) {
      return _send(req, HttpStatus.upgradeRequired, 'UPGRADE_REQUIRED');
    }
    if (_wsClients.length + _wsPending >= config.maxWebSocketClients) {
      return _send(req, HttpStatus.serviceUnavailable, 'TOO_MANY_WEBSOCKETS', closeConnection: true);
    }
    _wsPending++;
    WebSocket ws;
    try {
      // Compression off: avoids decompression-bomb amplification on inbound frames.
      ws = await WebSocketTransformer.upgrade(req, compression: CompressionOptions.compressionOff);
    } catch (_) {
      return;
    } finally {
      _wsPending--;
    }
    if (_stopping) {
      try {
        await ws.close(WebSocketStatus.goingAway).timeout(const Duration(seconds: 1));
      } catch (_) {}
      return;
    }
    _wsClients.add(ws);
    ws.pingInterval = const Duration(seconds: 20);
    final limiter = _RateLimiter(30, const Duration(seconds: 10), maxKeys: 1);
    try {
      ws.add(jsonEncode(latestSnapshot));
    } catch (_) {}
    ws.listen(
      (msg) {
        final size = msg is String ? utf8.encode(msg).length : (msg as List<int>).length;
        if (size > config.maxWebSocketMessageBytes) {
          ws.close(WebSocketStatus.messageTooBig, 'MESSAGE_TOO_BIG');
          return;
        }
        if (!limiter.allow('ws')) {
          ws.close(WebSocketStatus.policyViolation, 'RATE_LIMITED');
          return;
        }
        if (msg is! String) return;
        try {
          final parsed = jsonDecode(msg);
          if (parsed is Map && parsed['type'] == 'ping') {
            ws.add(jsonEncode({'type': 'pong', 'ts': DateTime.now().millisecondsSinceEpoch}));
          }
        } catch (_) {
          // ignore non-JSON text frames
        }
      },
      onDone: () => _wsClients.remove(ws),
      onError: (Object _) => _wsClients.remove(ws),
      cancelOnError: true,
    );
  }
}

class _SingleDigestSink implements Sink<Digest> {
  final void Function(Digest digest) _onDigest;
  _SingleDigestSink(this._onDigest);

  @override
  void add(Digest data) => _onDigest(data);

  @override
  void close() {}
}
