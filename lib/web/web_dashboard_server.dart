/// LanKinetix Self-Hosted Docker Web UI Server (`lankinetix web`).
///
/// Serves a lightweight, zero-CDN, strict-CSP LAN monitoring dashboard backed by
/// [McpLanBackend] (`DefaultCliMcpBackend`) with permanent Hardware Safe-Mode
/// (TCP 8080, 8081, 9100–9102 quarantined), automatic diff timeline logging,
/// optional Companion L2 Bridge QR pairing panel, CSPRNG session auth + CSRF
/// synchronizer tokens, and per-IP rate limiting.
///
/// Strictly free-tier companion scope (never cannibalises paid Desktop/Commercial):
/// - Live LAN inventory, offline OUI lookup, Safe-Mode badges, IPv6 count, diff timeline, QR bridge.
/// - No 3D topology, no 1 Hz walk-test, no floorplan heatmaps, no white-label PDFs.
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:qr/qr.dart';

import '../bridge/bridge_credentials.dart';
import '../cli/mcp_server.dart';
import '../cli/standalone_cli.dart' show computeLanHostDiff;
import '../shared/ipv4.dart';
import '../shared/safe_mode_catalog.dart';
import 'web_dashboard_assets.dart';
import 'web_dashboard_media.dart';

/// Optional Companion L2 Bridge pairing metadata surfaced inside the Web UI QR drawer.
class WebBridgePairingInfo {
  final String endpoint;
  final String pairingUri;
  final String certFingerprintShort;

  const WebBridgePairingInfo({
    required this.endpoint,
    required this.pairingUri,
    required this.certFingerprintShort,
  });

  Map<String, dynamic> toJson() {
    final qr = QrCode.fromData(data: pairingUri, errorCorrectLevel: QrErrorCorrectLevel.M);
    final qrImg = QrImage(qr);
    final rows = <String>[];
    for (int y = 0; y < qrImg.moduleCount; y++) {
      final buf = StringBuffer();
      for (int x = 0; x < qrImg.moduleCount; x++) {
        buf.write(qrImg.isDark(y, x) ? '1' : '0');
      }
      rows.add(buf.toString());
    }
    return <String, dynamic>{
      'enabled': true,
      'endpoint': endpoint,
      'certFingerprintShort': certFingerprintShort,
      'qr': <String, dynamic>{
        'size': qrImg.moduleCount,
        'rows': rows,
      },
    };
  }
}

/// Configuration for [LanKinetixWebDashboardServer].
class WebDashboardConfig {
  final InternetAddress bindAddress;
  final int port;
  final Directory configDir;
  final Duration scanInterval;

  /// Optional plaintext access secret (from `LANKINETIX_WEB_PASS` env var).
  /// Never hardcoded; when null and [requireAuth] is true, a random CSPRNG startup
  /// token is generated and hashed with a per-instance salt.
  final String? passwordSecret;
  final bool requireAuth;
  final bool runInitialScan;
  final String siteName;
  final WebBridgePairingInfo? bridgePairing;
  final DateTime Function()? clock;
  final int maxApiRequestsPerMinute;
  final int maxLoginAttemptsPerMinute;
  final int maxEvents;

  WebDashboardConfig({
    InternetAddress? bindAddress,
    this.port = 8788,
    required this.configDir,
    this.scanInterval = const Duration(seconds: 300),
    this.passwordSecret,
    this.requireAuth = true,
    this.runInitialScan = true,
    String siteName = '',
    this.bridgePairing,
    this.clock,
    this.maxApiRequestsPerMinute = 120,
    this.maxLoginAttemptsPerMinute = 10,
    this.maxEvents = 250,
  })  : bindAddress = bindAddress ?? InternetAddress.loopbackIPv4,
        siteName = sanitizeWebSiteName(siteName);
}

class _WebSession {
  final String id;
  final String csrfToken;
  final DateTime createdAt;
  DateTime lastActiveAt;

  _WebSession({
    required this.id,
    required this.csrfToken,
    required this.createdAt,
    required this.lastActiveAt,
  });
}

class _SlidingRateLimiter {
  final int maxHits;
  final Duration window;
  final DateTime Function() clock;
  final Map<String, List<DateTime>> _hits = <String, List<DateTime>>{};

  _SlidingRateLimiter({
    required this.maxHits,
    required this.window,
    required this.clock,
  });

  bool allow(String key) {
    final now = clock();
    final cutoff = now.subtract(window);
    final bucket = _hits.putIfAbsent(key, () => <DateTime>[]);
    bucket.removeWhere((t) => t.isBefore(cutoff));
    if (bucket.length >= maxHits) return false;
    bucket.add(now);
    if (_hits.length > 256) {
      _hits.removeWhere((_, v) => v.isEmpty || v.last.isBefore(cutoff));
    }
    return true;
  }
}

/// Self-hosted LAN monitoring HTTP server (`lankinetix web`).
class LanKinetixWebDashboardServer {
  static const String _sessionCookieName = 'lk_web_session';
  static const String _preLoginCsrfCookieName = 'lk_web_pre_csrf';
  static const Duration _sessionMaxAge = Duration(hours: 8);
  static const Duration _sessionIdleTimeout = Duration(hours: 2);
  static const int _maxSessions = 64;
  static const int _maxBodyBytes = 4096;
  static const int _maxEventsFileBytes = 512 * 1024;
  static const int _maxAuthFileBytes = 16 * 1024;
  static const int _kdfIterations = 30000;
  static const int _minPasswordLength = 12;
  static const int _maxPasswordLength = 128;

  static const String strictCsp =
      "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
      "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

  final WebDashboardConfig config;
  final McpLanBackend backend;
  final Random _rng = Random.secure();
  final DateTime Function() _clock;

  HttpServer? _server;
  Timer? _intervalTimer;
  Future<void>? _inFlightScan;

  Uint8List _secretSalt = Uint8List(0);
  Uint8List _secretHash = Uint8List(0);
  int _secretIterations = _kdfIterations;
  String? _generatedStartupToken;
  bool _passwordManagedByEnv = false;
  bool _hasPersistedPassword = false;
  final Map<String, _WebSession> _sessions = <String, _WebSession>{};
  final Map<String, DateTime> _preLoginCsrfTokens = <String, DateTime>{};
  late final _SlidingRateLimiter _apiLimiter;
  late final _SlidingRateLimiter _loginLimiter;

  // Live in-memory snapshot + diff timeline
  String _subnetCidr = '';
  String _gatewayIp = '';
  String _gatewayMac = '';
  bool _clientIsolationDetected = false;
  String? _lastWarning;
  String? _scannedAt;
  int _ipv6NeighborCount = 0;
  int _ouiDatabaseSize = 40399;
  List<Map<String, dynamic>> _hosts = const <Map<String, dynamic>>[];
  final List<Map<String, dynamic>> _events = <Map<String, dynamic>>[];
  Map<String, dynamic> _scanProgress = const <String, dynamic>{
    'active': false,
    'stage': 'Idle',
    'percent': 0,
    'hostsDiscovered': 0,
    'hostsEnriched': 0,
    'safeModeCount': 0,
    'ipv6Count': 0,
    'latestHost': '',
    'elapsedMs': 0,
  };

  LanKinetixWebDashboardServer({
    required this.config,
    required this.backend,
  }) : _clock = config.clock ?? (() => DateTime.now().toUtc()) {
    _apiLimiter = _SlidingRateLimiter(
      maxHits: config.maxApiRequestsPerMinute,
      window: const Duration(minutes: 1),
      clock: _clock,
    );
    _loginLimiter = _SlidingRateLimiter(
      maxHits: config.maxLoginAttemptsPerMinute,
      window: const Duration(minutes: 1),
      clock: _clock,
    );
    _secretSalt = _randomBytes(16);
    if (config.requireAuth) {
      final provided = (config.passwordSecret ?? '').trim();
      if (provided.isNotEmpty) {
        _passwordManagedByEnv = true;
        _secretHash = _deriveKey(provided, _secretSalt, iterations: _kdfIterations);
      } else {
        final effective = _generateStartupToken();
        _generatedStartupToken = effective;
        _secretHash = _deriveKey(effective, _secretSalt, iterations: _kdfIterations);
      }
    }
  }

  /// Auto-generated startup token when `requireAuth` is true, no `LANKINETIX_WEB_PASS`
  /// was supplied, and no persisted `web_auth.json` exists yet.
  String? get generatedStartupToken => _generatedStartupToken;

  /// True when authentication is backed by a saved `web_auth.json` password hash.
  bool get hasPersistedPassword => _hasPersistedPassword;

  /// True when authentication is locked to `LANKINETIX_WEB_PASS` from the environment.
  bool get passwordManagedByEnv => _passwordManagedByEnv;

  int get port => _server?.port ?? config.port;
  bool get isRunning => _server != null;

  Uint8List _randomBytes(int len) {
    final out = Uint8List(len);
    for (int i = 0; i < len; i++) {
      out[i] = _rng.nextInt(256);
    }
    return out;
  }

  String _randomHex(int bytes) {
    final raw = _randomBytes(bytes);
    final sb = StringBuffer();
    for (final b in raw) {
      sb.write(b.toRadixString(16).padLeft(2, '0'));
    }
    return sb.toString();
  }

  String _generateStartupToken() {
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
    final sb = StringBuffer();
    for (int i = 0; i < 24; i++) {
      sb.write(alphabet[_rng.nextInt(alphabet.length)]);
    }
    return sb.toString();
  }

  /// PBKDF2-HMAC-SHA256 key derivation (pure Dart via `package:crypto`) so secrets
  /// are never held in plaintext in memory or compared naively.
  // TODO(security): Replace with Argon2id if a pure-Dart audited dependency is later added;
  // local LAN dashboard uses single-instance salted PBKDF2-HMAC-SHA256 + login rate limiting.
  // TODO(security): Local air-gapped container omits OAuth/MFA/breached-password API checks
  // intentionally to preserve zero-cloud Strict LAN-Only operation.
  static Uint8List _deriveKey(String secret, Uint8List salt, {int iterations = _kdfIterations}) {
    final hmac = Hmac(sha256, utf8.encode(secret));
    final block = Uint8List(salt.length + 4)
      ..setRange(0, salt.length, salt)
      ..[salt.length + 3] = 1;
    var u = Uint8List.fromList(hmac.convert(block).bytes);
    final out = Uint8List.fromList(u);
    for (int i = 1; i < iterations; i++) {
      u = Uint8List.fromList(hmac.convert(u).bytes);
      for (int j = 0; j < out.length; j++) {
        out[j] ^= u[j];
      }
    }
    return out;
  }

  static String _bytesToHex(List<int> bytes) {
    final sb = StringBuffer();
    for (final b in bytes) {
      sb.write(b.toRadixString(16).padLeft(2, '0'));
    }
    return sb.toString();
  }

  static Uint8List? _hexToBytes(String hex) {
    final clean = hex.trim();
    if (clean.isEmpty || clean.length.isOdd) return null;
    final out = Uint8List(clean.length ~/ 2);
    for (int i = 0; i < out.length; i++) {
      final v = int.tryParse(clean.substring(i * 2, i * 2 + 2), radix: 16);
      if (v == null) return null;
      out[i] = v;
    }
    return out;
  }

  static bool _constantTimeEquals(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    int diff = 0;
    for (int i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  static bool _constantTimeEqualsString(String a, String b) =>
      _constantTimeEquals(utf8.encode(a), utf8.encode(b));

  Future<void> start() async {
    if (_server != null) return;
    if (config.requireAuth && !_passwordManagedByEnv) {
      await _loadPersistedAuth();
    }
    await _loadPersistedEvents();
    _server = await HttpServer.bind(config.bindAddress, config.port);
    _server!.idleTimeout = const Duration(seconds: 30);
    _server!.listen(
      (req) => unawaited(_handleRequest(req)),
      onError: (_) {},
    );

    if (config.runInitialScan) {
      unawaited(triggerScan());
    }
    if (config.scanInterval > Duration.zero) {
      _intervalTimer = Timer.periodic(config.scanInterval, (_) {
        unawaited(triggerScan());
      });
    }
  }

  Future<void> stop() async {
    _intervalTimer?.cancel();
    _intervalTimer = null;
    final srv = _server;
    _server = null;
    if (srv != null) {
      await srv.close(force: true);
    }
    _sessions.clear();
    _preLoginCsrfTokens.clear();
  }

  /// Triggers an in-flight-deduplicated LAN sweep and records diff timeline events.
  Future<void> triggerScan() {
    final existing = _inFlightScan;
    if (existing != null) return existing;
    final future = _executeScan();
    _inFlightScan = future;
    future.whenComplete(() {
      if (identical(_inFlightScan, future)) {
        _inFlightScan = null;
      }
    });
    return future;
  }

  Future<void> _executeScan() async {
    final sw = Stopwatch()..start();
    _scanProgress = <String, dynamic>{
      'active': true,
      'stage': 'Starting local subnet sweep…',
      'percent': 6,
      'hostsDiscovered': 0,
      'hostsEnriched': 0,
      'safeModeCount': 0,
      'ipv6Count': 0,
      'latestHost': '',
      'elapsedMs': 0,
    };
    try {
      final result = backend is DefaultCliMcpBackend
          ? await (backend as DefaultCliMcpBackend).scanSubnetWithProgress(
              onProgress: (p) {
                _scanProgress = <String, dynamic>{
                  'active': true,
                  ...p,
                };
              },
            )
          : await backend.scanSubnet();
      final rawHosts = (result['hosts'] as List? ?? const <dynamic>[])
          .whereType<Map>()
          .map((m) => Map<String, dynamic>.from(m))
          .toList();

      final enrichedHosts = rawHosts.map(_annotateSafeMode).toList();
      final previousHosts = _hosts;
      final hadPrevious = _scannedAt != null;

      _subnetCidr = (result['subnetCidr'] ?? '').toString();
      _gatewayIp = (result['gatewayIp'] ?? '').toString();
      _gatewayMac = (result['gatewayMac'] ?? '').toString();
      _clientIsolationDetected = result['clientIsolationDetected'] == true;
      _lastWarning = result['arpSweepWarning']?.toString();
      _scannedAt = (result['scannedAt'] ?? _clock().toIso8601String()).toString();
      _ipv6NeighborCount = (result['ipv6NeighborCount'] as num?)?.toInt() ?? 0;
      _hosts = enrichedHosts;

      try {
        final ouiProbe = await backend.lookupOui('00:03:93:00:00:00');
        final dbSize = (ouiProbe['ouiDatabaseSize'] as num?)?.toInt();
        if (dbSize != null && dbSize > 0) _ouiDatabaseSize = dbSize;
      } catch (_) {}

      if (hadPrevious) {
        final diff = computeLanHostDiff(previousHosts, enrichedHosts);
        if (diff.hasChanges) {
          final ts = _clock().toIso8601String();
          for (final h in diff.added) {
            _appendEvent(<String, dynamic>{
              'kind': 'joined',
              'timestamp': ts,
              'ip': (h['ip'] ?? '').toString(),
              'mac': (h['realHardwareMac'] ?? h['mac'] ?? '').toString(),
              'vendor': (h['vendor'] ?? '').toString(),
              'label': _hostDisplayLabel(h),
            });
          }
          for (final h in diff.removed) {
            _appendEvent(<String, dynamic>{
              'kind': 'left',
              'timestamp': ts,
              'ip': (h['ip'] ?? '').toString(),
              'mac': (h['realHardwareMac'] ?? h['mac'] ?? '').toString(),
              'vendor': (h['vendor'] ?? '').toString(),
              'label': _hostDisplayLabel(h),
            });
          }
          for (final c in diff.ipChanged) {
            _appendEvent(<String, dynamic>{
              'kind': 'ip_changed',
              'timestamp': ts,
              'ip': c.currentIp,
              'previousIp': c.previousIp,
              'mac': c.mac,
              'vendor': (c.host['vendor'] ?? '').toString(),
              'label': _hostDisplayLabel(c.host),
            });
          }
          await _persistEvents();
        }
      }
      final safeFinal = enrichedHosts.where((h) => h['safeModeProtected'] == true).length;
      _scanProgress = <String, dynamic>{
        'active': false,
        'stage': 'Sweep complete',
        'percent': 100,
        'hostsDiscovered': enrichedHosts.length,
        'hostsEnriched': enrichedHosts.length,
        'safeModeCount': safeFinal,
        'ipv6Count': _ipv6NeighborCount,
        'latestHost': '',
        'elapsedMs': sw.elapsedMilliseconds,
      };
    } catch (_) {
      _lastWarning = 'Last scan could not complete cleanly; previous inventory preserved.';
      _scanProgress = <String, dynamic>{
        'active': false,
        'stage': 'Scan error',
        'percent': 0,
        'hostsDiscovered': _hosts.length,
        'hostsEnriched': _hosts.length,
        'safeModeCount': _hosts.where((h) => h['safeModeProtected'] == true).length,
        'ipv6Count': _ipv6NeighborCount,
        'latestHost': '',
        'elapsedMs': sw.elapsedMilliseconds,
      };
    }
  }

  static String _hostDisplayLabel(Map<String, dynamic> h) {
    final hostname = (h['hostname'] ?? '').toString().trim();
    if (hostname.isNotEmpty) return hostname;
    final upnp = (h['upnpFriendlyName'] ?? '').toString().trim();
    if (upnp.isNotEmpty) return upnp;
    final ip = (h['ip'] ?? '').toString().trim();
    return ip.isNotEmpty ? ip : (h['mac'] ?? 'Device').toString();
  }

  static Map<String, dynamic> _annotateSafeMode(Map<String, dynamic> host) {
    final vendor = (host['vendor'] ?? '').toString();
    final hostname = (host['hostname'] ?? '').toString();
    final upnp = (host['upnpFriendlyName'] ?? '').toString();
    final model = (host['upnpModelName'] ?? '').toString();
    final ports = (host['openPorts'] as List? ?? const <dynamic>[])
        .whereType<num>()
        .map((n) => n.toInt())
        .toList();

    final lowerVendor = vendor.trim().toLowerCase();
    final isApple = lowerVendor.contains('apple');
    final isDedicatedVendor = SafeModeCatalog.matchesDedicatedVendor(vendor);
    final isHpVendor = SafeModeCatalog.hpVendorKeywords.any((kw) => lowerVendor.contains(kw));
    final isHpPrinterHostname = RegExp(r'^(?:hp|npi)[0-9a-f]{4,}\b', caseSensitive: false).hasMatch(hostname.trim());
    final isHpPrinter = isHpVendor && (ports.contains(631) || isHpPrinterHostname);
    final isSensitiveLabel = !isApple &&
        (SafeModeCatalog.isSensitiveBridgeLabel(hostname) ||
            SafeModeCatalog.isSensitiveBridgeLabel(upnp) ||
            SafeModeCatalog.isSensitiveBridgeLabel(model));

    final protected = isDedicatedVendor || isHpPrinter || isSensitiveLabel;
    String reason = '';
    if (isDedicatedVendor) {
      reason = 'Protected Printer / EPOS OUI ($vendor)';
    } else if (isHpPrinter) {
      reason = 'Protected HP Network Printer';
    } else if (isSensitiveLabel) {
      reason = 'Protected Printer / EPOS Device Label';
    }

    return <String, dynamic>{
      ...host,
      'safeModeProtected': protected,
      if (reason.isNotEmpty) 'safeModeReason': reason,
    };
  }

  void _appendEvent(Map<String, dynamic> event) {
    _events.insert(0, event);
    if (_events.length > config.maxEvents) {
      _events.removeRange(config.maxEvents, _events.length);
    }
  }

  Future<File> _authFile() async {
    final dirPath = config.configDir.path;
    await refuseSymlinkPathAndAncestors(dirPath, 'config directory');
    final cleanDir = dirPath.endsWith(Platform.pathSeparator) && dirPath.length > 1
        ? dirPath.substring(0, dirPath.length - 1)
        : dirPath;
    final filePath = '$cleanDir${Platform.pathSeparator}web_auth.json';
    await refuseSymlinkPathAndAncestors(filePath, 'web_auth.json');
    return File(filePath);
  }

  Future<void> _loadPersistedAuth() async {
    try {
      final f = await _authFile();
      if (!await f.exists()) return;
      final len = await f.length();
      if (len <= 0 || len > _maxAuthFileBytes) return;
      final decoded = jsonDecode(await f.readAsString());
      if (decoded is! Map) return;
      if (decoded['kdf'] != 'pbkdf2-hmac-sha256') return;
      final iterations = (decoded['iterations'] as num?)?.toInt() ?? 0;
      if (iterations < 10000 || iterations > 500000) return;
      final salt = _hexToBytes((decoded['saltHex'] ?? '').toString());
      final hash = _hexToBytes((decoded['hashHex'] ?? '').toString());
      if (salt == null || salt.length < 16 || hash == null || hash.length != 32) return;
      _secretSalt = salt;
      _secretHash = hash;
      _secretIterations = iterations;
      _hasPersistedPassword = true;
      _generatedStartupToken = null;
    } catch (_) {}
  }

  Future<void> _savePersistedPassword(String newPassword) async {
    if (!await config.configDir.exists()) {
      await config.configDir.create(recursive: true);
    }
    final newSalt = _randomBytes(16);
    final newHash = _deriveKey(newPassword, newSalt, iterations: _kdfIterations);
    final f = await _authFile();
    final payload = jsonEncode(<String, dynamic>{
      'version': 1,
      'kdf': 'pbkdf2-hmac-sha256',
      'iterations': _kdfIterations,
      'saltHex': _bytesToHex(newSalt),
      'hashHex': _bytesToHex(newHash),
      'updatedAt': _clock().toIso8601String(),
    });
    await writeSecretFileAtomic(f, utf8.encode('$payload\n'));
    _secretSalt = newSalt;
    _secretHash = newHash;
    _secretIterations = _kdfIterations;
    _hasPersistedPassword = true;
    _generatedStartupToken = null;
  }

  Future<File> _eventsFile() async {
    final dirPath = config.configDir.path;
    await refuseSymlinkPathAndAncestors(dirPath, 'config directory');
    final cleanDir = dirPath.endsWith(Platform.pathSeparator) && dirPath.length > 1
        ? dirPath.substring(0, dirPath.length - 1)
        : dirPath;
    final filePath = '$cleanDir${Platform.pathSeparator}web_events.jsonl';
    await refuseSymlinkPathAndAncestors(filePath, 'web_events.jsonl');
    return File(filePath);
  }

  Future<void> _loadPersistedEvents() async {
    try {
      final f = await _eventsFile();
      if (!await f.exists()) return;
      final len = await f.length();
      if (len <= 0 || len > _maxEventsFileBytes) return;
      final lines = await f.readAsLines();
      _events.clear();
      for (final line in lines) {
        if (line.trim().isEmpty) continue;
        try {
          final decoded = jsonDecode(line);
          if (decoded is Map) {
            _events.add(Map<String, dynamic>.from(decoded));
            if (_events.length >= config.maxEvents) break;
          }
        } catch (_) {}
      }
    } catch (_) {}
  }

  Future<void> _persistEvents() async {
    try {
      if (!await config.configDir.exists()) {
        await config.configDir.create(recursive: true);
      }
      final f = await _eventsFile();
      final buf = StringBuffer();
      for (final ev in _events.take(config.maxEvents)) {
        buf.writeln(jsonEncode(ev));
      }
      await f.writeAsString(buf.toString(), flush: true);
      if (!Platform.isWindows) {
        try {
          await Process.run('chmod', <String>['600', f.path]);
        } catch (_) {}
      }
    } catch (_) {}
  }

  void _applySecurityHeaders(HttpResponse res, {required String contentType, bool noStore = true}) {
    res.headers.set(HttpHeaders.contentTypeHeader, contentType);
    res.headers.set('Content-Security-Policy', strictCsp);
    res.headers.set('X-Content-Type-Options', 'nosniff');
    res.headers.set('X-Frame-Options', 'DENY');
    res.headers.set('Referrer-Policy', 'no-referrer');
    res.headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
    if (noStore) {
      res.headers.set('Cache-Control', 'no-store');
    }
  }

  Future<void> _sendJson(HttpResponse res, int statusCode, Map<String, dynamic> payload) async {
    res.statusCode = statusCode;
    _applySecurityHeaders(res, contentType: 'application/json; charset=utf-8');
    res.write(jsonEncode(payload));
    await res.close();
  }

  Map<String, String> _parseCookies(HttpRequest req) {
    final map = <String, String>{};
    for (final c in req.cookies) {
      map[c.name] = c.value;
    }
    return map;
  }

  String _cookieHeader(String name, String value, {int? maxAgeSeconds, required bool isHttps}) {
    // TODO(security): Browsers reject `Secure` and `__Host-` cookies on plain RFC 1918 LAN HTTP.
    // Automatically attach `Secure` whenever served over HTTPS or behind a TLS reverse proxy.
    final parts = <String>[
      '$name=$value',
      'Path=/',
      'HttpOnly',
      'SameSite=Strict',
      if (isHttps) 'Secure',
      if (maxAgeSeconds != null) 'Max-Age=$maxAgeSeconds',
    ];
    return parts.join('; ');
  }

  bool _isHttpsRequest(HttpRequest req) {
    if (req.requestedUri.scheme == 'https') return true;
    final xfProto = (req.headers.value('x-forwarded-proto') ?? '').toLowerCase().trim();
    return xfProto == 'https';
  }

  _WebSession? _resolveSession(HttpRequest req) {
    final cookies = _parseCookies(req);
    final sid = cookies[_sessionCookieName];
    if (sid == null || sid.isEmpty) return null;
    final session = _sessions[sid];
    if (session == null) return null;
    final now = _clock();
    if (now.difference(session.createdAt) > _sessionMaxAge ||
        now.difference(session.lastActiveAt) > _sessionIdleTimeout) {
      _sessions.remove(sid);
      return null;
    }
    session.lastActiveAt = now;
    return session;
  }

  _WebSession _createSession() {
    final now = _clock();
    _sessions.removeWhere((_, s) =>
        now.difference(s.createdAt) > _sessionMaxAge ||
        now.difference(s.lastActiveAt) > _sessionIdleTimeout);
    while (_sessions.length >= _maxSessions) {
      final oldestKey = _sessions.keys.first;
      _sessions.remove(oldestKey);
    }
    final session = _WebSession(
      id: _randomHex(32),
      csrfToken: _randomHex(32),
      createdAt: now,
      lastActiveAt: now,
    );
    _sessions[session.id] = session;
    return session;
  }

  String _issuePreLoginCsrf() {
    final now = _clock();
    _preLoginCsrfTokens.removeWhere((_, exp) => exp.isBefore(now));
    if (_preLoginCsrfTokens.length > 128) {
      _preLoginCsrfTokens.clear();
    }
    final token = _randomHex(32);
    _preLoginCsrfTokens[token] = now.add(const Duration(minutes: 30));
    return token;
  }

  bool _isSameOriginPost(HttpRequest req) {
    final fetchSite = (req.headers.value('sec-fetch-site') ?? '').toLowerCase().trim();
    if (fetchSite.isNotEmpty && fetchSite != 'same-origin' && fetchSite != 'none') {
      return false;
    }
    final origin = (req.headers.value('origin') ?? '').trim();
    final host = (req.headers.value(HttpHeaders.hostHeader) ?? '').trim();
    if (origin.isNotEmpty && host.isNotEmpty) {
      final parsed = Uri.tryParse(origin);
      if (parsed == null) return false;
      final originHostPort = parsed.hasPort ? '${parsed.host}:${parsed.port}' : parsed.host;
      if (originHostPort.toLowerCase() != host.toLowerCase()) {
        return false;
      }
    }
    return true;
  }

  Future<String?> _readBoundedBody(HttpRequest req) async {
    final builder = BytesBuilder(copy: false);
    int total = 0;
    await for (final chunk in req) {
      total += chunk.length;
      if (total > _maxBodyBytes) return null;
      builder.add(chunk);
    }
    return utf8.decode(builder.takeBytes(), allowMalformed: false);
  }

  Map<String, dynamic> _buildStatePayload() {
    final safeCount = _hosts.where((h) => h['safeModeProtected'] == true).length;
    return <String, dynamic>{
      'ok': true,
      'readOnly': true,
      'siteName': config.siteName,
      'subnetCidr': _subnetCidr,
      'gatewayIp': _gatewayIp,
      'gatewayMac': _gatewayMac,
      'clientIsolationDetected': _clientIsolationDetected,
      'lastWarning': _lastWarning,
      'scannedAt': _scannedAt,
      'scanInProgress': _inFlightScan != null,
      'scanProgress': _scanProgress,
      'intervalSeconds': config.scanInterval.inSeconds,
      'ouiDatabaseSize': _ouiDatabaseSize,
      'hostCount': _hosts.length,
      'safeModeCount': safeCount,
      'ipv6NeighborCount': _ipv6NeighborCount,
      'hosts': _hosts,
      'events': _events,
      'authMeta': <String, dynamic>{
        'authRequired': config.requireAuth,
        'usingStartupToken': _generatedStartupToken != null,
        'hasPersistedPassword': _hasPersistedPassword,
        'managedByEnv': _passwordManagedByEnv,
      },
      'bridge': config.bridgePairing != null
          ? config.bridgePairing!.toJson()
          : const <String, dynamic>{'enabled': false},
    };
  }

  Future<void> _handleRequest(HttpRequest req) async {
    final res = req.response;
    final method = req.method.toUpperCase();
    final path = req.uri.path;
    final clientIp = req.connectionInfo?.remoteAddress.address ?? 'unknown';
    final isHttps = _isHttpsRequest(req);

    try {
      if (method != 'GET' && method != 'HEAD' && method != 'POST') {
        res.headers.set(HttpHeaders.allowHeader, 'GET, HEAD, POST');
        await _sendJson(res, HttpStatus.methodNotAllowed, <String, dynamic>{
          'ok': false,
          'error': 'METHOD_NOT_ALLOWED',
        });
        return;
      }

      if (path.startsWith('/api/') && !_apiLimiter.allow(clientIp)) {
        await _sendJson(res, HttpStatus.tooManyRequests, <String, dynamic>{
          'ok': false,
          'error': 'RATE_LIMITED',
          'message': 'Too many requests. Please wait a moment.',
        });
        return;
      }

      // Static self-contained assets (GET/HEAD only)
      if (method == 'GET' || method == 'HEAD') {
        if (path == '/' || path == '/index.html') {
          res.statusCode = HttpStatus.ok;
          _applySecurityHeaders(res, contentType: 'text/html; charset=utf-8');
          if (method == 'GET') res.write(webDashboardHtml);
          await res.close();
          return;
        }
        if (path == '/app.css') {
          res.statusCode = HttpStatus.ok;
          _applySecurityHeaders(res, contentType: 'text/css; charset=utf-8', noStore: true);
          if (method == 'GET') res.write(webDashboardCss);
          await res.close();
          return;
        }
        if (path == '/app.js') {
          res.statusCode = HttpStatus.ok;
          _applySecurityHeaders(res, contentType: 'application/javascript; charset=utf-8', noStore: true);
          if (method == 'GET') res.write(webDashboardJs);
          await res.close();
          return;
        }
        if (path == '/logo.png' || path == '/favicon.ico') {
          res.statusCode = HttpStatus.ok;
          _applySecurityHeaders(res, contentType: 'image/png', noStore: false);
          res.headers.set('Cache-Control', 'public, max-age=86400');
          if (method == 'GET') res.add(webLogoPngBytes);
          await res.close();
          return;
        }
        if (path == '/hero-bg.jpg') {
          res.statusCode = HttpStatus.ok;
          _applySecurityHeaders(res, contentType: 'image/jpeg', noStore: false);
          res.headers.set('Cache-Control', 'public, max-age=86400');
          if (method == 'GET') res.add(webHeroBannerJpgBytes);
          await res.close();
          return;
        }
        if (path == '/page-bg.jpg') {
          res.statusCode = HttpStatus.ok;
          _applySecurityHeaders(res, contentType: 'image/jpeg', noStore: false);
          res.headers.set('Cache-Control', 'public, max-age=86400');
          if (method == 'GET') res.add(webPageBgJpgBytes);
          await res.close();
          return;
        }
        if (path == '/api/web/health') {
          await _sendJson(res, HttpStatus.ok, <String, dynamic>{
            'ok': true,
            'service': 'lankinetix-web',
            'safeModeLocked': true,
          });
          return;
        }
      }

      // Auth status & CSRF bootstrap
      if (path == '/api/web/auth' && method == 'GET') {
        if (!config.requireAuth) {
          var session = _resolveSession(req);
          if (session == null) {
            session = _createSession();
            res.headers.add(
              HttpHeaders.setCookieHeader,
              _cookieHeader(
                _sessionCookieName,
                session.id,
                maxAgeSeconds: _sessionMaxAge.inSeconds,
                isHttps: isHttps,
              ),
            );
          }
          await _sendJson(res, HttpStatus.ok, <String, dynamic>{
            'ok': true,
            'authRequired': false,
            'authenticated': true,
            'csrfToken': session.csrfToken,
            'siteName': config.siteName,
          });
          return;
        }

        final session = _resolveSession(req);
        if (session != null) {
          await _sendJson(res, HttpStatus.ok, <String, dynamic>{
            'ok': true,
            'authRequired': true,
            'authenticated': true,
            'csrfToken': session.csrfToken,
            'siteName': config.siteName,
          });
          return;
        }

        final preCsrf = _issuePreLoginCsrf();
        res.headers.add(
          HttpHeaders.setCookieHeader,
          _cookieHeader(_preLoginCsrfCookieName, preCsrf, maxAgeSeconds: 1800, isHttps: isHttps),
        );
        await _sendJson(res, HttpStatus.ok, <String, dynamic>{
          'ok': true,
          'authRequired': true,
          'authenticated': false,
          'csrfToken': preCsrf,
          'siteName': config.siteName,
        });
        return;
      }

      // Login endpoint (CSRF-protected + login rate-limited + PBKDF2 constant-time verify)
      if (path == '/api/web/login' && method == 'POST') {
        if (req.uri.queryParameters.containsKey('secret') ||
            req.uri.queryParameters.containsKey('password') ||
            req.uri.queryParameters.containsKey('token')) {
          await _sendJson(res, HttpStatus.badRequest, <String, dynamic>{
            'ok': false,
            'error': 'CREDENTIALS_IN_URL_FORBIDDEN',
            'message': 'Never send passwords or tokens in URL parameters.',
          });
          return;
        }
        if (!_loginLimiter.allow(clientIp)) {
          await _sendJson(res, HttpStatus.tooManyRequests, <String, dynamic>{
            'ok': false,
            'error': 'RATE_LIMITED',
            'message': 'Too many sign-in attempts. Wait one minute before retrying.',
          });
          return;
        }
        if (!_isSameOriginPost(req)) {
          await _sendJson(res, HttpStatus.forbidden, <String, dynamic>{
            'ok': false,
            'error': 'FORBIDDEN_ORIGIN',
          });
          return;
        }
        final ct = (req.headers.contentType?.mimeType ?? '').toLowerCase();
        if (ct != 'application/json') {
          await _sendJson(res, HttpStatus.unsupportedMediaType, <String, dynamic>{
            'ok': false,
            'error': 'UNSUPPORTED_MEDIA_TYPE',
          });
          return;
        }
        final cookies = _parseCookies(req);
        final cookieCsrf = cookies[_preLoginCsrfCookieName] ?? '';
        final headerCsrf = (req.headers.value('x-csrf-token') ?? '').trim();
        final csrfExpiry = _preLoginCsrfTokens[cookieCsrf];
        if (cookieCsrf.isEmpty ||
            headerCsrf.isEmpty ||
            csrfExpiry == null ||
            csrfExpiry.isBefore(_clock()) ||
            !_constantTimeEqualsString(cookieCsrf, headerCsrf)) {
          await _sendJson(res, HttpStatus.forbidden, <String, dynamic>{
            'ok': false,
            'error': 'CSRF_INVALID',
            'message': 'Session expired — refresh the page and try again.',
          });
          return;
        }

        final rawBody = await _readBoundedBody(req);
        if (rawBody == null) {
          await _sendJson(res, HttpStatus.requestEntityTooLarge, <String, dynamic>{
            'ok': false,
            'error': 'PAYLOAD_TOO_LARGE',
          });
          return;
        }

        String candidate = '';
        try {
          final decoded = jsonDecode(rawBody);
          if (decoded is Map && decoded['secret'] is String) {
            candidate = (decoded['secret'] as String).trim();
          }
        } catch (_) {
          await _sendJson(res, HttpStatus.badRequest, <String, dynamic>{
            'ok': false,
            'error': 'BAD_JSON',
          });
          return;
        }

        if (config.requireAuth) {
          final derived = _deriveKey(candidate, _secretSalt, iterations: _secretIterations);
          if (candidate.isEmpty || !_constantTimeEquals(derived, _secretHash)) {
            await _sendJson(res, HttpStatus.unauthorized, <String, dynamic>{
              'ok': false,
              'error': 'INVALID_CREDENTIALS',
              'message': 'Invalid access password or startup token.',
            });
            return;
          }
        }

        _preLoginCsrfTokens.remove(cookieCsrf);
        final session = _createSession();
        res.headers.add(
          HttpHeaders.setCookieHeader,
          _cookieHeader(_preLoginCsrfCookieName, '', maxAgeSeconds: 0, isHttps: isHttps),
        );
        res.headers.add(
          HttpHeaders.setCookieHeader,
          _cookieHeader(
            _sessionCookieName,
            session.id,
            maxAgeSeconds: _sessionMaxAge.inSeconds,
            isHttps: isHttps,
          ),
        );
        await _sendJson(res, HttpStatus.ok, <String, dynamic>{
          'ok': true,
          'csrfToken': session.csrfToken,
        });
        return;
      }

      // All remaining /api/web/* endpoints require an authenticated session
      final session = _resolveSession(req);
      if (session == null) {
        await _sendJson(res, HttpStatus.unauthorized, <String, dynamic>{
          'ok': false,
          'error': 'UNAUTHORIZED',
        });
        return;
      }

      if (path == '/api/web/state' && method == 'GET') {
        await _sendJson(res, HttpStatus.ok, _buildStatePayload());
        return;
      }

      // State-changing authenticated endpoints strictly require Origin + CSRF token
      if (method == 'POST') {
        if (!_isSameOriginPost(req)) {
          await _sendJson(res, HttpStatus.forbidden, <String, dynamic>{
            'ok': false,
            'error': 'FORBIDDEN_ORIGIN',
          });
          return;
        }
        final headerCsrf = (req.headers.value('x-csrf-token') ?? '').trim();
        if (headerCsrf.isEmpty || !_constantTimeEqualsString(session.csrfToken, headerCsrf)) {
          await _sendJson(res, HttpStatus.forbidden, <String, dynamic>{
            'ok': false,
            'error': 'CSRF_INVALID',
          });
          return;
        }

        if (path == '/api/web/logout') {
          _sessions.remove(session.id);
          res.headers.add(
            HttpHeaders.setCookieHeader,
            _cookieHeader(_sessionCookieName, '', maxAgeSeconds: 0, isHttps: isHttps),
          );
          await _sendJson(res, HttpStatus.ok, <String, dynamic>{'ok': true});
          return;
        }

        if (path == '/api/web/scan') {
          if (req.uri.queryParameters['async'] == '1') {
            unawaited(triggerScan());
            await _sendJson(res, HttpStatus.accepted, _buildStatePayload());
            return;
          }
          await triggerScan();
          await _sendJson(res, HttpStatus.ok, _buildStatePayload());
          return;
        }

        if (path == '/api/web/events/clear') {
          _events.clear();
          await _persistEvents();
          await _sendJson(res, HttpStatus.ok, _buildStatePayload());
          return;
        }

        if (path == '/api/web/password') {
          if (!config.requireAuth) {
            await _sendJson(res, HttpStatus.conflict, <String, dynamic>{
              'ok': false,
              'error': 'AUTH_DISABLED',
              'message': 'Authentication is disabled (--no-auth). Restart without --no-auth to set a password.',
            });
            return;
          }
          if (_passwordManagedByEnv) {
            await _sendJson(res, HttpStatus.conflict, <String, dynamic>{
              'ok': false,
              'error': 'PASSWORD_MANAGED_BY_ENV',
              'message': 'Password is controlled by LANKINETIX_WEB_PASS in your container environment.',
            });
            return;
          }
          final ct = (req.headers.contentType?.mimeType ?? '').toLowerCase();
          if (ct != 'application/json') {
            await _sendJson(res, HttpStatus.unsupportedMediaType, <String, dynamic>{
              'ok': false,
              'error': 'UNSUPPORTED_MEDIA_TYPE',
            });
            return;
          }
          final rawBody = await _readBoundedBody(req);
          if (rawBody == null) {
            await _sendJson(res, HttpStatus.requestEntityTooLarge, <String, dynamic>{
              'ok': false,
              'error': 'PAYLOAD_TOO_LARGE',
            });
            return;
          }
          String currentPassword = '';
          String newPassword = '';
          try {
            final decoded = jsonDecode(rawBody);
            if (decoded is Map) {
              if (decoded['currentPassword'] is String) {
                currentPassword = decoded['currentPassword'] as String;
              }
              if (decoded['newPassword'] is String) {
                newPassword = decoded['newPassword'] as String;
              }
            }
          } catch (_) {
            await _sendJson(res, HttpStatus.badRequest, <String, dynamic>{
              'ok': false,
              'error': 'BAD_JSON',
            });
            return;
          }

          // Require current password verification whenever changing an already-persisted password.
          if (_hasPersistedPassword) {
            final derivedCurrent = _deriveKey(currentPassword.trim(), _secretSalt, iterations: _secretIterations);
            if (currentPassword.trim().isEmpty || !_constantTimeEquals(derivedCurrent, _secretHash)) {
              await _sendJson(res, HttpStatus.unauthorized, <String, dynamic>{
                'ok': false,
                'error': 'INVALID_CURRENT_PASSWORD',
                'message': 'Current password is incorrect.',
              });
              return;
            }
          }

          if (newPassword.length < _minPasswordLength || newPassword.length > _maxPasswordLength) {
            await _sendJson(res, HttpStatus.badRequest, <String, dynamic>{
              'ok': false,
              'error': 'PASSWORD_POLICY',
              'message': 'Password must be between $_minPasswordLength and $_maxPasswordLength characters.',
            });
            return;
          }

          await _savePersistedPassword(newPassword);
          // Rotate all sessions so any other active sessions are invalidated immediately.
          _sessions.clear();
          final rotated = _createSession();
          res.headers.add(
            HttpHeaders.setCookieHeader,
            _cookieHeader(
              _sessionCookieName,
              rotated.id,
              maxAgeSeconds: _sessionMaxAge.inSeconds,
              isHttps: isHttps,
            ),
          );
          final payload = _buildStatePayload();
          payload['csrfToken'] = rotated.csrfToken;
          await _sendJson(res, HttpStatus.ok, payload);
          return;
        }
      }

      await _sendJson(res, HttpStatus.notFound, <String, dynamic>{
        'ok': false,
        'error': 'NOT_FOUND',
      });
    } catch (_) {
      try {
        await _sendJson(res, HttpStatus.internalServerError, <String, dynamic>{
          'ok': false,
          'error': 'INTERNAL_ERROR',
        });
      } catch (_) {}
    }
  }
}

/// Sanitizes an optional user-supplied site label (`--site-name` / `LANKINETIX_SITE_NAME`).
/// Strips control characters, collapses whitespace, and caps length at 48 characters.
String sanitizeWebSiteName(String? raw) {
  if (raw == null) return '';
  final cleaned = raw
      .replaceAll(RegExp(r'[\x00-\x1F\x7F<>]'), ' ')
      .replaceAll(RegExp(r'\s+'), ' ')
      .trim();
  if (cleaned.length <= 48) return cleaned;
  return cleaned.substring(0, 48).trim();
}

/// Validates that a `--bind` address is either loopback, `0.0.0.0`, or an RFC 1918 / link-local IPv4.
bool isAllowedWebBindAddress(String raw) {
  final trimmed = raw.trim();
  if (trimmed == '127.0.0.1' || trimmed == '0.0.0.0' || trimmed == '::1') return true;
  final parsed = Ipv4.parse(trimmed);
  if (parsed == null) return false;
  return Ipv4.isLanAddress(trimmed) || trimmed.startsWith('127.');
}
