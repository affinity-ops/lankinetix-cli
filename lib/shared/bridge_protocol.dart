/// LanKinetix Desktop Bridge protocol: the single source of truth for pairing,
/// discovery, request signing, replay protection and payload validation.
///
/// Pure Dart (no Flutter imports) so it is shared verbatim by the mobile app
/// (`lib/services/*`) and the companion daemon (`bin/lankinetix_desktop_bridge.dart`).
///
/// Security model (see SECURITY_AND_THREAT_MODEL.md §2.2):
/// - The 128-bit pairing secret is created by the bridge with `Random.secure()` and is
///   only ever conveyed out-of-band (terminal QR code / pairing URI / manual entry).
///   It is NEVER sent over the network: not in UDP discovery, not in HTTP headers.
/// - UDP discovery only advertises `ip`, `port`, `hostname`, a one-way key fingerprint
///   and the TLS certificate pin, so a client can re-locate an already-paired bridge.
/// - Every HTTP/WebSocket request carries a timestamp, a single-use nonce and
///   `HMAC-SHA256(secret, METHOD|PATH|TIMESTAMP|NONCE|SHA256(BODY))`.
/// - Transport is HTTPS/WSS with a self-signed certificate pinned by SHA-256 (DER) in
///   the pairing URI, unless the operator explicitly starts the bridge in plaintext mode.
library;

import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';

import 'ipv4.dart';

class BridgeProtocol {
  BridgeProtocol._();

  static const int defaultHttpPort = 8787;
  static const int discoveryUdpPort = 8786;

  /// UDP discovery request payload (client → broadcast :8786).
  static const String discoverMessage = 'LANKINETIX_DISCOVER_BRIDGE';

  /// UDP discovery response `type` (bridge → client).
  static const String announceType = 'LANKINETIX_BRIDGE_HERE';

  static const String uriScheme = 'lankinetix';
  static const String uriHost = 'bridge';

  static const String headerTimestamp = 'X-LanKinetix-Bridge-Timestamp';
  static const String headerNonce = 'X-LanKinetix-Bridge-Nonce';
  static const String headerSignature = 'X-LanKinetix-Bridge-Signature';

  static const int maxClockSkewMs = 30000;
  static const int nonceTtlMs = 60000;
  static const int maxNonceCacheEntries = 2048;
  static const int minNonceHexLength = 32;
  static const int maxNonceHexLength = 64;
  static const int maxRequestBodyBytes = 8192;
  static const int maxSurveyRequestBodyBytes = 262144;
  static const int defaultThroughputDownloadBytes = 4 * 1024 * 1024;
  static const int maxThroughputDownloadBytes = 8 * 1024 * 1024;
  static const int maxThroughputUploadBytes = 2 * 1024 * 1024;
  static const int tokenHexLength = 32;

  static const String pathArp = '/api/arp';
  static const String pathWifi = '/api/wifi';
  static const String pathAirspace = '/api/airspace';
  static const String pathStatus = '/api/status';
  static const String pathQuarantine = '/api/quarantine';
  static const String pathSurvey = '/api/survey';
  static const String pathThroughputDown = '/api/throughput/download';
  static const String pathThroughputUp = '/api/throughput/upload';
  static const String pathWs = '/ws';

  static const String siteProjectSchema = 'lankinetix.site_project.v1';

  static int maxBodyBytesForPath(String path) {
    if (path == pathSurvey) return maxSurveyRequestBodyBytes;
    if (path == pathThroughputUp) return maxThroughputUploadBytes;
    return maxRequestBodyBytes;
  }

  static final RegExp _hex = RegExp(r'^[0-9A-F]+$');

  /// Cryptographically secure random upper-case hex. Throws if no secure RNG exists
  /// (fail closed: we never fall back to a predictable PRNG).
  static String generateSecureHex(int byteCount) {
    final rng = Random.secure();
    final sb = StringBuffer();
    for (int i = 0; i < byteCount; i++) {
      sb.write(rng.nextInt(256).toRadixString(16).padLeft(2, '0'));
    }
    return sb.toString().toUpperCase();
  }

  static String generateToken() => generateSecureHex(tokenHexLength ~/ 2);

  static String generateNonce() => generateSecureHex(16);

  static String normalizeToken(String raw) => raw.trim().toUpperCase();

  static bool isValidToken(String raw) {
    final t = normalizeToken(raw);
    return t.length == tokenHexLength && _hex.hasMatch(t);
  }

  static bool isValidCertPin(String raw) {
    final p = raw.trim().toUpperCase().replaceAll(':', '');
    return p.length == 64 && _hex.hasMatch(p);
  }

  static String normalizeCertPin(String raw) => raw.trim().toUpperCase().replaceAll(':', '');

  static String sha256HexOfBytes(List<int> bytes) => sha256.convert(bytes).toString().toUpperCase();

  static String sha256Hex(String s) => sha256HexOfBytes(utf8.encode(s));

  /// RFC 2104 HMAC-SHA256 (via package:crypto), upper-case hex.
  static String hmacSha256Hex(String key, String message) {
    final mac = Hmac(sha256, utf8.encode(key));
    return mac.convert(utf8.encode(message)).toString().toUpperCase();
  }

  /// Length-independent XOR-accumulate comparison (the length itself is not secret: always 64 hex).
  static bool constantTimeEquals(String a, String b) {
    final ab = utf8.encode(a);
    final bb = utf8.encode(b);
    int diff = ab.length ^ bb.length;
    final n = max(ab.length, bb.length);
    for (int i = 0; i < n; i++) {
      final x = i < ab.length ? ab[i] : 0;
      final y = i < bb.length ? bb[i] : 0;
      diff |= x ^ y;
    }
    return diff == 0;
  }

  /// One-way, domain-separated key fingerprint advertised over UDP so a client can
  /// recognise a bridge it has already paired with. Reveals nothing usable about the key.
  static String tokenFingerprint(String token) =>
      sha256Hex('lankinetix-bridge-fingerprint-v1:${normalizeToken(token)}').substring(0, 16);

  static String canonicalRequest({
    required String method,
    required String path,
    required int timestampMs,
    required String nonce,
    List<int> bodyBytes = const [],
    String? bodySha256Hex,
  }) {
    final digest = (bodySha256Hex != null && bodySha256Hex.isNotEmpty)
        ? bodySha256Hex.toUpperCase()
        : sha256HexOfBytes(bodyBytes);
    return '${method.toUpperCase()}|$path|$timestampMs|${nonce.toUpperCase()}|$digest';
  }

  /// Builds the three authentication headers for an outgoing bridge request.
  /// Throws [StateError] if the token is not a valid 128-bit pairing secret.
  static Map<String, String> signRequest({
    required String token,
    required String method,
    required String path,
    List<int> bodyBytes = const [],
    int? nowMs,
    String? nonce,
  }) {
    if (!isValidToken(token)) {
      throw StateError('Bridge is not paired: missing or malformed pairing secret.');
    }
    final ts = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final n = (nonce ?? generateNonce()).toUpperCase();
    final canonical = canonicalRequest(method: method, path: path, timestampMs: ts, nonce: n, bodyBytes: bodyBytes);
    return {
      headerTimestamp: ts.toString(),
      headerNonce: n,
      headerSignature: hmacSha256Hex(normalizeToken(token), canonical),
    };
  }

  /// True when [der] (the peer certificate in DER form) matches the pinned SHA-256.
  static bool certMatchesPin(List<int> der, String pin) {
    if (!isValidCertPin(pin)) return false;
    return constantTimeEquals(sha256HexOfBytes(der), normalizeCertPin(pin));
  }

  /// Removes control characters (incl. ANSI escapes) and truncates, for safe logging/storage.
  static String sanitizeText(Object? raw, {int maxLength = 128}) {
    final s = (raw ?? '').toString().replaceAll(RegExp(r'[\x00-\x1F\x7F]'), '').trim();
    return s.length <= maxLength ? s : s.substring(0, maxLength);
  }
}

/// Result of server-side request verification.
class BridgeAuthResult {
  final bool ok;
  final String reason;
  const BridgeAuthResult._(this.ok, this.reason);

  static const BridgeAuthResult success = BridgeAuthResult._(true, 'OK');
  static const BridgeAuthResult missingHeaders = BridgeAuthResult._(false, 'MISSING_AUTH_HEADERS');
  static const BridgeAuthResult timestampSkew = BridgeAuthResult._(false, 'TIMESTAMP_SKEW_REJECTED');
  static const BridgeAuthResult nonceInvalid = BridgeAuthResult._(false, 'NONCE_INVALID');
  static const BridgeAuthResult replay = BridgeAuthResult._(false, 'REPLAY_NONCE_REJECTED');
  static const BridgeAuthResult badSignature = BridgeAuthResult._(false, 'HMAC_SIGNATURE_MISMATCH');
  static const BridgeAuthResult cacheSaturated = BridgeAuthResult._(false, 'NONCE_CACHE_SATURATED');
}

/// Bounded single-use nonce cache with TTL. Fails CLOSED when saturated with unexpired
/// nonces (never evicts a live nonce, so FIFO eviction cannot reopen a replay window).
class BridgeNonceReplayGuard {
  final int maxEntries;
  final int ttlMs;
  final int maxClockSkewMs;
  final Map<String, int> _seen = <String, int>{};

  BridgeNonceReplayGuard({
    this.maxEntries = BridgeProtocol.maxNonceCacheEntries,
    this.ttlMs = BridgeProtocol.nonceTtlMs,
    this.maxClockSkewMs = BridgeProtocol.maxClockSkewMs,
  }) : assert(ttlMs >= 2 * maxClockSkewMs, 'TTL must cover the full ±skew window');

  int get activeNonceCount => _seen.length;

  void _evictExpired(int nowMs) {
    _seen.removeWhere((_, seenAt) => nowMs - seenAt > ttlMs);
  }

  /// Cheap pre-body validation of auth headers (presence, timestamp skew, nonce syntax,
  /// signature hex syntax, and replay check) without consuming a nonce slot.
  BridgeAuthResult precheckHeaders({
    required String? Function(String name) headerLookup,
    int? nowMs,
  }) {
    final tsRaw = (headerLookup(BridgeProtocol.headerTimestamp) ?? '').trim();
    final nonce = (headerLookup(BridgeProtocol.headerNonce) ?? '').trim().toUpperCase();
    final sig = (headerLookup(BridgeProtocol.headerSignature) ?? '').trim().toUpperCase();
    if (tsRaw.isEmpty || nonce.isEmpty || sig.isEmpty) return BridgeAuthResult.missingHeaders;

    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final ts = int.tryParse(tsRaw);
    if (ts == null || (now - ts).abs() > maxClockSkewMs) return BridgeAuthResult.timestampSkew;

    if (nonce.length < BridgeProtocol.minNonceHexLength ||
        nonce.length > BridgeProtocol.maxNonceHexLength ||
        !RegExp(r'^[0-9A-F]+$').hasMatch(nonce)) {
      return BridgeAuthResult.nonceInvalid;
    }

    if (sig.length != 64 || !RegExp(r'^[0-9A-F]{64}$').hasMatch(sig)) {
      return BridgeAuthResult.badSignature;
    }

    _evictExpired(now);
    if (_seen.containsKey(nonce)) return BridgeAuthResult.replay;
    if (_seen.length >= maxEntries) return BridgeAuthResult.cacheSaturated;
    return BridgeAuthResult.success;
  }

  /// Verifies a request. [headerLookup] returns a header value (case-insensitive) or null.
  BridgeAuthResult verify({
    required String token,
    required String method,
    required String path,
    required String? Function(String name) headerLookup,
    List<int> bodyBytes = const [],
    String? bodySha256Hex,
    int? nowMs,
  }) {
    if (!BridgeProtocol.isValidToken(token)) return BridgeAuthResult.badSignature;
    final tsRaw = (headerLookup(BridgeProtocol.headerTimestamp) ?? '').trim();
    final nonce = (headerLookup(BridgeProtocol.headerNonce) ?? '').trim().toUpperCase();
    final sig = (headerLookup(BridgeProtocol.headerSignature) ?? '').trim().toUpperCase();
    if (tsRaw.isEmpty || nonce.isEmpty || sig.isEmpty) return BridgeAuthResult.missingHeaders;

    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final ts = int.tryParse(tsRaw);
    if (ts == null || (now - ts).abs() > maxClockSkewMs) return BridgeAuthResult.timestampSkew;

    if (nonce.length < BridgeProtocol.minNonceHexLength ||
        nonce.length > BridgeProtocol.maxNonceHexLength ||
        !RegExp(r'^[0-9A-F]+$').hasMatch(nonce)) {
      return BridgeAuthResult.nonceInvalid;
    }

    _evictExpired(now);
    if (_seen.containsKey(nonce)) return BridgeAuthResult.replay;

    final canonical = BridgeProtocol.canonicalRequest(
      method: method,
      path: path,
      timestampMs: ts,
      nonce: nonce,
      bodyBytes: bodyBytes,
      bodySha256Hex: bodySha256Hex,
    );
    final expected = BridgeProtocol.hmacSha256Hex(BridgeProtocol.normalizeToken(token), canonical);
    if (!BridgeProtocol.constantTimeEquals(sig, expected)) return BridgeAuthResult.badSignature;

    // Only authenticated requests may occupy cache slots, so unauthenticated floods cannot saturate it.
    if (_seen.length >= maxEntries) return BridgeAuthResult.cacheSaturated;
    _seen[nonce] = now;
    return BridgeAuthResult.success;
  }
}

/// Validated pairing information (from QR code, deep link, or pasted URI).
///
/// URI form:
/// `lankinetix://bridge?ip=<rfc1918-ipv4>&port=<1-65535>&token=<32-hex>&cert=<64-hex sha256>`
/// `cert` is omitted only when the bridge runs in explicit `--allow-plaintext-lan` mode.
class BridgePairingInfo {
  final String ip;
  final int port;
  final String token;
  final String certSha256; // '' => plaintext transport (operator opted in on the bridge)
  final String hostname;

  const BridgePairingInfo({
    required this.ip,
    required this.port,
    required this.token,
    this.certSha256 = '',
    this.hostname = '',
  });

  bool get usesTls => certSha256.isNotEmpty;
  String get fingerprint => BridgeProtocol.tokenFingerprint(token);
  String get httpScheme => usesTls ? 'https' : 'http';
  String get wsScheme => usesTls ? 'wss' : 'ws';

  Uri endpoint(String path) => Uri(scheme: httpScheme, host: ip, port: port, path: path);
  Uri wsEndpoint() => Uri(scheme: wsScheme, host: ip, port: port, path: BridgeProtocol.pathWs);

  String toUri() {
    final q = <String, String>{
      'ip': ip,
      'port': '$port',
      'token': token,
      if (certSha256.isNotEmpty) 'cert': certSha256,
    };
    return Uri(scheme: BridgeProtocol.uriScheme, host: BridgeProtocol.uriHost, queryParameters: q).toString();
  }

  BridgePairingInfo copyWith({String? ip, int? port, String? hostname}) => BridgePairingInfo(
        ip: ip ?? this.ip,
        port: port ?? this.port,
        token: token,
        certSha256: certSha256,
        hostname: hostname ?? this.hostname,
      );

  Map<String, dynamic> toJson() => {
        'ip': ip,
        'port': port,
        'token': token,
        'cert': certSha256,
        'hostname': hostname,
      };

  static BridgePairingInfo? fromJson(Map<String, dynamic> json) {
    final r = BridgePairingParseResult.validate(
      ip: (json['ip'] ?? '').toString(),
      portRaw: (json['port'] ?? '').toString(),
      token: (json['token'] ?? '').toString(),
      cert: (json['cert'] ?? '').toString(),
      hostname: (json['hostname'] ?? '').toString(),
    );
    return r.info;
  }
}

class BridgePairingParseResult {
  final BridgePairingInfo? info;
  final String error;
  const BridgePairingParseResult._(this.info, this.error);
  const BridgePairingParseResult.failed(this.error) : info = null;

  bool get isValid => info != null;

  /// Strictly parses a pairing URI. Side-effect free.
  static BridgePairingParseResult parse(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return const BridgePairingParseResult._(null, 'Empty pairing code.');
    if (trimmed.length > 512) return const BridgePairingParseResult._(null, 'Pairing code is too long.');
    final uri = Uri.tryParse(trimmed);
    if (uri == null || uri.scheme.toLowerCase() != BridgeProtocol.uriScheme || uri.host.toLowerCase() != BridgeProtocol.uriHost) {
      return const BridgePairingParseResult._(null, 'Not a lankinetix://bridge pairing URI.');
    }
    final q = uri.queryParameters;
    return validate(
      ip: q['ip'] ?? '',
      portRaw: q['port'] ?? '${BridgeProtocol.defaultHttpPort}',
      token: q['token'] ?? '',
      cert: q['cert'] ?? '',
      hostname: q['name'] ?? '',
    );
  }

  static BridgePairingParseResult validate({
    required String ip,
    required String portRaw,
    required String token,
    String cert = '',
    String hostname = '',
  }) {
    final ipT = ip.trim();
    if (!Ipv4.isValid(ipT)) return const BridgePairingParseResult._(null, 'Bridge IP is not a valid IPv4 address.');
    if (!Ipv4.isLanAddress(ipT)) {
      return const BridgePairingParseResult._(
        null,
        'Bridge IP must be a private LAN or loopback address (RFC 1918 / link-local / 127.0.0.0/8).',
      );
    }
    final port = int.tryParse(portRaw.trim());
    if (port == null || port < 1 || port > 65535) {
      return const BridgePairingParseResult._(null, 'Bridge port must be between 1 and 65535.');
    }
    if (!BridgeProtocol.isValidToken(token)) {
      return const BridgePairingParseResult._(null, 'Pairing secret must be exactly 32 hexadecimal characters.');
    }
    final certT = cert.trim();
    if (certT.isNotEmpty && !BridgeProtocol.isValidCertPin(certT)) {
      return const BridgePairingParseResult._(null, 'Certificate pin must be a 64-hex SHA-256 fingerprint.');
    }
    return BridgePairingParseResult._(
      BridgePairingInfo(
        ip: ipT,
        port: port,
        token: BridgeProtocol.normalizeToken(token),
        certSha256: certT.isEmpty ? '' : BridgeProtocol.normalizeCertPin(certT),
        hostname: BridgeProtocol.sanitizeText(hostname, maxLength: 64),
      ),
      '',
    );
  }
}

/// UDP discovery announcement (bridge → client). Carries NO secret material.
class BridgeAnnounce {
  final String ip;
  final int port;
  final String hostname;
  final String fingerprint;
  final String certSha256;
  final int hostCount;

  const BridgeAnnounce({
    required this.ip,
    required this.port,
    required this.hostname,
    required this.fingerprint,
    this.certSha256 = '',
    this.hostCount = 0,
  });

  Map<String, dynamic> toJson() => {
        'type': BridgeProtocol.announceType,
        'bridgeIp': ip,
        'bridgePort': port,
        'bridgeHostname': hostname,
        'fingerprint': fingerprint,
        if (certSha256.isNotEmpty) 'cert': certSha256,
        'hostCount': hostCount,
      };

  /// Parses and validates an announcement. The advertised IP MUST equal the datagram's
  /// source address and be a private LAN address; anything else is rejected (anti-spoofing).
  static BridgeAnnounce? parse(List<int> datagram, String sourceIp) {
    if (datagram.length > 2048) return null;
    try {
      final decoded = jsonDecode(utf8.decode(datagram));
      if (decoded is! Map || decoded['type'] != BridgeProtocol.announceType) return null;
      final ip = (decoded['bridgeIp'] ?? '').toString();
      if (ip != sourceIp || !(Ipv4.isRfc1918(ip) || Ipv4.isLinkLocal(ip))) return null;
      final port = (decoded['bridgePort'] as num?)?.toInt() ?? -1;
      if (port < 1 || port > 65535) return null;
      final fp = (decoded['fingerprint'] ?? '').toString().toUpperCase();
      if (!RegExp(r'^[0-9A-F]{16}$').hasMatch(fp)) return null;
      final cert = (decoded['cert'] ?? '').toString();
      if (cert.isNotEmpty && !BridgeProtocol.isValidCertPin(cert)) return null;
      return BridgeAnnounce(
        ip: ip,
        port: port,
        hostname: BridgeProtocol.sanitizeText(decoded['bridgeHostname'], maxLength: 64),
        fingerprint: fp,
        certSha256: cert.isEmpty ? '' : BridgeProtocol.normalizeCertPin(cert),
        hostCount: ((decoded['hostCount'] as num?)?.toInt() ?? 0).clamp(0, 65535),
      );
    } catch (_) {
      return null;
    }
  }
}

/// Validated `POST /api/quarantine` request body. The quarantine list is a shared,
/// authenticated record of hosts the operator intends to block at the router/firewall;
/// the bridge never injects packets.
class QuarantineRequest {
  static const Set<String> allowedActions = {'add', 'remove'};

  final String action;
  final String ip;
  final String mac;
  final String displayName;
  final String reason;
  final DateTime? expiresAt;

  const QuarantineRequest({
    required this.action,
    required this.ip,
    this.mac = '',
    this.displayName = '',
    this.reason = '',
    this.expiresAt,
  });

  Map<String, dynamic> toJson() => {
        'action': action,
        'ip': ip,
        if (mac.isNotEmpty) 'mac': mac,
        if (displayName.isNotEmpty) 'displayName': displayName,
        if (reason.isNotEmpty) 'reason': reason,
        if (expiresAt != null) 'expiresAt': expiresAt!.toUtc().toIso8601String(),
      };

  /// Returns the parsed request, or null with [onError] receiving a generic reason code.
  static QuarantineRequest? parse(Object? json, {void Function(String code)? onError}) {
    if (json is! Map) {
      onError?.call('BODY_NOT_OBJECT');
      return null;
    }
    final action = (json['action'] ?? '').toString();
    if (!allowedActions.contains(action)) {
      onError?.call('ACTION_NOT_ALLOWED');
      return null;
    }
    final ip = (json['ip'] ?? '').toString().trim();
    if (!Ipv4.isLanAddress(ip) || Ipv4.isLoopback(ip)) {
      onError?.call('IP_INVALID');
      return null;
    }
    final macRaw = (json['mac'] ?? '').toString();
    final mac = macRaw.isEmpty ? '' : Ipv4.normalizeMac(macRaw);
    if (macRaw.isNotEmpty && mac.isEmpty) {
      onError?.call('MAC_INVALID');
      return null;
    }
    DateTime? expires;
    final expRaw = json['expiresAt'];
    if (expRaw != null && expRaw.toString().isNotEmpty) {
      expires = DateTime.tryParse(expRaw.toString());
      if (expires == null) {
        onError?.call('EXPIRES_INVALID');
        return null;
      }
    }
    return QuarantineRequest(
      action: action,
      ip: ip,
      mac: mac,
      displayName: BridgeProtocol.sanitizeText(json['displayName'], maxLength: 64),
      reason: BridgeProtocol.sanitizeText(json['reason'], maxLength: 128),
      expiresAt: expires?.toUtc(),
    );
  }
}
