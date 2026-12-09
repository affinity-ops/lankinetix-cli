/// LanKinetix Portable Site Survey Project Store (`lankinetix.site_project.v1`).
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
///
/// Pure Dart (no Flutter imports) shared across the mobile client, Desktop app, and
/// L2 Bridge server (`/api/survey`). All untrusted JSON input is schema-checked,
/// bounded, sanitized, and atomically written (`0600`, symlink-refused).
library;

import 'dart:convert';
import 'dart:io';

import '../shared/bridge_protocol.dart';
import '../shared/floorplan_heatmap.dart';
import '../shared/ipv4.dart';
import 'bridge_credentials.dart';
import 'platform_parsers.dart';

class SiteSurveyProjectSnapshot {
  static const int maxSubnets = 16;
  static const int maxHostsPerSubnet = 260;
  static const int maxWaypoints = 48;
  static const int maxLabels = 256;
  static const int maxTrustedMacs = 256;
  static const int maxEnterpriseSsids = 32;
  static const int maxOuisPerSsid = 32;

  static final RegExp _ouiHexRe = RegExp(r'^[0-9A-F]{6}$');

  final String schema;
  final String projectName;
  final String sourcePlatform;
  final DateTime exportedAt;
  final List<Map<String, dynamic>> scannedSubnets;
  final List<Map<String, dynamic>> zoneSurveyWaypoints;
  final List<Map<String, dynamic>> customDeviceLabels;
  final List<String> trustedMacAllowlist;
  final Map<String, List<String>> authorizedEnterpriseApOuis;
  final Map<String, dynamic>? floorplan;

  const SiteSurveyProjectSnapshot({
    this.schema = BridgeProtocol.siteProjectSchema,
    this.projectName = '',
    this.sourcePlatform = '',
    required this.exportedAt,
    this.scannedSubnets = const [],
    this.zoneSurveyWaypoints = const [],
    this.customDeviceLabels = const [],
    this.trustedMacAllowlist = const [],
    this.authorizedEnterpriseApOuis = const {},
    this.floorplan,
  });

  bool get isEmpty =>
      scannedSubnets.isEmpty &&
      zoneSurveyWaypoints.isEmpty &&
      customDeviceLabels.isEmpty &&
      trustedMacAllowlist.isEmpty &&
      authorizedEnterpriseApOuis.isEmpty &&
      floorplan == null;

  Map<String, dynamic> toJson() => {
        'schema': BridgeProtocol.siteProjectSchema,
        if (projectName.isNotEmpty) 'projectName': projectName,
        if (sourcePlatform.isNotEmpty) 'sourcePlatform': sourcePlatform,
        'exportedAt': exportedAt.toUtc().toIso8601String(),
        'scannedSubnets': scannedSubnets,
        'zoneSurveyWaypoints': zoneSurveyWaypoints,
        'customDeviceLabels': customDeviceLabels,
        'trustedMacAllowlist': trustedMacAllowlist,
        'authorizedEnterpriseApOuis': authorizedEnterpriseApOuis,
        if (floorplan != null) 'floorplan': floorplan,
      };

  static int? _safeInt(Object? raw) {
    if (raw is int) return raw;
    if (raw is num && raw.isFinite) return raw.toInt();
    if (raw is String) return int.tryParse(raw.trim());
    return null;
  }

  static double? _safeDouble(Object? raw) {
    double? v;
    if (raw is num) {
      v = raw.toDouble();
    } else if (raw is String) {
      v = double.tryParse(raw.trim());
    }
    return (v != null && v.isFinite) ? v : null;
  }

  static Map<String, dynamic>? _sanitizeHostRow(Object? raw) {
    if (raw is! Map) return null;
    final ip = (raw['ip'] ?? '').toString().trim();
    if (!Ipv4.isValid(ip)) return null;

    final rawMac = (raw['mac'] ?? '').toString().trim();
    final mac = rawMac.isEmpty ? '' : Ipv4.normalizeMac(rawMac);
    final rawRealMac = (raw['realHardwareMac'] ?? '').toString().trim();
    final realMac = rawRealMac.isEmpty ? '' : Ipv4.normalizeMac(rawRealMac);

    final ports = <int>[];
    final rawPorts = raw['openPorts'];
    if (rawPorts is List) {
      for (final p in rawPorts.take(64)) {
        final port = p is Map ? _safeInt(p['port']) : _safeInt(p);
        if (port != null && port >= 1 && port <= 65535 && !ports.contains(port)) {
          ports.add(port);
        }
      }
      ports.sort();
    }

    final rawLat = _safeDouble(raw['latencyMs']);
    final latencyMs = (rawLat != null && rawLat >= 0 && rawLat <= 60000) ? rawLat : 0;
    final rawL2 = _safeInt(raw['l2ClientCount']) ?? 0;
    final parentIpRaw = (raw['parentNodeIp'] ?? '').toString().trim();
    final parentIp = (parentIpRaw == 'INTERNET' || Ipv4.isValid(parentIpRaw)) ? parentIpRaw : '';
    final upstreamIpRaw = (raw['upstreamIp'] ?? '').toString().trim();
    final upstreamIp = (upstreamIpRaw == 'INTERNET' || Ipv4.isValid(upstreamIpRaw)) ? upstreamIpRaw : '';
    final upstreamSource = BridgeProtocol.sanitizeText(raw['upstreamSource'], maxLength: 96);
    final ipv6s = <String>[];
    final rawIpv6 = raw['ipv6Addresses'];
    if (rawIpv6 is List) {
      for (final item in rawIpv6.take(16)) {
        final norm = normalizeIpv6(item.toString());
        if (norm.isNotEmpty && !ipv6s.contains(norm) && ipv6s.length < 4) {
          ipv6s.add(norm);
        }
      }
    }
    final category = BridgeProtocol.sanitizeText(raw['category'], maxLength: 32);
    final sensitiveKind = BridgeProtocol.sanitizeText(raw['sensitiveHardwareKind'], maxLength: 32);
    final macSource = BridgeProtocol.sanitizeText(raw['macSource'], maxLength: 32);
    final discoveryMethod = BridgeProtocol.sanitizeText(raw['discoveryMethod'], maxLength: 48);

    return <String, dynamic>{
      'ip': ip,
      'mac': mac,
      if (realMac.isNotEmpty) 'realHardwareMac': realMac,
      if (macSource.isNotEmpty) 'macSource': macSource,
      if (discoveryMethod.isNotEmpty) 'discoveryMethod': discoveryMethod,
      if (raw['isGateway'] == true) 'isGateway': true,
      'vendor': BridgeProtocol.sanitizeText(raw['vendor'], maxLength: 96),
      'hostname': BridgeProtocol.sanitizeText(raw['hostname'], maxLength: 96),
      'displayName': BridgeProtocol.sanitizeText(raw['displayName'], maxLength: 96),
      'upnpFriendlyName': BridgeProtocol.sanitizeText(raw['upnpFriendlyName'], maxLength: 96),
      'upnpModelName': BridgeProtocol.sanitizeText(raw['upnpModelName'], maxLength: 96),
      if (category.isNotEmpty) 'category': category,
      if (raw['isBridgeHost'] == true) 'isBridgeHost': true,
      if (raw['isSensitiveHardware'] == true) 'isSensitiveHardware': true,
      if (sensitiveKind.isNotEmpty) 'sensitiveHardwareKind': sensitiveKind,
      'linkType': BridgeProtocol.sanitizeText(raw['linkType'], maxLength: 48),
      'latencyMs': latencyMs,
      'openPorts': ports,
      'parentNodeIp': parentIp,
      if (upstreamIp.isNotEmpty) 'upstreamIp': upstreamIp,
      if (upstreamSource.isNotEmpty) 'upstreamSource': upstreamSource,
      if (rawL2 > 0) 'l2ClientCount': rawL2.clamp(0, 1024),
      if (ipv6s.isNotEmpty) 'ipv6Addresses': ipv6s,
    };
  }

  static Map<String, dynamic>? _sanitizeSubnet(Object? raw, DateTime fallbackNow) {
    if (raw is! Map) return null;
    final cidr = BridgeProtocol.sanitizeText(raw['subnetCidr'], maxLength: 32);
    if (cidr.isEmpty) return null;
    final gwIp = (raw['gatewayIp'] ?? '').toString().trim();
    if (gwIp.isNotEmpty && !Ipv4.isValid(gwIp)) return null;
    final gwMacRaw = (raw['gatewayMac'] ?? '').toString().trim();
    final gwMac = gwMacRaw.isEmpty ? '' : Ipv4.normalizeMac(gwMacRaw);
    final ssid = BridgeProtocol.sanitizeText(raw['ssid'], maxLength: 64);
    final scannedAt =
        (DateTime.tryParse((raw['scannedAt'] ?? '').toString()) ?? fallbackNow).toUtc().toIso8601String();
    final scanDurationMs = (_safeInt(raw['scanDurationMs']) ?? 0).clamp(0, 3600000);
    final discoveryMethods = <String>[];
    final rawMethods = raw['discoveryMethods'];
    if (rawMethods is List) {
      for (final item in rawMethods.take(16)) {
        final cleaned = BridgeProtocol.sanitizeText(item, maxLength: 48);
        if (cleaned.isNotEmpty && !discoveryMethods.contains(cleaned)) {
          discoveryMethods.add(cleaned);
        }
      }
    }

    final hosts = <Map<String, dynamic>>[];
    final rawHosts = raw['hosts'];
    if (rawHosts is List) {
      for (final h in rawHosts.take(maxHostsPerSubnet)) {
        final sanitized = _sanitizeHostRow(h);
        if (sanitized != null) hosts.add(sanitized);
      }
    }

    return <String, dynamic>{
      'subnetCidr': cidr,
      if (ssid.isNotEmpty) 'ssid': ssid,
      'gatewayIp': gwIp,
      if (gwMac.isNotEmpty) 'gatewayMac': gwMac,
      'clientIsolationDetected': raw['clientIsolationDetected'] == true,
      'scannedAt': scannedAt,
      if (scanDurationMs > 0) 'scanDurationMs': scanDurationMs,
      if (discoveryMethods.isNotEmpty) 'discoveryMethods': discoveryMethods,
      'hostCount': hosts.length,
      'hosts': hosts,
    };
  }

  static Map<String, dynamic>? _sanitizeWaypoint(Object? raw, DateTime fallbackNow) {
    if (raw is! Map) return null;
    final zone = BridgeProtocol.sanitizeText(raw['zoneName'], maxLength: 48);
    if (zone.isEmpty) return null;
    final ssid = BridgeProtocol.sanitizeText(raw['ssid'], maxLength: 64);
    final bssidRaw = (raw['bssid'] ?? '').toString().trim();
    final bssid = bssidRaw.isEmpty ? '' : Ipv4.normalizeMac(bssidRaw);
    final rssiRaw = _safeInt(raw['rssiDbm']) ?? 0;
    final rssiDbm = (rssiRaw < 0 && rssiRaw >= -127) ? rssiRaw : null;
    final speedRaw = _safeInt(raw['linkSpeedMbps']) ?? 0;
    final freqRaw = _safeInt(raw['frequencyMhz']) ?? 0;
    final chanRaw = _safeInt(raw['channel']) ?? 0;
    final xRaw = _safeDouble(raw['xNorm']);
    final yRaw = _safeDouble(raw['yNorm']);
    final hasCoords = xRaw != null && yRaw != null;
    final phase = FloorplanWaypoint.normalizePhase(raw['surveyPhase']);
    final recordedAt =
        (DateTime.tryParse((raw['recordedAt'] ?? '').toString()) ?? fallbackNow).toUtc().toIso8601String();

    return <String, dynamic>{
      'zoneName': zone,
      'ssid': ssid,
      'bssid': bssid,
      'rssiDbm': rssiDbm,
      'linkSpeedMbps': speedRaw > 0 ? speedRaw.clamp(1, 50000) : null,
      'frequencyMhz': (freqRaw >= 2400 && freqRaw <= 7200) ? freqRaw : null,
      if (chanRaw > 0 && chanRaw <= 255) 'channel': chanRaw,
      if (hasCoords) 'xNorm': FloorplanPoint(xRaw, yRaw).toJson()['xNorm'],
      if (hasCoords) 'yNorm': FloorplanPoint(xRaw, yRaw).toJson()['yNorm'],
      if (phase == 'after') 'surveyPhase': 'after',
      'recordedAt': recordedAt,
    };
  }

  static Map<String, dynamic>? _sanitizeLabel(Object? raw, DateTime fallbackNow) {
    if (raw is! Map) return null;
    final key = BridgeProtocol.sanitizeText(raw['key'], maxLength: 96);
    if (key.isEmpty) return null;
    final customName = BridgeProtocol.sanitizeText(raw['customName'], maxLength: 64);
    final locationTag = BridgeProtocol.sanitizeText(raw['locationTag'], maxLength: 64);
    final notes = BridgeProtocol.sanitizeText(raw['notes'], maxLength: 192);
    if (customName.isEmpty && locationTag.isEmpty && notes.isEmpty) return null;
    final updatedAt =
        (DateTime.tryParse((raw['updatedAt'] ?? '').toString()) ?? fallbackNow).toUtc().toIso8601String();
    return <String, dynamic>{
      'key': key,
      'customName': customName,
      'locationTag': locationTag,
      'notes': notes,
      'isTrusted': raw['isTrusted'] != false,
      'updatedAt': updatedAt,
    };
  }

  /// Validates and sanitizes an untrusted `lankinetix.site_project.v1` JSON object.
  static SiteSurveyProjectSnapshot? parse(
    Object? json, {
    void Function(String code)? onError,
    DateTime? now,
  }) {
    if (json is! Map) {
      onError?.call('BODY_NOT_OBJECT');
      return null;
    }
    final schema = (json['schema'] ?? '').toString().trim();
    if (schema != BridgeProtocol.siteProjectSchema) {
      onError?.call('SCHEMA_UNSUPPORTED');
      return null;
    }

    final fallbackNow = (now ?? DateTime.now()).toUtc();
    final exportedAt = (DateTime.tryParse((json['exportedAt'] ?? '').toString()) ?? fallbackNow).toUtc();
    final projectName = BridgeProtocol.sanitizeText(json['projectName'], maxLength: 96);
    final sourcePlatform = BridgeProtocol.sanitizeText(json['sourcePlatform'], maxLength: 48);

    final subnets = <Map<String, dynamic>>[];
    final rawSubnets = json['scannedSubnets'];
    if (rawSubnets is List) {
      for (final item in rawSubnets.take(maxSubnets)) {
        final s = _sanitizeSubnet(item, fallbackNow);
        if (s != null) subnets.add(s);
      }
    }

    final waypoints = <Map<String, dynamic>>[];
    final rawWaypoints = json['zoneSurveyWaypoints'];
    if (rawWaypoints is List) {
      for (final item in rawWaypoints.take(maxWaypoints)) {
        final wp = _sanitizeWaypoint(item, fallbackNow);
        if (wp != null) waypoints.add(wp);
      }
    }

    final labels = <Map<String, dynamic>>[];
    final rawLabels = json['customDeviceLabels'];
    if (rawLabels is List) {
      for (final item in rawLabels.take(maxLabels)) {
        final l = _sanitizeLabel(item, fallbackNow);
        if (l != null) labels.add(l);
      }
    }

    final trustedMacs = <String>[];
    final seenMacs = <String>{};
    final rawTrusted = json['trustedMacAllowlist'];
    if (rawTrusted is List) {
      for (final item in rawTrusted.take(maxTrustedMacs)) {
        final norm = Ipv4.normalizeMac(item.toString());
        if (norm.isNotEmpty && seenMacs.add(norm)) trustedMacs.add(norm);
      }
    }

    final enterpriseOuis = <String, List<String>>{};
    final rawOuis = json['authorizedEnterpriseApOuis'];
    if (rawOuis is Map) {
      int ssidCount = 0;
      for (final entry in rawOuis.entries) {
        if (ssidCount >= maxEnterpriseSsids) break;
        final ssidKey = BridgeProtocol.sanitizeText(entry.key, maxLength: 64).toLowerCase();
        if (ssidKey.isEmpty || entry.value is! List) continue;
        final cleanSet = <String>{};
        for (final rawOui in (entry.value as List).take(maxOuisPerSsid)) {
          final cleaned = rawOui.toString().trim().toUpperCase().replaceAll(RegExp(r'[^0-9A-F]'), '');
          if (cleaned.length >= 6) {
            final prefix = cleaned.substring(0, 6);
            if (_ouiHexRe.hasMatch(prefix)) cleanSet.add(prefix);
          }
        }
        if (cleanSet.isNotEmpty) {
          enterpriseOuis[ssidKey] = cleanSet.toList()..sort();
          ssidCount++;
        }
      }
    }

    final floorplan = FloorplanSurveyData.fromJson(json['floorplan'])?.toJson();

    final snap = SiteSurveyProjectSnapshot(
      projectName: projectName,
      sourcePlatform: sourcePlatform,
      exportedAt: exportedAt,
      scannedSubnets: subnets,
      zoneSurveyWaypoints: waypoints,
      customDeviceLabels: labels,
      trustedMacAllowlist: trustedMacs,
      authorizedEnterpriseApOuis: enterpriseOuis,
      floorplan: floorplan,
    );
    if (snap.isEmpty) {
      onError?.call('SURVEY_EMPTY');
      return null;
    }
    return snap;
  }
}

/// Persisted site survey handoff snapshot (`site_survey.json`, mode `0600`).
class SiteSurveyStore {
  final File file;
  SiteSurveyProjectSnapshot? _current;
  Future<void> _writeChain = Future<void>.value();

  SiteSurveyStore(this.file);

  SiteSurveyProjectSnapshot? get current => _current;
  bool get hasSnapshot => _current != null;
  int get subnetCount => _current?.scannedSubnets.length ?? 0;
  int get waypointCount => _current?.zoneSurveyWaypoints.length ?? 0;

  Future<void> load() async {
    _current = null;
    try {
      await refuseSymlinkPathAndAncestors(file.path, 'site survey file');
      if (!await file.exists()) return;
      final len = await file.length();
      if (len <= 0 || len > BridgeProtocol.maxSurveyRequestBodyBytes) return;
      final decoded = jsonDecode(await file.readAsString());
      _current = SiteSurveyProjectSnapshot.parse(decoded);
    } catch (_) {
      _current = null;
    }
  }

  Future<void> save(SiteSurveyProjectSnapshot snapshot) {
    final bytes = utf8.encode(jsonEncode(snapshot.toJson()));
    if (bytes.length > BridgeProtocol.maxSurveyRequestBodyBytes) {
      return Future<void>.error(
        const FormatException('Serialized site survey exceeds maxSurveyRequestBodyBytes.'),
      );
    }
    final previous = _current;
    _current = snapshot;
    final next = _writeChain.catchError((Object _) {}).then((_) async {
      try {
        await writeSecretFileAtomic(file, bytes);
      } catch (_) {
        if (identical(_current, snapshot)) {
          _current = previous;
        }
        rethrow;
      }
    });
    _writeChain = next;
    return next;
  }

  Future<void> clear() {
    _current = null;
    final next = _writeChain.catchError((Object _) {}).then((_) async {
      try {
        await refuseSymlinkPathAndAncestors(file.path, 'site survey file');
      } on BridgeSecurityException {
        return;
      }
      if (await file.exists()) await file.delete();
    });
    _writeChain = next;
    return next;
  }
}
