/// LanKinetix Architectural Floorplan Signal Survey & Iso-Contour Heatmap Engine.
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
///
/// Pure Dart (zero Flutter imports) shared across the mobile app (`lib/`),
/// Desktop app (`lankinetix_desktop/lib/`), standalone CLI (`lankinetix_cli/`),
/// and [CommercialAuditReportBuilder] HTML5 / Print-to-PDF reports:
/// - Strict raster-only data URI sanitization (PNG / JPEG / WebP magic bytes only; SVG/XSS refused)
/// - Even-odd ray-casting building perimeter clip polygon (prevents dead-spot/signal bleed outside walls)
/// - Inverse Distance Weighting (IDW, p = 2.5) with smooth cubic-Hermite distance-confidence fade
/// - Marching-Squares iso-dBm vector contour extraction (-60 / -70 / -78 dBm)
/// - Zero-JS, strict-CSP inline architectural SVG & Before-vs-After delta sheet rendering
library;

import 'dart:convert';
import 'dart:math' as math;

import 'bridge_protocol.dart';

double? _safeFiniteDouble(Object? raw) {
  double? v;
  if (raw is num) {
    v = raw.toDouble();
  } else if (raw is String) {
    v = double.tryParse(raw.trim());
  }
  return (v != null && v.isFinite) ? v : null;
}

int? _safeFiniteInt(Object? raw) {
  if (raw is int) return raw;
  if (raw is num && raw.isFinite) return raw.toInt();
  if (raw is String) return int.tryParse(raw.trim());
  return null;
}

double _clampFinite(double value, double minVal, double maxVal, double fallback) {
  if (!value.isFinite) return fallback;
  if (value < minVal) return minVal;
  if (value > maxVal) return maxVal;
  return value;
}

/// Normalized 2D coordinate (`0.0..1.0` across canvas width/height).
class FloorplanPoint {
  final double xNorm;
  final double yNorm;

  const FloorplanPoint(double xNorm, double yNorm)
      : xNorm = xNorm != xNorm ? 0.0 : (xNorm < 0.0 ? 0.0 : (xNorm > 1.0 ? 1.0 : xNorm)),
        yNorm = yNorm != yNorm ? 0.0 : (yNorm < 0.0 ? 0.0 : (yNorm > 1.0 ? 1.0 : yNorm));

  static double _round4(double v) => (v * 10000.0).round() / 10000.0;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'xNorm': _round4(xNorm),
        'yNorm': _round4(yNorm),
      };

  static FloorplanPoint? fromJson(Object? raw) {
    if (raw is! Map) return null;
    final x = _safeFiniteDouble(raw['xNorm']);
    final y = _safeFiniteDouble(raw['yNorm']);
    if (x == null || y == null) return null;
    return FloorplanPoint(x, y);
  }
}

/// Hardware or proposed AP placement pin anchored to normalized floorplan coordinates.
class FloorplanPin {
  static const Set<String> validKinds = <String>{
    'gateway',
    'ap',
    'extender',
    'proposed_ap',
  };

  final String id;
  final String kind;
  final String label;
  final double xNorm;
  final double yNorm;
  final String band;
  final int channel;

  const FloorplanPin({
    required this.id,
    required this.kind,
    required this.label,
    required this.xNorm,
    required this.yNorm,
    this.band = '',
    this.channel = 0,
  });

  static String sanitizeKind(String raw) {
    final norm = raw.trim().toLowerCase();
    return validKinds.contains(norm) ? norm : 'ap';
  }

  FloorplanPin copyWith({
    String? id,
    String? kind,
    String? label,
    double? xNorm,
    double? yNorm,
    String? band,
    int? channel,
  }) {
    return FloorplanPin(
      id: id ?? this.id,
      kind: sanitizeKind(kind ?? this.kind),
      label: BridgeProtocol.sanitizeText(label ?? this.label, maxLength: 48),
      xNorm: _clampFinite(xNorm ?? this.xNorm, 0.0, 1.0, this.xNorm),
      yNorm: _clampFinite(yNorm ?? this.yNorm, 0.0, 1.0, this.yNorm),
      band: BridgeProtocol.sanitizeText(band ?? this.band, maxLength: 16),
      channel: (channel ?? this.channel).clamp(0, 255),
    );
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'id': id,
        'kind': kind,
        'label': label,
        'xNorm': FloorplanPoint._round4(xNorm),
        'yNorm': FloorplanPoint._round4(yNorm),
        if (band.isNotEmpty) 'band': band,
        if (channel > 0) 'channel': channel,
      };

  static FloorplanPin? fromJson(Object? raw, {int fallbackIndex = 0}) {
    if (raw is! Map) return null;
    final x = _safeFiniteDouble(raw['xNorm']);
    final y = _safeFiniteDouble(raw['yNorm']);
    if (x == null || y == null) return null;
    final rawId = BridgeProtocol.sanitizeText(raw['id'], maxLength: 40);
    final kind = sanitizeKind((raw['kind'] ?? 'ap').toString());
    final rawLabel = BridgeProtocol.sanitizeText(raw['label'], maxLength: 48);
    final fallbackLabel = switch (kind) {
      'gateway' => 'Gateway',
      'extender' => 'Extender',
      'proposed_ap' => '+ Proposed AP',
      _ => 'Access Point',
    };
    return FloorplanPin(
      id: rawId.isNotEmpty ? rawId : 'pin_$fallbackIndex',
      kind: kind,
      label: rawLabel.isNotEmpty ? rawLabel : fallbackLabel,
      xNorm: x.clamp(0.0, 1.0),
      yNorm: y.clamp(0.0, 1.0),
      band: BridgeProtocol.sanitizeText(raw['band'], maxLength: 16),
      channel: (_safeFiniteInt(raw['channel']) ?? 0).clamp(0, 255),
    );
  }
}

/// Optional 2-point metric scale calibration on the floorplan.
class FloorplanScaleCalibration {
  final FloorplanPoint p1;
  final FloorplanPoint p2;
  final double meters;

  const FloorplanScaleCalibration({
    required this.p1,
    required this.p2,
    required double meters,
  }) : meters = meters != meters ? 10.0 : (meters < 0.5 ? 0.5 : (meters > 500.0 ? 500.0 : meters));

  /// Normalized distance between [p1] and [p2] corrected for canvas [aspectRatio].
  double distanceNorm(double aspectRatio) {
    final safeAspect = _clampFinite(aspectRatio, 0.5, 2.5, 1.5);
    final dx = (p2.xNorm - p1.xNorm) * safeAspect;
    final dy = p2.yNorm - p1.yNorm;
    return math.sqrt(dx * dx + dy * dy);
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'p1': p1.toJson(),
        'p2': p2.toJson(),
        'meters': (meters * 100.0).round() / 100.0,
      };

  static FloorplanScaleCalibration? fromJson(Object? raw) {
    if (raw is! Map) return null;
    final p1 = FloorplanPoint.fromJson(raw['p1']);
    final p2 = FloorplanPoint.fromJson(raw['p2']);
    final m = _safeFiniteDouble(raw['meters']);
    if (p1 == null || p2 == null || m == null || m <= 0) {
      return null;
    }
    return FloorplanScaleCalibration(
      p1: p1,
      p2: p2,
      meters: m.clamp(0.5, 500.0),
    );
  }
}

/// Survey waypoint mapped onto normalized architectural floorplan coordinates.
class FloorplanWaypoint {
  final int number;
  final String zoneName;
  final double xNorm;
  final double yNorm;
  final int rssiDbm;
  final String ssid;
  final String bssid;
  final int frequencyMhz;
  final int channel;
  final String surveyPhase;

  const FloorplanWaypoint({
    required this.number,
    required this.zoneName,
    required double xNorm,
    required double yNorm,
    required int rssiDbm,
    this.ssid = '',
    this.bssid = '',
    this.frequencyMhz = 0,
    this.channel = 0,
    String surveyPhase = 'before',
  })  : xNorm = xNorm != xNorm ? 0.0 : (xNorm < 0.0 ? 0.0 : (xNorm > 1.0 ? 1.0 : xNorm)),
        yNorm = yNorm != yNorm ? 0.0 : (yNorm < 0.0 ? 0.0 : (yNorm > 1.0 ? 1.0 : yNorm)),
        rssiDbm = rssiDbm < -120 ? -120 : (rssiDbm > -15 ? -15 : rssiDbm),
        surveyPhase = surveyPhase == 'after' ? 'after' : 'before';

  static String normalizePhase(Object? raw) {
    final v = (raw ?? '').toString().trim().toLowerCase();
    return v == 'after' ? 'after' : 'before';
  }

  String get verdictCode {
    if (rssiDbm >= -60) return 'PASS';
    if (rssiDbm >= -70) return 'GOOD';
    if (rssiDbm >= -78) return 'MARGINAL';
    return 'FAIL';
  }
}

/// Full floorplan project state stored in local state and `lankinetix.site_project.v1`.
class FloorplanSurveyData {
  static const int maxRasterDataUriLength = 160000;
  static const int maxRawImageBytes = 118000;
  static const int maxPerimeterVertices = 32;
  static const int maxPins = 48;

  static const Set<String> validTemplateIds = <String>{
    'clinic_office',
    'hospitality_pub',
    'residential_2floor',
    'blank_grid',
    'custom_image',
  };

  static const List<String> _allowedRasterDataUriPrefixes = <String>[
    'data:image/png;base64,',
    'data:image/jpeg;base64,',
    'data:image/webp;base64,',
  ];

  final String title;
  final String templateId;
  final bool blueprintCleanup;
  final String? imageDataUri;
  final double aspectRatio;
  final FloorplanScaleCalibration? scale;
  final List<FloorplanPoint> perimeterPolygon;
  final List<FloorplanPin> pins;
  final bool beforeAfterEnabled;
  final DateTime? updatedAt;

  const FloorplanSurveyData({
    this.title = '',
    this.templateId = 'blank_grid',
    this.blueprintCleanup = true,
    this.imageDataUri,
    this.aspectRatio = 1.5,
    this.scale,
    this.perimeterPolygon = const <FloorplanPoint>[],
    this.pins = const <FloorplanPin>[],
    this.beforeAfterEnabled = true,
    this.updatedAt,
  });

  bool get hasContent =>
      (imageDataUri != null && imageDataUri!.isNotEmpty) ||
      pins.isNotEmpty ||
      perimeterPolygon.length >= 3 ||
      scale != null ||
      templateId != 'blank_grid' ||
      title.trim().isNotEmpty;

  static String sanitizeTemplateId(Object? raw) {
    final s = (raw ?? '').toString().trim().toLowerCase();
    return validTemplateIds.contains(s) ? s : 'blank_grid';
  }

  /// Linear O(n), O(1)-stack validator for strict base64 PNG/JPEG/WebP data URIs.
  ///
  /// Avoids bounded-quantifier `RegExp` patterns (e.g. `{16,160000}`), which
  /// overflow Dart Release AOT Irregexp's matcher stack on multi-KB images.
  /// Also validates canonical base64 length/padding and verifies decoded raster magic bytes
  /// match the declared MIME type (blocking polyglot SVG/HTML/corrupt payloads).
  static bool isSafeBase64RasterDataUri(
    String? raw, {
    required int maxPayloadLength,
    int? maxTotalLength,
  }) {
    if (raw == null) return false;
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return false;
    if (maxTotalLength != null && trimmed.length > maxTotalLength) return false;

    int payloadStart = -1;
    String declaredMime = '';
    for (final prefix in _allowedRasterDataUriPrefixes) {
      if (trimmed.startsWith(prefix)) {
        payloadStart = prefix.length;
        declaredMime = prefix.substring(5, prefix.indexOf(';'));
        break;
      }
    }
    if (payloadStart < 0) return false;

    final payloadLength = trimmed.length - payloadStart;
    if (payloadLength < 16 || payloadLength > maxPayloadLength) return false;
    if (payloadLength % 4 != 0) return false;

    int padCount = 0;
    for (int i = payloadStart; i < trimmed.length; i++) {
      final c = trimmed.codeUnitAt(i);
      if (c == 0x3D) {
        padCount++;
        if (padCount > 2) return false;
        // Padding '=' is only legal in the final 1–2 characters of a base64 stream.
        if (i < trimmed.length - 2) return false;
        continue;
      }
      if (padCount > 0) return false; // Non-'=' after '=' is malformed base64.
      final isBase64 = (c >= 0x41 && c <= 0x5A) ||
          (c >= 0x61 && c <= 0x7A) ||
          (c >= 0x30 && c <= 0x39) ||
          c == 0x2B ||
          c == 0x2F;
      if (!isBase64) return false;
    }

    // Decode only the first 16 base64 chars (12 raw bytes) to verify genuine raster magic bytes
    // in O(1) memory without copying the full multi-KB payload.
    try {
      final headerBytes = base64Decode(trimmed.substring(payloadStart, payloadStart + 16));
      final detectedMime = detectRasterMimeFromMagicBytes(headerBytes);
      if (detectedMime != declaredMime) return false;
    } catch (_) {
      return false;
    }
    return true;
  }

  /// Validates that [raw] is a strict base64 PNG/JPEG/WebP data URI within budget.
  /// Strictly rejects SVG, HTML, GIF, or arbitrary script/URI schemes.
  static bool isSafeRasterFloorplanDataUri(String? raw) =>
      isSafeBase64RasterDataUri(
        raw,
        maxPayloadLength: maxRasterDataUriLength,
        maxTotalLength: maxRasterDataUriLength,
      );

  /// Sniffs file magic bytes to verify genuine PNG, JPEG, or WebP raster headers.
  static String? detectRasterMimeFromMagicBytes(List<int> bytes) {
    if (bytes.length >= 8 &&
        bytes[0] == 0x89 &&
        bytes[1] == 0x50 &&
        bytes[2] == 0x4E &&
        bytes[3] == 0x47 &&
        bytes[4] == 0x0D &&
        bytes[5] == 0x0A &&
        bytes[6] == 0x1A &&
        bytes[7] == 0x0A) {
      return 'image/png';
    }
    if (bytes.length >= 3 &&
        bytes[0] == 0xFF &&
        bytes[1] == 0xD8 &&
        bytes[2] == 0xFF) {
      return 'image/jpeg';
    }
    if (bytes.length >= 12 &&
        bytes[0] == 0x52 &&
        bytes[1] == 0x49 &&
        bytes[2] == 0x46 &&
        bytes[3] == 0x46 &&
        bytes[8] == 0x57 &&
        bytes[9] == 0x45 &&
        bytes[10] == 0x42 &&
        bytes[11] == 0x50) {
      return 'image/webp';
    }
    return null;
  }

  /// Encodes verified raw raster bytes into a bounded, CSP-safe data URI or returns `null`.
  static String? encodeSafeRasterBytesToDataUri(List<int> bytes) {
    if (bytes.isEmpty || bytes.length > maxRawImageBytes) return null;
    final mime = detectRasterMimeFromMagicBytes(bytes);
    if (mime == null) return null;
    final uri = 'data:$mime;base64,${base64Encode(bytes)}';
    return isSafeRasterFloorplanDataUri(uri) ? uri : null;
  }

  /// Extracts a clamped (`0.5..2.5`) `width / height` aspect ratio from raw PNG,
  /// JPEG, or WebP headers without external image packages, or returns `null`.
  static double? detectRasterAspectRatio(List<int> bytes) {
    final mime = detectRasterMimeFromMagicBytes(bytes);
    if (mime == 'image/png') {
      if (bytes.length < 24) return null;
      // Check IHDR chunk FourCC (`0x49 0x48 0x44 0x52`) at offset 12..15.
      if (bytes[12] != 0x49 ||
          bytes[13] != 0x48 ||
          bytes[14] != 0x44 ||
          bytes[15] != 0x52) {
        return null;
      }
      final width = (bytes[16] << 24) |
          (bytes[17] << 16) |
          (bytes[18] << 8) |
          bytes[19];
      final height = (bytes[20] << 24) |
          (bytes[21] << 16) |
          (bytes[22] << 8) |
          bytes[23];
      if (width <= 0 || height <= 0) return null;
      return (width / height).clamp(0.5, 2.5);
    }

    if (mime == 'image/jpeg') {
      int i = 2;
      while (i + 1 < bytes.length) {
        if (bytes[i] != 0xFF) {
          i++;
          continue;
        }
        while (i < bytes.length && bytes[i] == 0xFF) {
          i++;
        }
        if (i >= bytes.length) break;
        final marker = bytes[i++];
        if (marker == 0x00 ||
            marker == 0x01 ||
            (marker >= 0xD0 && marker <= 0xD7)) {
          continue;
        }
        if (marker == 0xD8 || marker == 0xD9 || marker == 0xDA) {
          break;
        }
        if (i + 1 >= bytes.length) break;
        final segLen = (bytes[i] << 8) | bytes[i + 1];
        if (segLen < 2 || i + segLen > bytes.length) break;
        if (marker == 0xC0 ||
            marker == 0xC1 ||
            marker == 0xC2 ||
            marker == 0xC3) {
          if (segLen >= 7 && i + 6 < bytes.length) {
            final height = (bytes[i + 3] << 8) | bytes[i + 4];
            final width = (bytes[i + 5] << 8) | bytes[i + 6];
            if (width > 0 && height > 0) {
              return (width / height).clamp(0.5, 2.5);
            }
          }
          break;
        }
        i += segLen;
      }
      return null;
    }

    if (mime == 'image/webp') {
      if (bytes.length < 25) return null;
      final chunk = String.fromCharCodes(bytes.sublist(12, 16));
      if (chunk == 'VP8X' && bytes.length >= 30) {
        final width = 1 + (bytes[24] | (bytes[25] << 8) | (bytes[26] << 16));
        final height = 1 + (bytes[27] | (bytes[28] << 8) | (bytes[29] << 16));
        if (width <= 0 || height <= 0) return null;
        return (width / height).clamp(0.5, 2.5);
      }
      if (chunk == 'VP8 ' && bytes.length >= 30) {
        final width = (bytes[26] | (bytes[27] << 8)) & 0x3FFF;
        final height = (bytes[28] | (bytes[29] << 8)) & 0x3FFF;
        if (width <= 0 || height <= 0) return null;
        return (width / height).clamp(0.5, 2.5);
      }
      if (chunk == 'VP8L' && bytes.length >= 25) {
        final bits = bytes[21] |
            (bytes[22] << 8) |
            (bytes[23] << 16) |
            (bytes[24] << 24);
        final width = (bits & 0x3FFF) + 1;
        final height = ((bits >> 14) & 0x3FFF) + 1;
        if (width <= 0 || height <= 0) return null;
        return (width / height).clamp(0.5, 2.5);
      }
      return null;
    }

    return null;
  }

  FloorplanSurveyData copyWith({
    String? title,
    String? templateId,
    bool? blueprintCleanup,
    String? imageDataUri,
    bool clearImageDataUri = false,
    double? aspectRatio,
    FloorplanScaleCalibration? scale,
    bool clearScale = false,
    List<FloorplanPoint>? perimeterPolygon,
    List<FloorplanPin>? pins,
    bool? beforeAfterEnabled,
    DateTime? updatedAt,
  }) {
    final rawUri = clearImageDataUri ? null : (imageDataUri ?? this.imageDataUri);
    final safeUri = isSafeRasterFloorplanDataUri(rawUri) ? rawUri!.trim() : null;
    return FloorplanSurveyData(
      title: BridgeProtocol.sanitizeText(title ?? this.title, maxLength: 96),
      templateId: sanitizeTemplateId(templateId ?? this.templateId),
      blueprintCleanup: blueprintCleanup ?? this.blueprintCleanup,
      imageDataUri: safeUri,
      aspectRatio: _clampFinite(aspectRatio ?? this.aspectRatio, 0.5, 2.5, 1.5),
      scale: clearScale ? null : (scale ?? this.scale),
      perimeterPolygon: List<FloorplanPoint>.unmodifiable(
        (perimeterPolygon ?? this.perimeterPolygon).take(maxPerimeterVertices),
      ),
      pins: List<FloorplanPin>.unmodifiable((pins ?? this.pins).take(maxPins)),
      beforeAfterEnabled: beforeAfterEnabled ?? this.beforeAfterEnabled,
      updatedAt: updatedAt ?? this.updatedAt,
    );
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        if (title.isNotEmpty) 'title': title,
        'templateId': templateId,
        'blueprintCleanup': blueprintCleanup,
        if (imageDataUri != null && isSafeRasterFloorplanDataUri(imageDataUri))
          'imageDataUri': imageDataUri,
        'aspectRatio': (aspectRatio * 1000.0).round() / 1000.0,
        if (scale != null) 'scale': scale!.toJson(),
        if (perimeterPolygon.isNotEmpty)
          'perimeterPolygon': perimeterPolygon.map((p) => p.toJson()).toList(),
        if (pins.isNotEmpty) 'pins': pins.map((p) => p.toJson()).toList(),
        'beforeAfterEnabled': beforeAfterEnabled,
        if (updatedAt != null) 'updatedAt': updatedAt!.toUtc().toIso8601String(),
      };

  static FloorplanSurveyData? fromJson(Object? raw) {
    if (raw is! Map) return null;
    final title = BridgeProtocol.sanitizeText(raw['title'], maxLength: 96);
    final templateId = sanitizeTemplateId(raw['templateId']);
    final blueprintCleanup = raw['blueprintCleanup'] != false;
    final rawUri = raw['imageDataUri'] is String ? (raw['imageDataUri'] as String).trim() : null;
    final imageDataUri = isSafeRasterFloorplanDataUri(rawUri) ? rawUri : null;
    final rawAspect = _safeFiniteDouble(raw['aspectRatio']);
    final aspectRatio =
        (rawAspect != null && rawAspect.isFinite) ? rawAspect.clamp(0.5, 2.5) : 1.5;
    final scale = FloorplanScaleCalibration.fromJson(raw['scale']);

    final poly = <FloorplanPoint>[];
    if (raw['perimeterPolygon'] is List) {
      for (final item in (raw['perimeterPolygon'] as List).take(maxPerimeterVertices)) {
        final p = FloorplanPoint.fromJson(item);
        if (p != null) poly.add(p);
      }
    }

    final pins = <FloorplanPin>[];
    if (raw['pins'] is List) {
      int idx = 0;
      for (final item in (raw['pins'] as List).take(maxPins)) {
        final pin = FloorplanPin.fromJson(item, fallbackIndex: idx++);
        if (pin != null) pins.add(pin);
      }
    }

    final beforeAfterEnabled = raw['beforeAfterEnabled'] != false;
    final updatedAt = DateTime.tryParse((raw['updatedAt'] ?? '').toString())?.toUtc();

    final parsed = FloorplanSurveyData(
      title: title,
      templateId: imageDataUri != null && templateId == 'blank_grid'
          ? 'custom_image'
          : templateId,
      blueprintCleanup: blueprintCleanup,
      imageDataUri: imageDataUri,
      aspectRatio: aspectRatio,
      scale: scale,
      perimeterPolygon: List<FloorplanPoint>.unmodifiable(poly),
      pins: List<FloorplanPin>.unmodifiable(pins),
      beforeAfterEnabled: beforeAfterEnabled,
      updatedAt: updatedAt,
    );
    return parsed.hasContent ? parsed : null;
  }
}

/// Architectural wall segment in normalized `0..1` CAD space.
class FloorplanWallSegment {
  final double x1;
  final double y1;
  final double x2;
  final double y2;
  final bool exterior;
  final bool dashed;

  const FloorplanWallSegment(
    this.x1,
    this.y1,
    this.x2,
    this.y2, {
    this.exterior = false,
    this.dashed = false,
  });
}

/// Room label inside an architectural starter template.
class FloorplanRoomLabel {
  final double x;
  final double y;
  final String title;
  final String subtitle;

  const FloorplanRoomLabel(
    this.x,
    this.y,
    this.title, {
    this.subtitle = '',
  });
}

/// Architectural door-swing arc centered at `(hingeX, hingeY)`.
class FloorplanDoorArc {
  final double hingeX;
  final double hingeY;
  final double radius;
  final double startDeg;
  final double sweepDeg;

  const FloorplanDoorArc(
    this.hingeX,
    this.hingeY,
    this.radius,
    this.startDeg,
    this.sweepDeg,
  );
}

/// Complete architectural starter template definition.
class FloorplanTemplateSpec {
  final String id;
  final String displayName;
  final double aspectRatio;
  final List<FloorplanWallSegment> walls;
  final List<FloorplanRoomLabel> rooms;
  final List<FloorplanDoorArc> doors;
  final List<FloorplanPoint> defaultPerimeter;

  const FloorplanTemplateSpec({
    required this.id,
    required this.displayName,
    required this.aspectRatio,
    required this.walls,
    required this.rooms,
    this.doors = const <FloorplanDoorArc>[],
    this.defaultPerimeter = const <FloorplanPoint>[],
  });
}

/// Pure-Dart library of architectural starter CAD floorplans shared between Flutter canvas and HTML/PDF SVG.
class FloorplanTemplateGeometry {
  FloorplanTemplateGeometry._();

  static const FloorplanTemplateSpec clinicOffice = FloorplanTemplateSpec(
    id: 'clinic_office',
    displayName: 'Clinic / Multi-Room Office',
    aspectRatio: 1.5,
    defaultPerimeter: <FloorplanPoint>[
      FloorplanPoint(0.06, 0.08),
      FloorplanPoint(0.94, 0.08),
      FloorplanPoint(0.94, 0.90),
      FloorplanPoint(0.06, 0.90),
    ],
    walls: <FloorplanWallSegment>[
      // Outer shell with entrance & fire-exit breaks
      FloorplanWallSegment(0.06, 0.08, 0.22, 0.08, exterior: true),
      FloorplanWallSegment(0.28, 0.08, 0.94, 0.08, exterior: true),
      FloorplanWallSegment(0.94, 0.08, 0.94, 0.90, exterior: true),
      FloorplanWallSegment(0.94, 0.90, 0.06, 0.90, exterior: true),
      FloorplanWallSegment(0.06, 0.90, 0.06, 0.08, exterior: true),
      // Upper wing horizontal corridor line (y = 0.44) with doorway gaps
      FloorplanWallSegment(0.06, 0.44, 0.26, 0.44),
      FloorplanWallSegment(0.34, 0.44, 0.56, 0.44),
      FloorplanWallSegment(0.64, 0.44, 0.72, 0.44),
      FloorplanWallSegment(0.72, 0.44, 0.94, 0.44, dashed: true),
      // Lower corridor line (y = 0.56) with doorway gaps
      FloorplanWallSegment(0.06, 0.56, 0.24, 0.56),
      FloorplanWallSegment(0.32, 0.56, 0.50, 0.56),
      FloorplanWallSegment(0.58, 0.56, 0.72, 0.56),
      FloorplanWallSegment(0.78, 0.56, 0.94, 0.56),
      // Upper partitions
      FloorplanWallSegment(0.38, 0.08, 0.38, 0.34),
      FloorplanWallSegment(0.72, 0.08, 0.72, 0.44),
      // Lower partitions (including lead-lined partition wall between Surgery 1 & 2)
      FloorplanWallSegment(0.36, 0.56, 0.36, 0.90),
      FloorplanWallSegment(0.56, 0.56, 0.56, 0.90, dashed: true),
      FloorplanWallSegment(0.74, 0.56, 0.74, 0.90),
    ],
    doors: <FloorplanDoorArc>[
      FloorplanDoorArc(0.22, 0.08, 0.055, 0, 90),
      FloorplanDoorArc(0.26, 0.44, 0.055, 270, 90),
      FloorplanDoorArc(0.56, 0.44, 0.055, 270, 90),
      FloorplanDoorArc(0.24, 0.56, 0.055, 0, 90),
      FloorplanDoorArc(0.50, 0.56, 0.055, 0, 90),
      FloorplanDoorArc(0.72, 0.56, 0.050, 0, 90),
    ],
    rooms: <FloorplanRoomLabel>[
      FloorplanRoomLabel(0.22, 0.24, 'RECEPTION & EPOS', subtitle: '6 GHz Core'),
      FloorplanRoomLabel(0.55, 0.24, 'PATIENT WAITING', subtitle: 'Guest VLAN'),
      FloorplanRoomLabel(0.83, 0.25, 'PRACTICE OFFICE', subtitle: '1st Floor'),
      FloorplanRoomLabel(0.50, 0.50, 'CENTRAL CORRIDOR', subtitle: ''),
      FloorplanRoomLabel(0.21, 0.74, 'SURGERY SUITE 1', subtitle: 'Ground'),
      FloorplanRoomLabel(0.46, 0.74, 'SURGERY SUITE 2', subtitle: 'Lead Wall'),
      FloorplanRoomLabel(0.65, 0.74, 'STERILIZATION LAB', subtitle: 'Decon'),
      FloorplanRoomLabel(0.84, 0.74, 'COMMS / BASEMENT', subtitle: 'Lower Level'),
    ],
  );

  static const FloorplanTemplateSpec hospitalityPub = FloorplanTemplateSpec(
    id: 'hospitality_pub',
    displayName: 'Pub / Hospitality Ground Floor',
    aspectRatio: 1.5,
    defaultPerimeter: <FloorplanPoint>[
      FloorplanPoint(0.06, 0.08),
      FloorplanPoint(0.94, 0.08),
      FloorplanPoint(0.94, 0.90),
      FloorplanPoint(0.06, 0.90),
    ],
    walls: <FloorplanWallSegment>[
      FloorplanWallSegment(0.06, 0.08, 0.40, 0.08, exterior: true),
      FloorplanWallSegment(0.48, 0.08, 0.94, 0.08, exterior: true),
      FloorplanWallSegment(0.94, 0.08, 0.94, 0.90, exterior: true),
      FloorplanWallSegment(0.94, 0.90, 0.06, 0.90, exterior: true),
      FloorplanWallSegment(0.06, 0.90, 0.06, 0.08, exterior: true),
      // Bar servery & kitchen divide
      FloorplanWallSegment(0.06, 0.54, 0.34, 0.54),
      FloorplanWallSegment(0.42, 0.54, 0.64, 0.54),
      FloorplanWallSegment(0.72, 0.54, 0.94, 0.54, dashed: true),
      FloorplanWallSegment(0.54, 0.08, 0.54, 0.42),
      FloorplanWallSegment(0.66, 0.54, 0.66, 0.90),
      // Bar counter island
      FloorplanWallSegment(0.18, 0.24, 0.42, 0.24, dashed: true),
      FloorplanWallSegment(0.42, 0.24, 0.42, 0.38, dashed: true),
    ],
    doors: <FloorplanDoorArc>[
      FloorplanDoorArc(0.40, 0.08, 0.06, 0, 90),
      FloorplanDoorArc(0.34, 0.54, 0.055, 0, 90),
      FloorplanDoorArc(0.64, 0.54, 0.055, 0, 90),
    ],
    rooms: <FloorplanRoomLabel>[
      FloorplanRoomLabel(0.28, 0.30, 'MAIN BAR & EPOS', subtitle: 'PDQ / Printers'),
      FloorplanRoomLabel(0.74, 0.30, 'LOUNGE & JUKEBOX', subtitle: 'Guest Wi-Fi'),
      FloorplanRoomLabel(0.22, 0.72, 'DINING ROOM', subtitle: 'Table Orders'),
      FloorplanRoomLabel(0.50, 0.72, 'KITCHEN PASS', subtitle: 'Thermal KDS'),
      FloorplanRoomLabel(0.80, 0.72, 'CELLAR / PATIO', subtitle: 'Dense Stone'),
    ],
  );

  static const FloorplanTemplateSpec residential2Floor = FloorplanTemplateSpec(
    id: 'residential_2floor',
    displayName: 'Residential / Home Office',
    aspectRatio: 1.5,
    defaultPerimeter: <FloorplanPoint>[
      FloorplanPoint(0.08, 0.10),
      FloorplanPoint(0.92, 0.10),
      FloorplanPoint(0.92, 0.88),
      FloorplanPoint(0.08, 0.88),
    ],
    walls: <FloorplanWallSegment>[
      FloorplanWallSegment(0.08, 0.10, 0.92, 0.10, exterior: true),
      FloorplanWallSegment(0.92, 0.10, 0.92, 0.88, exterior: true),
      FloorplanWallSegment(0.92, 0.88, 0.08, 0.88, exterior: true),
      FloorplanWallSegment(0.08, 0.88, 0.08, 0.10, exterior: true),
      FloorplanWallSegment(0.50, 0.10, 0.50, 0.88, dashed: true),
      FloorplanWallSegment(0.08, 0.48, 0.32, 0.48),
      FloorplanWallSegment(0.40, 0.48, 0.50, 0.48),
      FloorplanWallSegment(0.50, 0.52, 0.72, 0.52),
      FloorplanWallSegment(0.80, 0.52, 0.92, 0.52),
    ],
    doors: <FloorplanDoorArc>[
      FloorplanDoorArc(0.32, 0.48, 0.055, 0, 90),
      FloorplanDoorArc(0.72, 0.52, 0.055, 0, 90),
    ],
    rooms: <FloorplanRoomLabel>[
      FloorplanRoomLabel(0.29, 0.28, 'LIVING ROOM', subtitle: 'ONT / Router'),
      FloorplanRoomLabel(0.29, 0.70, 'KITCHEN / DINER', subtitle: 'Ground Floor'),
      FloorplanRoomLabel(0.71, 0.30, 'HOME OFFICE', subtitle: '1st Floor'),
      FloorplanRoomLabel(0.71, 0.70, 'MASTER BEDROOM', subtitle: 'Extender Zone'),
    ],
  );

  static const FloorplanTemplateSpec blankGrid = FloorplanTemplateSpec(
    id: 'blank_grid',
    displayName: 'Blank Architectural CAD Grid',
    aspectRatio: 1.5,
    walls: <FloorplanWallSegment>[
      FloorplanWallSegment(0.05, 0.07, 0.95, 0.07, exterior: true),
      FloorplanWallSegment(0.95, 0.07, 0.95, 0.92, exterior: true),
      FloorplanWallSegment(0.95, 0.92, 0.05, 0.92, exterior: true),
      FloorplanWallSegment(0.05, 0.92, 0.05, 0.07, exterior: true),
    ],
    rooms: <FloorplanRoomLabel>[],
  );

  static const List<FloorplanTemplateSpec> allTemplates = <FloorplanTemplateSpec>[
    clinicOffice,
    hospitalityPub,
    residential2Floor,
    blankGrid,
  ];

  static FloorplanTemplateSpec forId(String templateId) {
    switch (templateId.trim().toLowerCase()) {
      case 'clinic_office':
        return clinicOffice;
      case 'hospitality_pub':
        return hospitalityPub;
      case 'residential_2floor':
        return residential2Floor;
      default:
        return blankGrid;
    }
  }
}

/// Interpolated RSSI and confidence lattice used for band fill & Marching Squares contours.
class FloorplanHeatmapGrid {
  final int cols;
  final int rows;

  /// Cell center RSSI values (`cols * rows`, `double.nan` when outside perimeter/empty).
  final List<double> cellRssi;

  /// Cell center distance-confidence alpha (`0.0..1.0`, `0.0` outside fade/perimeter).
  final List<double> cellConfidence;

  /// Vertex RSSI lattice (`(cols + 1) * (rows + 1)`).
  final List<double> vertexRssi;

  /// Vertex distance-confidence lattice (`(cols + 1) * (rows + 1)`).
  final List<double> vertexConfidence;

  const FloorplanHeatmapGrid({
    required this.cols,
    required this.rows,
    required this.cellRssi,
    required this.cellConfidence,
    required this.vertexRssi,
    required this.vertexConfidence,
  });

  double vertexRssiAt(int vx, int vy) => vertexRssi[vy * (cols + 1) + vx];
  double vertexConfAt(int vx, int vy) => vertexConfidence[vy * (cols + 1) + vx];
  double cellRssiAt(int cx, int cy) => cellRssi[cy * cols + cx];
  double cellConfAt(int cx, int cy) => cellConfidence[cy * cols + cx];
}

/// Pure-Dart IDW interpolation, perimeter ray-casting, Marching-Squares contour & CAD SVG engine.
class FloorplanHeatmapEngine {
  FloorplanHeatmapEngine._();

  static const double passThresholdDbm = -60.0;
  static const double goodThresholdDbm = -70.0;
  static const double marginalThresholdDbm = -78.0;

  static const double idwPower = 2.5;
  static const double confidenceFullRadius = 0.16;
  static const double confidenceFadeRadius = 0.42;
  static const double minContourConfidence = 0.22;

  /// Even-odd ray-casting point-in-polygon test. Returns `true` when [polygon] has `< 3` points.
  static bool isPointInPolygon(
    double x,
    double y,
    List<FloorplanPoint> polygon,
  ) {
    if (polygon.length < 3) return true;
    bool inside = false;
    int j = polygon.length - 1;
    for (int i = 0; i < polygon.length; i++) {
      final xi = polygon[i].xNorm;
      final yi = polygon[i].yNorm;
      final xj = polygon[j].xNorm;
      final yj = polygon[j].yNorm;
      final intersects = ((yi > y) != (yj > y)) &&
          (x < (xj - xi) * (y - yi) / ((yj - yi).abs() < 1e-12 ? 1e-12 : (yj - yi)) + xi);
      if (intersects) {
        inside = !inside;
      }
      j = i;
    }
    return inside;
  }

  /// Evaluates aspect-corrected IDW (`p = 2.5`) and smooth distance-confidence fade at `(xNorm, yNorm)`.
  /// Returns `null` when [waypoints] is empty or the point falls outside [perimeterPolygon].
  static ({double rssiDbm, double confidence})? evaluateIdw({
    required double xNorm,
    required double yNorm,
    required List<FloorplanWaypoint> waypoints,
    double aspectRatio = 1.5,
    List<FloorplanPoint> perimeterPolygon = const <FloorplanPoint>[],
  }) {
    if (waypoints.isEmpty) return null;
    if (!isPointInPolygon(xNorm, yNorm, perimeterPolygon)) return null;

    final safeAspect = aspectRatio.clamp(0.5, 2.5);
    double weightSum = 0.0;
    double weightedRssiSum = 0.0;
    double minDist = double.infinity;

    for (final wp in waypoints) {
      final dx = (xNorm - wp.xNorm) * safeAspect;
      final dy = yNorm - wp.yNorm;
      final dist = math.sqrt(dx * dx + dy * dy);
      if (dist < minDist) {
        minDist = dist;
      }
      if (dist < 1e-6) {
        return (rssiDbm: wp.rssiDbm.toDouble(), confidence: 1.0);
      }
      final w = 1.0 / math.pow(dist, idwPower);
      weightSum += w;
      weightedRssiSum += w * wp.rssiDbm;
    }

    if (weightSum <= 0.0 || !weightSum.isFinite) return null;

    final double confidence;
    if (minDist <= confidenceFullRadius) {
      confidence = 1.0;
    } else if (minDist >= confidenceFadeRadius) {
      confidence = 0.0;
    } else {
      final t = (minDist - confidenceFullRadius) /
          (confidenceFadeRadius - confidenceFullRadius);
      // Smooth cubic Hermite falloff so unsurveyed corners fade cleanly to transparent.
      confidence = (1.0 - (3.0 * t * t - 2.0 * t * t * t)).clamp(0.0, 1.0);
    }

    return (
      rssiDbm: (weightedRssiSum / weightSum).clamp(-120.0, -15.0),
      confidence: confidence,
    );
  }

  /// Computes IDW RSSI & confidence across a `(cols) x (rows)` cell grid plus `(cols+1) x (rows+1)` vertex lattice.
  static FloorplanHeatmapGrid computeGrid({
    required List<FloorplanWaypoint> waypoints,
    double aspectRatio = 1.5,
    List<FloorplanPoint> perimeterPolygon = const <FloorplanPoint>[],
    int cols = 48,
    int rows = 32,
  }) {
    final safeCols = cols.clamp(8, 96);
    final safeRows = rows.clamp(8, 64);
    final cellRssi = List<double>.filled(safeCols * safeRows, double.nan);
    final cellConf = List<double>.filled(safeCols * safeRows, 0.0);

    for (int cy = 0; cy < safeRows; cy++) {
      final y = (cy + 0.5) / safeRows;
      for (int cx = 0; cx < safeCols; cx++) {
        final x = (cx + 0.5) / safeCols;
        final res = evaluateIdw(
          xNorm: x,
          yNorm: y,
          waypoints: waypoints,
          aspectRatio: aspectRatio,
          perimeterPolygon: perimeterPolygon,
        );
        if (res != null) {
          cellRssi[cy * safeCols + cx] = res.rssiDbm;
          cellConf[cy * safeCols + cx] = res.confidence;
        }
      }
    }

    final vCols = safeCols + 1;
    final vRows = safeRows + 1;
    final vertexRssi = List<double>.filled(vCols * vRows, double.nan);
    final vertexConf = List<double>.filled(vCols * vRows, 0.0);

    for (int vy = 0; vy < vRows; vy++) {
      final y = vy / safeRows;
      for (int vx = 0; vx < vCols; vx++) {
        final x = vx / safeCols;
        final res = evaluateIdw(
          xNorm: x,
          yNorm: y,
          waypoints: waypoints,
          aspectRatio: aspectRatio,
          perimeterPolygon: perimeterPolygon,
        );
        if (res != null) {
          vertexRssi[vy * vCols + vx] = res.rssiDbm;
          vertexConf[vy * vCols + vx] = res.confidence;
        }
      }
    }

    return FloorplanHeatmapGrid(
      cols: safeCols,
      rows: safeRows,
      cellRssi: cellRssi,
      cellConfidence: cellConf,
      vertexRssi: vertexRssi,
      vertexConfidence: vertexConf,
    );
  }

  /// Extracts Marching-Squares iso-dBm line segments at [thresholdDbm] across [grid].
  static List<({double x1, double y1, double x2, double y2})> extractIsoContours({
    required FloorplanHeatmapGrid grid,
    required double thresholdDbm,
  }) {
    final segments = <({double x1, double y1, double x2, double y2})>[];
    final cols = grid.cols;
    final rows = grid.rows;

    double interp(double a, double b) {
      final denom = b - a;
      if (denom.abs() < 1e-6) return 0.5;
      return ((thresholdDbm - a) / denom).clamp(0.0, 1.0);
    }

    for (int cy = 0; cy < rows; cy++) {
      final yTop = cy / rows;
      final yBot = (cy + 1) / rows;
      for (int cx = 0; cx < cols; cx++) {
        final xLeft = cx / cols;
        final xRight = (cx + 1) / cols;

        final c0 = grid.vertexConfAt(cx, cy); // top-left
        final c1 = grid.vertexConfAt(cx + 1, cy); // top-right
        final c2 = grid.vertexConfAt(cx + 1, cy + 1); // bottom-right
        final c3 = grid.vertexConfAt(cx, cy + 1); // bottom-left

        if (c0 < minContourConfidence ||
            c1 < minContourConfidence ||
            c2 < minContourConfidence ||
            c3 < minContourConfidence) {
          continue;
        }

        final v0 = grid.vertexRssiAt(cx, cy);
        final v1 = grid.vertexRssiAt(cx + 1, cy);
        final v2 = grid.vertexRssiAt(cx + 1, cy + 1);
        final v3 = grid.vertexRssiAt(cx, cy + 1);
        if (v0.isNaN || v1.isNaN || v2.isNaN || v3.isNaN) continue;

        final b0 = v0 >= thresholdDbm ? 8 : 0;
        final b1 = v1 >= thresholdDbm ? 4 : 0;
        final b2 = v2 >= thresholdDbm ? 2 : 0;
        final b3 = v3 >= thresholdDbm ? 1 : 0;
        final code = b0 | b1 | b2 | b3;
        if (code == 0 || code == 15) continue;

        // Edge points: Top (0), Right (1), Bottom (2), Left (3)
        final topX = xLeft + interp(v0, v1) * (xRight - xLeft);
        final rightY = yTop + interp(v1, v2) * (yBot - yTop);
        final botX = xLeft + interp(v3, v2) * (xRight - xLeft);
        final leftY = yTop + interp(v0, v3) * (yBot - yTop);

        void addEdgePair(int eA, int eB) {
          (double x, double y) pt(int e) {
            switch (e) {
              case 0:
                return (topX, yTop);
              case 1:
                return (xRight, rightY);
              case 2:
                return (botX, yBot);
              default:
                return (xLeft, leftY);
            }
          }

          final pA = pt(eA);
          final pB = pt(eB);
          if ((pA.$1 - pB.$1).abs() > 1e-6 || (pA.$2 - pB.$2).abs() > 1e-6) {
            segments.add((x1: pA.$1, y1: pA.$2, x2: pB.$1, y2: pB.$2));
          }
        }

        switch (code) {
          case 1:
          case 14:
            addEdgePair(3, 2);
            break;
          case 2:
          case 13:
            addEdgePair(1, 2);
            break;
          case 3:
          case 12:
            addEdgePair(3, 1);
            break;
          case 4:
          case 11:
            addEdgePair(0, 1);
            break;
          case 5:
            final avg5 = 0.25 * (v0 + v1 + v2 + v3);
            if (avg5 >= thresholdDbm) {
              addEdgePair(3, 0);
              addEdgePair(1, 2);
            } else {
              addEdgePair(3, 2);
              addEdgePair(0, 1);
            }
            break;
          case 6:
          case 9:
            addEdgePair(0, 2);
            break;
          case 7:
          case 8:
            addEdgePair(3, 0);
            break;
          case 10:
            final avg10 = 0.25 * (v0 + v1 + v2 + v3);
            if (avg10 >= thresholdDbm) {
              addEdgePair(0, 1);
              addEdgePair(3, 2);
            } else {
              addEdgePair(3, 0);
              addEdgePair(1, 2);
            }
            break;
        }
      }
    }
    return segments;
  }

  /// Extracts [FloorplanWaypoint] records from persisted/report map entries carrying `xNorm`/`yNorm`.
  static List<FloorplanWaypoint> waypointsFromReportMaps(
    List<Map<String, dynamic>> rawWaypoints,
  ) {
    final out = <FloorplanWaypoint>[];
    for (int i = 0; i < rawWaypoints.length; i++) {
      final wp = rawWaypoints[i];
      final x = _safeFiniteDouble(wp['xNorm']);
      final y = _safeFiniteDouble(wp['yNorm']);
      final rssi = _safeFiniteInt(wp['rssiDbm']) ?? 0;
      if (x == null || y == null || rssi >= 0) {
        continue;
      }
      final zone = BridgeProtocol.sanitizeText(wp['zoneName'], maxLength: 48);
      if (zone.isEmpty) continue;
      final rawNum = _safeFiniteInt(wp['waypointNumber']);
      out.add(FloorplanWaypoint(
        number: (rawNum != null && rawNum > 0) ? rawNum : (i + 1),
        zoneName: zone,
        xNorm: x,
        yNorm: y,
        rssiDbm: rssi,
        ssid: BridgeProtocol.sanitizeText(wp['ssid'], maxLength: 64),
        bssid: (wp['bssid'] ?? '').toString().trim(),
        frequencyMhz: _safeFiniteInt(wp['frequencyMhz']) ?? 0,
        channel: _safeFiniteInt(wp['channel']) ?? 0,
        surveyPhase: FloorplanWaypoint.normalizePhase(wp['surveyPhase']),
      ));
    }
    return out;
  }

  static String _esc(String raw) => const HtmlEscape().convert(raw);

  static String _fmt1(double v) => v.toStringAsFixed(1);

  static String _bandColorHex(double rssi) {
    if (rssi >= passThresholdDbm) return '#00E5A3';
    if (rssi >= goodThresholdDbm) return '#00C8FF';
    if (rssi >= marginalThresholdDbm) return '#FFB020';
    return '#FF5C5C';
  }

  static String _contoursToPathData(
    List<({double x1, double y1, double x2, double y2})> segments,
    double width,
    double height,
  ) {
    final sb = StringBuffer();
    for (final s in segments) {
      sb
        ..write('M')
        ..write(_fmt1(s.x1 * width))
        ..write(' ')
        ..write(_fmt1(s.y1 * height))
        ..write('L')
        ..write(_fmt1(s.x2 * width))
        ..write(' ')
        ..write(_fmt1(s.y2 * height));
    }
    return sb.toString();
  }

  static String _renderSvgSheet({
    required FloorplanSurveyData survey,
    required List<FloorplanWaypoint> waypoints,
    required String clipId,
    required String sheetBadge,
    bool showProposedPins = true,
  }) {
    const double svgW = 900.0;
    final safeAspect = _clampFinite(survey.aspectRatio, 0.5, 2.5, 1.5);
    final double svgH = (svgW / safeAspect).roundToDouble();
    final template = FloorplanTemplateGeometry.forId(survey.templateId);

    final sb = StringBuffer();
    sb.writeln(
      '<svg class="fp-svg" viewBox="0 0 ${svgW.toInt()} ${svgH.toInt()}" role="img" aria-label="${_esc(sheetBadge)} Architectural RF Floorplan Heatmap">',
    );

    // Defs: building perimeter clip path (or inner CAD frame) so signal fades stay strictly inside walls.
    sb.writeln('  <defs>');
    sb.writeln('    <clipPath id="${_esc(clipId)}">');
    if (survey.perimeterPolygon.length >= 3) {
      final pts = survey.perimeterPolygon
          .map((p) => '${_fmt1(p.xNorm * svgW)},${_fmt1(p.yNorm * svgH)}')
          .join(' ');
      sb.writeln('      <polygon points="$pts"/>');
    } else if (template.defaultPerimeter.length >= 3 &&
        (survey.imageDataUri == null || survey.imageDataUri!.isEmpty)) {
      final pts = template.defaultPerimeter
          .map((p) => '${_fmt1(p.xNorm * svgW)},${_fmt1(p.yNorm * svgH)}')
          .join(' ');
      sb.writeln('      <polygon points="$pts"/>');
    } else {
      sb.writeln('      <rect x="0" y="0" width="${svgW.toInt()}" height="${svgH.toInt()}"/>');
    }
    sb.writeln('    </clipPath>');
    sb.writeln('  </defs>');

    // 1. Architectural CAD backing & subtle coordinate grid
    sb.writeln('  <rect class="fp-bg" x="0" y="0" width="${svgW.toInt()}" height="${svgH.toInt()}" rx="10"/>');
    const int gridStep = 45;
    final gridPath = StringBuffer();
    for (int x = gridStep; x < svgW.toInt(); x += gridStep) {
      gridPath.write('M$x 0V${svgH.toInt()}');
    }
    for (int y = gridStep; y < svgH.toInt(); y += gridStep) {
      gridPath.write('M0 ${y}H${svgW.toInt()}');
    }
    sb.writeln('  <path class="fp-grid" d="${gridPath.toString()}"/>');

    // 2. Blueprint backing layer: sanitized raster floorplan OR vector architectural template
    if (survey.imageDataUri != null &&
        FloorplanSurveyData.isSafeRasterFloorplanDataUri(survey.imageDataUri)) {
      final cls = survey.blueprintCleanup ? 'fp-blueprint-img fp-blueprint-clean' : 'fp-blueprint-img';
      sb.writeln(
        '  <image class="$cls" x="0" y="0" width="${svgW.toInt()}" height="${svgH.toInt()}" preserveAspectRatio="xMidYMid meet" href="${_esc(survey.imageDataUri!)}"/>',
      );
    } else {
      for (final w in template.walls) {
        final cls = w.exterior
            ? 'fp-wall-ext'
            : (w.dashed ? 'fp-wall-dash' : 'fp-wall-int');
        sb.writeln(
          '  <line class="$cls" x1="${_fmt1(w.x1 * svgW)}" y1="${_fmt1(w.y1 * svgH)}" x2="${_fmt1(w.x2 * svgW)}" y2="${_fmt1(w.y2 * svgH)}"/>',
        );
      }
      for (final d in template.doors) {
        final hx = d.hingeX * svgW;
        final hy = d.hingeY * svgH;
        final r = d.radius * math.min(svgW, svgH);
        final a1 = d.startDeg * math.pi / 180.0;
        final a2 = (d.startDeg + d.sweepDeg) * math.pi / 180.0;
        final x1 = hx + r * math.cos(a1);
        final y1 = hy + r * math.sin(a1);
        final x2 = hx + r * math.cos(a2);
        final y2 = hy + r * math.sin(a2);
        sb.writeln(
          '  <path class="fp-door-arc" d="M${_fmt1(hx)} ${_fmt1(hy)}L${_fmt1(x1)} ${_fmt1(y1)}A${_fmt1(r)} ${_fmt1(r)} 0 0 1 ${_fmt1(x2)} ${_fmt1(y2)}"/>',
        );
      }
      for (final rm in template.rooms) {
        final rx = rm.x * svgW;
        final ry = rm.y * svgH;
        sb.writeln(
          '  <text class="fp-room-title" x="${_fmt1(rx)}" y="${_fmt1(ry)}" text-anchor="middle">${_esc(rm.title)}</text>',
        );
        if (rm.subtitle.isNotEmpty) {
          sb.writeln(
            '  <text class="fp-room-sub" x="${_fmt1(rx)}" y="${_fmt1(ry + 12)}" text-anchor="middle">${_esc(rm.subtitle)}</text>',
          );
        }
      }
    }

    // 3. Clipped IDW signal field (merged horizontal runs) + Marching-Squares iso-dBm contours
    if (waypoints.isNotEmpty) {
      final effectivePoly = survey.perimeterPolygon.length >= 3
          ? survey.perimeterPolygon
          : ((survey.imageDataUri == null || survey.imageDataUri!.isEmpty)
              ? template.defaultPerimeter
              : const <FloorplanPoint>[]);
      final grid = computeGrid(
        waypoints: waypoints,
        aspectRatio: safeAspect,
        perimeterPolygon: effectivePoly,
        cols: 48,
        rows: 32,
      );

      final cellW = svgW / grid.cols;
      final cellH = svgH / grid.rows;
      sb.writeln('  <g clip-path="url(#${_esc(clipId)})">');

      for (int cy = 0; cy < grid.rows; cy++) {
        int runStart = -1;
        String runColor = '';
        int runAlphaPct = 0;

        void flushRun(int endCol) {
          if (runStart < 0 || runAlphaPct <= 0) return;
          final x = runStart * cellW;
          final w = (endCol - runStart) * cellW + 0.4;
          final y = cy * cellH;
          final opacityStr = (runAlphaPct / 100.0).toStringAsFixed(2);
          sb.writeln(
            '    <rect x="${_fmt1(x)}" y="${_fmt1(y)}" width="${_fmt1(w)}" height="${_fmt1(cellH + 0.4)}" fill="$runColor" fill-opacity="$opacityStr"/>',
          );
          runStart = -1;
          runColor = '';
          runAlphaPct = 0;
        }

        for (int cx = 0; cx < grid.cols; cx++) {
          final rssi = grid.cellRssiAt(cx, cy);
          final conf = grid.cellConfAt(cx, cy);
          if (rssi.isNaN || conf <= 0.04) {
            flushRun(cx);
            continue;
          }
          final color = _bandColorHex(rssi);
          final alphaPct = ((conf * 38.0) / 4.0).round() * 4;
          if (alphaPct <= 0) {
            flushRun(cx);
            continue;
          }
          if (runStart >= 0 && runColor == color && runAlphaPct == alphaPct) {
            continue;
          }
          flushRun(cx);
          runStart = cx;
          runColor = color;
          runAlphaPct = alphaPct;
        }
        flushRun(grid.cols);
      }

      // Marching-Squares iso-dBm contour paths (-60, -70, -78 dBm)
      final contours60 = extractIsoContours(grid: grid, thresholdDbm: passThresholdDbm);
      final contours70 = extractIsoContours(grid: grid, thresholdDbm: goodThresholdDbm);
      final contours78 = extractIsoContours(grid: grid, thresholdDbm: marginalThresholdDbm);

      if (contours60.isNotEmpty) {
        sb.writeln(
          '    <path class="fp-contour fp-contour-60" d="${_contoursToPathData(contours60, svgW, svgH)}"/>',
        );
      }
      if (contours70.isNotEmpty) {
        sb.writeln(
          '    <path class="fp-contour fp-contour-70" d="${_contoursToPathData(contours70, svgW, svgH)}"/>',
        );
      }
      if (contours78.isNotEmpty) {
        sb.writeln(
          '    <path class="fp-contour fp-contour-78" d="${_contoursToPathData(contours78, svgW, svgH)}"/>',
        );
      }
      sb.writeln('  </g>');
    }

    // 4. Perimeter clip boundary outline if operator defined custom polygon
    if (survey.perimeterPolygon.length >= 3) {
      final pts = survey.perimeterPolygon
          .map((p) => '${_fmt1(p.xNorm * svgW)},${_fmt1(p.yNorm * svgH)}')
          .join(' ');
      sb.writeln('  <polygon class="fp-perimeter-line" points="$pts"/>');
    }

    // 5. Hardware pins (Gateway, AP, Extender, + Proposed AP)
    for (final pin in survey.pins) {
      if (pin.kind == 'proposed_ap' && !showProposedPins) continue;
      final px = pin.xNorm * svgW;
      final py = pin.yNorm * svgH;
      final cls = switch (pin.kind) {
        'gateway' => 'fp-pin-gw',
        'extender' => 'fp-pin-ext',
        'proposed_ap' => 'fp-pin-prop',
        _ => 'fp-pin-ap',
      };
      final tag = switch (pin.kind) {
        'gateway' => 'GW',
        'extender' => 'EXT',
        'proposed_ap' => '+AP',
        _ => 'AP',
      };
      final detail = pin.channel > 0
          ? '${pin.label} (Ch ${pin.channel})'
          : pin.label;
      if (pin.kind == 'proposed_ap') {
        sb.writeln(
          '  <circle class="$cls" cx="${_fmt1(px)}" cy="${_fmt1(py)}" r="15"/>',
        );
        sb.writeln(
          '  <circle class="$cls" cx="${_fmt1(px)}" cy="${_fmt1(py)}" r="28" fill-opacity="0.06"/>',
        );
      } else {
        sb.writeln(
          '  <rect class="$cls" x="${_fmt1(px - 14)}" y="${_fmt1(py - 11)}" width="28" height="22" rx="5"/>',
        );
      }
      sb.writeln(
        '  <text class="fp-pin-code" x="${_fmt1(px)}" y="${_fmt1(py + 3.5)}" text-anchor="middle">$tag</text>',
      );
      sb.writeln(
        '  <text class="fp-pin-label" x="${_fmt1(px)}" y="${_fmt1(py + 25)}" text-anchor="middle">${_esc(detail)}</text>',
      );
    }

    // 6. Numbered waypoint callouts (#1, #2, #3…) matching Walk-Test table rows
    for (final wp in waypoints) {
      final wx = wp.xNorm * svgW;
      final wy = wp.yNorm * svgH;
      final color = _bandColorHex(wp.rssiDbm.toDouble());
      sb.writeln(
        '  <circle class="fp-wp-ring" cx="${_fmt1(wx)}" cy="${_fmt1(wy)}" r="12" stroke="$color"/>',
      );
      sb.writeln(
        '  <text class="fp-wp-num" x="${_fmt1(wx)}" y="${_fmt1(wy + 3.5)}" text-anchor="middle">${wp.number}</text>',
      );
      sb.writeln(
        '  <text class="fp-wp-dbm" x="${_fmt1(wx)}" y="${_fmt1(wy - 16)}" text-anchor="middle" fill="$color">${wp.rssiDbm} dBm</text>',
      );
    }

    // 7. CAD Title Block, Compass North Arrow & Stepped Metric Scale Bar
    sb.writeln(
      '  <rect class="fp-hud-box" x="14" y="14" width="235" height="26" rx="5"/>',
    );
    sb.writeln(
      '  <text class="fp-hud-title" x="24" y="31">${_esc(sheetBadge)}</text>',
    );

    // Compass North indicator (top right)
    const double cx = svgW - 34;
    const double cy = 34;
    sb.writeln('  <circle class="fp-hud-box" cx="${_fmt1(cx)}" cy="${_fmt1(cy)}" r="18"/>');
    sb.writeln('  <path class="fp-compass-arrow" d="M${_fmt1(cx)} ${_fmt1(cy - 11)}L${_fmt1(cx + 4.5)} ${_fmt1(cy + 3)}L${_fmt1(cx)} ${_fmt1(cy)}L${_fmt1(cx - 4.5)} ${_fmt1(cy + 3)}Z"/>');
    sb.writeln('  <text class="fp-compass-n" x="${_fmt1(cx)}" y="${_fmt1(cy + 13)}" text-anchor="middle">N</text>');

    // Stepped metric scale bar (bottom left) when 2-point scale is calibrated
    if (survey.scale != null) {
      final normDist = survey.scale!.distanceNorm(safeAspect);
      if (normDist > 0.02 && survey.scale!.meters > 0) {
        final pxPerMeter = (normDist * svgH) / survey.scale!.meters;
        const candidates = <double>[
          0.1, 0.2, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0,
        ];
        double? bestCand;
        double bestDist = double.infinity;
        for (final cand in candidates) {
          final px = cand * pxPerMeter;
          if (px >= 50.0 && px <= 240.0) {
            final d = (px - 120.0).abs();
            if (d < bestDist) {
              bestDist = d;
              bestCand = cand;
            }
          }
        }
        final double barPx;
        final double barMeters;
        if (bestCand != null) {
          barMeters = bestCand;
          barPx = bestCand * pxPerMeter;
        } else {
          // Keep bar length and numeric label strictly proportional even at extreme scales.
          barPx = 120.0;
          barMeters = barPx / pxPerMeter;
        }
        final scaleLabel = barMeters >= 10.0 && (barMeters - barMeters.roundToDouble()).abs() < 0.05
            ? '${barMeters.round()} m'
            : (barMeters >= 1.0
                ? (barMeters == barMeters.roundToDouble()
                    ? '${barMeters.toInt()} m'
                    : '${barMeters.toStringAsFixed(1)} m')
                : '${barMeters.toStringAsFixed(2)} m');
        final by = svgH - 22.0;
        sb.writeln(
          '  <rect class="fp-hud-box" x="14" y="${_fmt1(by - 16)}" width="${_fmt1(barPx + 56)}" height="28" rx="5"/>',
        );
        sb.writeln(
          '  <path class="fp-scale-bar" d="M24 ${_fmt1(by - 4)}V${_fmt1(by + 2)}H${_fmt1(24 + barPx)}V${_fmt1(by - 4)}"/>',
        );
        sb.writeln(
          '  <text class="fp-scale-text" x="${_fmt1(24 + barPx + 6)}" y="${_fmt1(by + 2)}">$scaleLabel</text>',
        );
      }
    }

    sb.writeln('</svg>');
    return sb.toString();
  }

  /// Renders the zero-JS, strict-CSP Floorplan Survey section for [CommercialAuditReportBuilder].
  static String renderFloorplanReportSectionHtml({
    required FloorplanSurveyData survey,
    required List<FloorplanWaypoint> waypoints,
    String sectionTitle = 'Architectural Floorplan Signal Survey & Iso-Contour Heatmap',
  }) {
    final beforeWps = waypoints.where((w) => w.surveyPhase == 'before').toList();
    final afterWps = waypoints.where((w) => w.surveyPhase == 'after').toList();
    final hasBeforeAndAfter =
        survey.beforeAfterEnabled && beforeWps.isNotEmpty && afterWps.isNotEmpty;

    final sb = StringBuffer();
    sb.writeln('''
    <div class="section fp-section">
      <div class="section-title">
        <span>${_esc(survey.title.isNotEmpty ? '$sectionTitle — ${survey.title}' : sectionTitle)}</span>
        <span class="badge">${hasBeforeAndAfter ? 'Before vs. After Delta' : 'IDW p=2.5 • -60/-70/-78 dBm Iso-Contours'}</span>
      </div>''');

    if (hasBeforeAndAfter) {
      int failCount(List<FloorplanWaypoint> list) =>
          list.where((w) => w.rssiDbm < marginalThresholdDbm).length;
      int passGoodCount(List<FloorplanWaypoint> list) =>
          list.where((w) => w.rssiDbm >= goodThresholdDbm).length;
      int worstDbm(List<FloorplanWaypoint> list) =>
          list.map((w) => w.rssiDbm).reduce((a, b) => a < b ? a : b);

      final beforeFail = failCount(beforeWps);
      final afterFail = failCount(afterWps);
      final beforePass = passGoodCount(beforeWps);
      final afterPass = passGoodCount(afterWps);
      final beforeWorst = worstDbm(beforeWps);
      final afterWorst = worstDbm(afterWps);

      sb.writeln('''
      <div class="fp-delta-bar">
        <span><strong>Baseline vs. Verified Remediation:</strong></span>
        <span>Dead Spots (&lt;-78 dBm): <strong>$beforeFail → $afterFail</strong></span>
        <span>Pass/Good Zones (≥-70 dBm): <strong>$beforePass/${beforeWps.length} → $afterPass/${afterWps.length}</strong></span>
        <span>Worst Room Signal: <strong>$beforeWorst dBm → $afterWorst dBm</strong></span>
      </div>
      <div class="fp-compare-grid">
        <div class="fp-sheet-card">
          ${_renderSvgSheet(
            survey: survey,
            waypoints: beforeWps,
            clipId: 'fp-clip-before',
            sheetBadge: 'PRE-FIX BASELINE (${beforeWps.length} ZONES)',
            showProposedPins: true,
          )}
        </div>
        <div class="fp-sheet-card">
          ${_renderSvgSheet(
            survey: survey,
            waypoints: afterWps,
            clipId: 'fp-clip-after',
            sheetBadge: 'POST-DEPLOYMENT VERIFIED (${afterWps.length} ZONES)',
            showProposedPins: false,
          )}
        </div>
      </div>''');
    } else {
      final activeWps = waypoints.isNotEmpty ? waypoints : const <FloorplanWaypoint>[];
      final badgeText = activeWps.isNotEmpty
          ? 'SURVEYED COVERAGE (${activeWps.length} ZONES)'
          : 'ARCHITECTURAL FLOORPLAN';
      sb.writeln('''
      <div class="topo-wrap">
        ${_renderSvgSheet(
          survey: survey,
          waypoints: activeWps,
          clipId: 'fp-clip-single',
          sheetBadge: badgeText,
          showProposedPins: true,
        )}
      </div>''');
    }

    final String measuredRangeText;
    if (waypoints.isEmpty) {
      measuredRangeText = 'no walk-test points plotted yet';
    } else {
      final nums = waypoints.map((w) => w.number).toList()..sort();
      measuredRangeText = nums.length == 1
          ? '<code>#${nums.first}</code>, cross-referenced to the Walk-Test table below'
          : '<code>#${nums.first}–#${nums.last}</code>, cross-referenced to the Walk-Test table below';
    }

    sb.writeln('''
      <div class="fp-legend">
        <span><i class="fp-swatch fp-swatch-mint"></i>≥ -60 dBm Optimal (Solid Contour)</span>
        <span><i class="fp-swatch fp-swatch-cyan"></i>-61 to -70 dBm Reliable (Dashed Contour)</span>
        <span><i class="fp-swatch fp-swatch-amber"></i>-71 to -78 dBm Marginal (Dotted Red Contour)</span>
        <span><i class="fp-swatch fp-swatch-red"></i>&lt; -78 dBm Dead Spot</span>
        <span><i class="fp-swatch fp-swatch-prop"></i>+AP Proposed Placement</span>
      </div>
      <div class="topo-note">
        <strong>Survey Methodology &amp; Confidence:</strong> <strong>Measured Points</strong> are marked by numbered rings ($measuredRangeText). <strong>Interpolated Field</strong> bands &amp; iso-dBm contours (<code>-60 / -70 / -78 dBm</code>) use Inverse Distance Weighting (<code>IDW, p = 2.5</code>) between measurements — not an RF wall-material propagation simulation. <strong>Low-Confidence / Unsurveyed Regions</strong> fade transparently via distance-confidence alpha instead of fabricating coverage.
      </div>
    </div>''');
    return sb.toString();
  }
}
