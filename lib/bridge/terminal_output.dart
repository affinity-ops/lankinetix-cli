/// LanKinetix Desktop Bridge: terminal brand banner, QR rendering, and OUI vendor lookup.
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:qr/qr.dart';

/// Renders the LanKinetix × ASAI retro-cyber terminal intro banner.
///
/// Uses 256-colour / ANSI mint-emerald gradients when [ansi] is true, and falls back
/// to clean Unicode box-drawing text when [ansi] is false.
List<String> renderBrandBanner({
  required String version,
  required String protocolId,
  bool ansi = true,
}) {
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

  // Width inside the outer box: 75 (logo) + 2 (gap) + 17 (radar) + 4 (padding) = 98 cols
  const innerWidth = 98;
  final topBorder = '╔${'═' * innerWidth}╗';
  final midBorder = '╠${'═' * innerWidth}╣';
  final botBorder = '╚${'═' * innerWidth}╝';

  final rawSub1 =
      '  ASAI // AFFINITY SMART AI  │  L2 ARP • 802.11 RADIOTAP • VIRTUAL GUEST LAA • HARDWARE SAFE-MODE';
  final rawSub2 =
      '  lankinetix.com             │  Patrick Matthews • LanKinetix Bridge v$version ($protocolId)';
  final subLine1 = rawSub1.length > innerWidth
      ? rawSub1.substring(0, innerWidth)
      : rawSub1.padRight(innerWidth);
  final subLine2 = rawSub2.length > innerWidth
      ? rawSub2.substring(0, innerWidth)
      : rawSub2.padRight(innerWidth);

  if (!ansi) {
    return <String>[
      topBorder,
      for (int i = 0; i < logoRows.length; i++)
        '║  ${logoRows[i]}  ${radarRows[i]}  ║',
      midBorder,
      '║$subLine1║',
      '║$subLine2║',
      botBorder,
    ];
  }

  const reset = '\x1B[0m';
  const borderCol = '\x1B[38;5;36m'; // Deep cyber teal
  const radarCol = '\x1B[38;5;49m'; // Neon radar mint
  const titleBold = '\x1B[1;38;5;48m'; // Bright mint bold
  const metaText = '\x1B[38;5;252m'; // Crisp silver-white
  const rowColors = <String>[
    '\x1B[1;38;5;50m', // Top highlight cyan-mint
    '\x1B[1;38;5;49m',
    '\x1B[1;38;5;48m', // Core LanKinetix mint
    '\x1B[1;38;5;42m',
    '\x1B[1;38;5;41m',
    '\x1B[38;5;36m', // Base shadow emerald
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

/// Renders [data] as a real, spec-compliant QR code (package:qr, ECC level M) for a terminal.
///
/// With [ansi] (default) each character cell packs two modules using the upper half block
/// `▀`: the foreground colour paints the top module and the background colour the bottom one.
/// Colours are explicit (black on bright white), so the code scans correctly on both dark and
/// light terminal themes. A 4-module quiet zone is included on every side.
///
/// Without ANSI support, dark modules are printed as spaces and light modules as blocks,
/// which renders correctly on the (typical) dark-background terminal.
List<String> renderTerminalQr(String data, {bool ansi = true, int quietZone = 4}) {
  final code = QrCode.fromData(data: data, errorCorrectLevel: QrErrorCorrectLevel.M);
  final img = QrImage(code);
  final n = img.moduleCount;
  final size = n + 2 * quietZone;

  bool dark(int row, int col) {
    final r = row - quietZone;
    final c = col - quietZone;
    if (r < 0 || c < 0 || r >= n || c >= n) return false;
    return img.isDark(r, c);
  }

  const reset = '\x1B[0m';
  final lines = <String>[];
  for (int y = 0; y < size; y += 2) {
    final sb = StringBuffer();
    for (int x = 0; x < size; x++) {
      final top = dark(y, x);
      final bottom = y + 1 < size ? dark(y + 1, x) : false;
      if (ansi) {
        // 30 = black fg, 97 = bright white fg; 40 = black bg, 107 = bright white bg.
        sb.write('\x1B[${top ? 30 : 97};${bottom ? 40 : 107}m▀');
      } else {
        // Inverted glyphs: "light" is drawn, "dark" is left as terminal background.
        final tl = !top, bl = !bottom;
        sb.write(tl && bl ? '█' : (tl ? '▀' : (bl ? '▄' : ' ')));
      }
    }
    if (ansi) sb.write(reset);
    lines.add(sb.toString());
  }
  return lines;
}

/// Optional IEEE OUI → vendor lookup backed by `assets/oui_vendors.json`.
/// Returns '' when the database is absent or the prefix is unknown (never guesses).
class OuiVendorLookup {
  final Map<String, String> _db;
  OuiVendorLookup(this._db);

  static final OuiVendorLookup empty = OuiVendorLookup(const {});

  int get size => _db.length;

  /// Loads the JSON map from [file] (supports raw `.json` and gzipped `.bin.gz`/`.gz`);
  /// returns [empty] on any problem. Capped at 32 MB (enforced while streaming gzip).
  static Future<OuiVendorLookup> load(File file) async {
    const maxBytes = 32 * 1024 * 1024;
    try {
      if (await FileSystemEntity.isLink(file.path)) return empty;
      if (!await file.exists() || await file.length() > maxBytes) return empty;
      final String jsonText;
      if (file.path.toLowerCase().endsWith('.gz')) {
        final builder = BytesBuilder(copy: false);
        await for (final chunk in file.openRead().transform(gzip.decoder)) {
          if (builder.length + chunk.length > maxBytes) return empty;
          builder.add(chunk);
        }
        jsonText = utf8.decode(builder.takeBytes());
      } else {
        jsonText = await file.readAsString();
      }
      final decoded = jsonDecode(jsonText);
      if (decoded is! Map) return empty;
      return OuiVendorLookup({
        for (final e in decoded.entries)
          e.key.toString().replaceAll(RegExp(r'[^0-9A-Fa-f]'), '').toUpperCase(): e.value.toString(),
      });
    } catch (_) {
      return empty;
    }
  }

  /// Resolves the bundled OUI database from the compiled executable's directory first
  /// (preventing untrusted CWD hijacking), falling back to CWD for `dart run`/`dart test`.
  static Future<OuiVendorLookup> loadDefault() async {
    final sep = Platform.pathSeparator;
    final exeDir = File(Platform.resolvedExecutable).parent;
    final roots = <Directory>[
      exeDir,
      exeDir.parent,
      Directory.current,
    ];
    const relCandidates = <String>[
      'assets/oui.json',
      'assets/oui_vendors.bin.gz',
      'assets/oui_vendors.json',
      'oui.json',
      'oui_vendors.bin.gz',
      'oui_vendors.json',
    ];
    final seen = <String>{};
    for (final root in roots) {
      for (final rel in relCandidates) {
        final normalized = '${root.path}$sep${rel.replaceAll('/', sep)}';
        if (!seen.add(normalized)) continue;
        final f = File(normalized);
        if (await f.exists()) {
          final loaded = await load(f);
          if (loaded.size > 0) return loaded;
        }
      }
    }
    return empty;
  }

  /// Tries 36-bit (9 hex), 28-bit (7 hex) and 24-bit (6 hex) prefixes, longest first.
  /// Only universally-administered IEEE MACs (bit 0x02 of first octet == 0) are matched.
  String lookup(String mac) {
    final clean = mac.replaceAll(RegExp(r'[^0-9A-Fa-f]'), '').toUpperCase();
    if (clean.length < 6) return '';
    final firstByte = int.tryParse(clean.substring(0, 2), radix: 16);
    if (firstByte == null || (firstByte & 0x01) != 0 || (firstByte & 0x02) != 0) {
      return '';
    }
    for (final len in const [9, 7, 6]) {
      if (clean.length >= len) {
        final v = _db[clean.substring(0, len)];
        if (v != null && v.isNotEmpty) return v;
      }
    }
    return '';
  }
}
