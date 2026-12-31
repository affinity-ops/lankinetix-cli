/// LanKinetix Standalone Interactive CLI & One-Shot Network Intelligence Console.
///
/// Runs completely independently of the Desktop Bridge port (`:8787`) so it can
/// be used side-by-side with a running companion bridge or packaged as a standalone CLI.
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import '../bridge/bridge_cli.dart';
import '../bridge/bridge_credentials.dart';
import '../bridge/bridge_server.dart';
import '../bridge/platform_parsers.dart';
import '../bridge/site_survey_store.dart';
import '../bridge/system_probes.dart';
import '../bridge/terminal_output.dart';
import '../shared/bridge_protocol.dart';
import '../shared/commercial_audit_report.dart';
import '../shared/floorplan_heatmap.dart';
import '../shared/ipv4.dart';
import '../web/web_dashboard_server.dart';
import 'mcp_server.dart';

const String _cliVersion = '3.3.0';

const String _cliUsage = '''
LanKinetix Standalone CLI v$_cliVersion — ASAI (Affinity Smart AI)

Usage:
  lankinetix [command] [options]
  dart run bin/lankinetix.dart [command] [options]

Commands:
  (no command)            Launch interactive LanKinetix CLI console (scans LAN + menu)
  scan                    Run L2 ARP + OS PTR/HTTP/UPnP host enrichment scan
  wifi                    Run Wi-Fi BSSID spectrum & Virtual Guest LAA (0x02) audit
  airspace                Capture live 802.11 client stations via Radiotap (tcpdump -I)
  guest                   Sweep isolated Guest /24 subnet via Gateway DNS PTR forwarder
  diff                    Compare current LAN scan against saved site_profile.json baseline
  profile [list|clear]    Inspect or clear saved subnets in site_profile.json (prevent cross-site bleed)
  oui <mac> [mac2 ...]    Instant offline IEEE OUI vendor lookup across 40,399+ prefixes
  wol <mac>               Send Wake-on-LAN UDP magic packet (RFC 1918 / LAN broadcast only)
  export                  Export multi-subnet JSON + Print-to-PDF HTML5 audit report
  mcp                     Start local read-only JSON-RPC 2.0 MCP stdio server for AI agents
  web [options]           Start self-hosted LAN Monitor Web UI (default: http://127.0.0.1:8788)
  bridge [flags]          Start the companion HTTP/WS Desktop Bridge daemon on :8787
  --bridge [flags]        Alias for `bridge [flags]`

Global Options:
  --json                  Output clean machine-readable JSON only (suppresses banners/ANSI)
  --no-color              Disable ANSI colours (also active automatically when NO_COLOR is set)
  --config-dir <path>     Override config directory for site_profile.json
  -h, --help              Show this usage information and exit
  -v, --version           Print version and exit

Command Options:
  diff   --no-save        Compare against baseline without overwriting site_profile.json
  wol    --broadcast <ip> Custom LAN broadcast IPv4 target (255.255.255.255, RFC 1918, or 169.254/16)
         --port <1..65535> UDP destination port (default: 9)
  export --venue <title>  Set venue/client report title (sanitized, max 120 chars)
         --out <dir>      Output directory for exported .json and .html reports
         --current-only   Export only the current scan instead of all saved subnets
  web    --bind <ip>      IPv4 bind address (default: 127.0.0.1; pass 0.0.0.0 in Docker)
         --port <1..65535> HTTP port for Web UI (default: 8788)
         --interval <sec> Auto-scan interval in seconds (default: 300; 0 disables auto-scan)
         --site-name <txt> Optional site label for tab title & header (or LANKINETIX_SITE_NAME)
         --with-bridge    Also run encrypted :8787 Companion L2 Bridge with inline QR code
         --no-auth        Disable password/token sign-in (only behind a trusted private proxy)
''';

const Set<String> _standaloneCommands = <String>{
  'scan',
  'wifi',
  'airspace',
  'guest',
  'diff',
  'profile',
  'oui',
  'wol',
  'export',
  'mcp',
  'web',
  'help',
  'version',
};

const Set<String> _bridgeOnlyFlags = <String>{
  '--bind',
  '--udp-port',
  '--rotate-token',
  '--allow-plaintext-lan',
  '--no-qr',
  '--open-lan-broadcast',
  '--strict-qr-auth-only',
  '--strict-qr-auth',
};

String _flagBase(String arg) {
  final eq = arg.indexOf('=');
  return eq == -1 ? arg : arg.substring(0, eq);
}

bool _isBridgeOnlyFlag(String arg) => _bridgeOnlyFlags.contains(_flagBase(arg));

/// Parsed CLI invocation returned by [parseCliArgs].
class CliParsedArgs {
  final bool routeToBridge;
  final List<String> bridgeArgs;
  final String command;
  final List<String> positionals;
  final bool json;
  final bool noColor;
  final String? configDir;
  final bool noSave;
  final String? venue;
  final String? outDir;
  final bool currentOnly;
  final String? wolBroadcast;
  final int? wolPort;
  final String? webBind;
  final int? webIntervalSeconds;
  final String? webSiteName;
  final bool webNoAuth;
  final bool webWithBridge;
  final String? error;

  const CliParsedArgs({
    this.routeToBridge = false,
    this.bridgeArgs = const <String>[],
    this.command = '',
    this.positionals = const <String>[],
    this.json = false,
    this.noColor = false,
    this.configDir,
    this.noSave = false,
    this.venue,
    this.outDir,
    this.currentOnly = false,
    this.wolBroadcast,
    this.wolPort,
    this.webBind,
    this.webIntervalSeconds,
    this.webSiteName,
    this.webNoAuth = false,
    this.webWithBridge = false,
    this.error,
  });

  factory CliParsedArgs.error(String message, {bool noColor = false}) =>
      CliParsedArgs(error: message, noColor: noColor);
}

/// Parses standalone CLI arguments and determines whether invocation routes to [runBridgeCli].
CliParsedArgs parseCliArgs(List<String> args, {Map<String, String>? env}) {
  final effectiveEnv = env ?? Platform.environment;
  final envNoColor = (effectiveEnv['NO_COLOR'] ?? '').isNotEmpty;

  if (args.isNotEmpty) {
    final first = args.first.trim();
    if (first == 'bridge' || first == '--bridge') {
      return CliParsedArgs(routeToBridge: true, bridgeArgs: args.sublist(1), noColor: envNoColor);
    }

    bool sawBridgeToken = false;
    bool sawBindOnly = false;
    bool sawPort = false;
    bool sawStandaloneCmd = false;
    bool sawWebCmd = false;
    bool sawHelpOrVersion = false;
    bool sawJson = false;
    for (int i = 0; i < args.length; i++) {
      final a = args[i];
      if (i > 0 && !args[i - 1].contains('=') && _valueTakingFlag(args[i - 1])) {
        // Value token belonging to the preceding flag — never treat as subcommand.
        continue;
      }
      if (a == 'bridge' || a == '--bridge') sawBridgeToken = true;
      final base = _flagBase(a);
      if (base == '--bind') {
        sawBindOnly = true;
      } else if (_isBridgeOnlyFlag(a)) {
        sawBridgeToken = true;
      }
      if (base == '--port') sawPort = true;
      if (base == '--json') sawJson = true;
      if (a == '-h' || a == '--help' || a == '-v' || a == '--version') {
        sawHelpOrVersion = true;
      }
      if (!a.startsWith('-') && _standaloneCommands.contains(a.toLowerCase())) {
        sawStandaloneCmd = true;
        if (a.toLowerCase() == 'web') sawWebCmd = true;
      }
    }

    if (sawBridgeToken ||
        (sawBindOnly && !sawWebCmd) ||
        (!sawStandaloneCmd && !sawHelpOrVersion && !sawJson && sawPort)) {
      final forwarded = <String>[];
      for (int i = 0; i < args.length; i++) {
        final a = args[i];
        final isFlagValue = i > 0 && !args[i - 1].contains('=') && _valueTakingFlag(args[i - 1]);
        if (!isFlagValue && (a == 'bridge' || a == '--bridge')) continue;
        forwarded.add(a);
      }
      return CliParsedArgs(routeToBridge: true, bridgeArgs: forwarded, noColor: envNoColor);
    }
  }

  String command = '';
  bool showHelp = false;
  bool showVersion = false;
  final positionals = <String>[];
  bool json = false;
  bool noColor = envNoColor;
  String? configDir;
  bool noSave = false;
  String? venue;
  String? outDir;
  bool currentOnly = false;
  String? wolBroadcast;
  int? wolPort;
  String? webBind;
  int? webIntervalSeconds;
  String? webSiteName;
  bool webNoAuth = false;
  bool webWithBridge = false;

  String? readFlagValue(int index, String flagName) {
    final raw = args[index];
    final eq = raw.indexOf('=');
    if (eq != -1) return raw.substring(eq + 1);
    if (index + 1 < args.length) return args[index + 1];
    return null;
  }

  for (int i = 0; i < args.length; i++) {
    final arg = args[i];
    if (arg == '-h' || arg == '--help') {
      showHelp = true;
      continue;
    }
    if (arg == '-v' || arg == '--version') {
      showVersion = true;
      continue;
    }
    if (arg == '--json') {
      json = true;
      noColor = true;
      continue;
    }
    if (arg == '--no-color') {
      noColor = true;
      continue;
    }
    if (arg == '--no-save') {
      noSave = true;
      continue;
    }
    if (arg == '--current-only') {
      currentOnly = true;
      continue;
    }
    if (arg == '--no-auth') {
      webNoAuth = true;
      continue;
    }
    if (arg == '--with-bridge') {
      webWithBridge = true;
      continue;
    }
    if (arg == '--bind' || arg.startsWith('--bind=')) {
      final val = readFlagValue(i, '--bind');
      if (val == null || val.trim().isEmpty) {
        return CliParsedArgs.error('Error: --bind requires an IPv4 address.', noColor: noColor);
      }
      if (!arg.contains('=')) i++;
      webBind = val.trim();
      continue;
    }
    if (arg == '--site-name' || arg.startsWith('--site-name=')) {
      final val = readFlagValue(i, '--site-name');
      if (val == null || val.trim().isEmpty) {
        return CliParsedArgs.error('Error: --site-name requires a non-empty label.', noColor: noColor);
      }
      if (!arg.contains('=')) i++;
      webSiteName = val.trim();
      continue;
    }
    if (arg == '--interval' || arg.startsWith('--interval=')) {
      final val = readFlagValue(i, '--interval');
      if (val == null || val.trim().isEmpty) {
        return CliParsedArgs.error('Error: --interval requires an integer >= 0 (seconds).', noColor: noColor);
      }
      if (!arg.contains('=')) i++;
      final parsedInterval = int.tryParse(val.trim());
      if (parsedInterval == null || parsedInterval < 0 || parsedInterval > 86400) {
        return CliParsedArgs.error(
          'Error: --interval must be between 0 and 86400 seconds (got "$val").',
          noColor: noColor,
        );
      }
      webIntervalSeconds = parsedInterval;
      continue;
    }
    if (arg == '--config-dir' || arg.startsWith('--config-dir=')) {
      final val = readFlagValue(i, '--config-dir');
      if (val == null || val.trim().isEmpty) {
        return CliParsedArgs.error('Error: --config-dir requires a non-empty path.', noColor: noColor);
      }
      if (!arg.contains('=')) i++;
      configDir = val.trim();
      continue;
    }
    if (arg == '--venue' || arg.startsWith('--venue=')) {
      final val = readFlagValue(i, '--venue');
      if (val == null || val.trim().isEmpty) {
        return CliParsedArgs.error('Error: --venue requires a non-empty title.', noColor: noColor);
      }
      if (!arg.contains('=')) i++;
      venue = val;
      continue;
    }
    if (arg == '--out' || arg.startsWith('--out=')) {
      final val = readFlagValue(i, '--out');
      if (val == null || val.trim().isEmpty) {
        return CliParsedArgs.error('Error: --out requires a non-empty directory path.', noColor: noColor);
      }
      if (!arg.contains('=')) i++;
      outDir = val.trim();
      continue;
    }
    if (arg == '--broadcast' || arg.startsWith('--broadcast=')) {
      final val = readFlagValue(i, '--broadcast');
      if (val == null || val.trim().isEmpty) {
        return CliParsedArgs.error('Error: --broadcast requires an IPv4 address.', noColor: noColor);
      }
      if (!arg.contains('=')) i++;
      wolBroadcast = val.trim();
      continue;
    }
    if (arg == '--port' || arg.startsWith('--port=')) {
      final val = readFlagValue(i, '--port');
      if (val == null || val.trim().isEmpty) {
        return CliParsedArgs.error('Error: --port requires an integer between 1 and 65535.', noColor: noColor);
      }
      if (!arg.contains('=')) i++;
      final parsedPort = int.tryParse(val.trim());
      if (parsedPort == null || parsedPort < 1 || parsedPort > 65535) {
        return CliParsedArgs.error(
          'Error: --port must be an integer between 1 and 65535 (got "$val").',
          noColor: noColor,
        );
      }
      wolPort = parsedPort;
      continue;
    }
    if (arg.startsWith('-')) {
      return CliParsedArgs.error('Error: Unknown option "$arg". Run with --help for usage.', noColor: noColor);
    }

    if (command.isEmpty) {
      final lower = arg.trim().toLowerCase();
      if (!_standaloneCommands.contains(lower)) {
        return CliParsedArgs.error('Unknown command "$arg". Run with --help for usage.', noColor: noColor);
      }
      command = lower;
    } else {
      positionals.add(arg);
    }
  }

  if (showHelp || command == 'help') {
    return CliParsedArgs(command: 'help', noColor: noColor, json: json);
  }
  if (showVersion || command == 'version') {
    return CliParsedArgs(command: 'version', noColor: noColor, json: json);
  }
  if (command.isEmpty && json) {
    return CliParsedArgs.error(
      'Error: --json requires a subcommand (scan, wifi, airspace, guest, diff, profile, oui, wol, export).',
      noColor: noColor,
    );
  }
  if (noSave && command != 'diff') {
    return CliParsedArgs.error('Error: --no-save is only supported with `diff`.', noColor: noColor);
  }
  if ((venue != null || outDir != null || currentOnly) && command != 'export') {
    return CliParsedArgs.error(
      'Error: --venue, --out, and --current-only are only supported with `export`.',
      noColor: noColor,
    );
  }
  if (wolBroadcast != null && command != 'wol') {
    return CliParsedArgs.error(
      'Error: --broadcast is only supported with `wol`.',
      noColor: noColor,
    );
  }
  if (wolPort != null && command != 'wol' && command != 'web') {
    return CliParsedArgs.error(
      'Error: --port is only supported with `wol`, `web`, or `bridge` (`--bridge --port <port>`).',
      noColor: noColor,
    );
  }
  if ((webBind != null || webIntervalSeconds != null || webSiteName != null || webNoAuth || webWithBridge) && command != 'web') {
    return CliParsedArgs.error(
      'Error: --bind, --interval, --site-name, --no-auth, and --with-bridge are only supported with `web`.',
      noColor: noColor,
    );
  }
  if (positionals.isNotEmpty &&
      command != 'profile' &&
      command != 'oui' &&
      command != 'wol') {
    return CliParsedArgs.error(
      'Error: Unexpected argument "${positionals.first}" for `$command`.',
      noColor: noColor,
    );
  }

  return CliParsedArgs(
    command: command,
    positionals: positionals,
    json: json,
    noColor: noColor,
    configDir: configDir,
    noSave: noSave,
    venue: venue,
    outDir: outDir,
    currentOnly: currentOnly,
    wolBroadcast: wolBroadcast,
    wolPort: wolPort,
    webBind: webBind,
    webIntervalSeconds: webIntervalSeconds,
    webSiteName: webSiteName,
    webNoAuth: webNoAuth,
    webWithBridge: webWithBridge,
  );
}

bool _valueTakingFlag(String arg) {
  const valueFlags = <String>{
    '--config-dir',
    '--venue',
    '--out',
    '--broadcast',
    '--port',
    '--bind',
    '--interval',
    '--site-name',
    '--udp-port',
  };
  return valueFlags.contains(arg);
}

/// Host whose IP address changed between baseline and current scan (matched by MAC).
class LanHostIpChange {
  final String mac;
  final String previousIp;
  final String currentIp;
  final Map<String, dynamic> host;

  const LanHostIpChange({
    required this.mac,
    required this.previousIp,
    required this.currentIp,
    required this.host,
  });

  Map<String, dynamic> toJson() => <String, dynamic>{
        'mac': mac,
        'previousIp': previousIp,
        'currentIp': currentIp,
        'host': host,
      };
}

/// Structured delta between a previous [SubnetAuditSnapshot] and a fresh LAN scan.
class LanDiffResult {
  final List<Map<String, dynamic>> added;
  final List<Map<String, dynamic>> removed;
  final List<LanHostIpChange> ipChanged;
  final int unchangedCount;

  const LanDiffResult({
    required this.added,
    required this.removed,
    required this.ipChanged,
    required this.unchangedCount,
  });

  bool get hasChanges => added.isNotEmpty || removed.isNotEmpty || ipChanged.isNotEmpty;
}

/// Computes a structured host delta matching devices by normalized MAC (falling back to IP).
/// Handles proxy/duplicate MACs without silently dropping hosts from the comparison.
LanDiffResult computeLanHostDiff(
  List<Map<String, dynamic>> previousHosts,
  List<Map<String, dynamic>> currentHosts,
) {
  String effectiveMac(Map<String, dynamic> h) {
    final realMac = Ipv4.normalizeMac((h['realHardwareMac'] ?? '').toString());
    if (realMac.isNotEmpty) return realMac;
    return Ipv4.normalizeMac((h['mac'] ?? '').toString());
  }

  List<String> allMacs(Map<String, dynamic> h) {
    final seen = <String>{};
    final out = <String>[];
    for (final raw in <Object?>[h['realHardwareMac'], h['mac']]) {
      final norm = Ipv4.normalizeMac((raw ?? '').toString());
      if (norm.isNotEmpty && seen.add(norm)) out.add(norm);
    }
    return out;
  }

  final duplicatedMacs = <String>{};
  void countMacs(List<Map<String, dynamic>> hosts) {
    final counts = <String, int>{};
    for (final h in hosts) {
      for (final m in allMacs(h)) {
        final next = (counts[m] ?? 0) + 1;
        counts[m] = next;
        if (next > 1) duplicatedMacs.add(m);
      }
    }
  }

  countMacs(previousHosts);
  countMacs(currentHosts);

  Map<String, Map<String, dynamic>> indexHosts(List<Map<String, dynamic>> hosts) {
    final out = <String, Map<String, dynamic>>{};
    for (final h in hosts) {
      final m = effectiveMac(h);
      final ip = (h['ip'] ?? '').toString().trim();
      final key = (m.isNotEmpty && !duplicatedMacs.contains(m))
          ? 'mac:$m'
          : (m.isNotEmpty ? 'mac:$m|$ip' : 'ip:$ip');
      out[key] = h;
    }
    return out;
  }

  final prevByKey = indexHosts(previousHosts);
  final currByKey = indexHosts(currentHosts);

  final unmatchedAdded = <Map<String, dynamic>>[];
  final unmatchedRemoved = <Map<String, dynamic>>[];
  final ipChanged = <LanHostIpChange>[];
  int unchangedCount = 0;

  for (final entry in currByKey.entries) {
    final prev = prevByKey[entry.key];
    if (prev == null) {
      unmatchedAdded.add(entry.value);
      continue;
    }
    final prevIp = (prev['ip'] ?? '').toString().trim();
    final currIp = (entry.value['ip'] ?? '').toString().trim();
    if (prevIp != currIp) {
      final normMac = effectiveMac(entry.value);
      ipChanged.add(LanHostIpChange(
        mac: normMac,
        previousIp: prevIp,
        currentIp: currIp,
        host: entry.value,
      ));
    } else {
      unchangedCount++;
    }
  }

  for (final entry in prevByKey.entries) {
    if (!currByKey.containsKey(entry.key)) {
      unmatchedRemoved.add(entry.value);
    }
  }

  // Secondary pass: reconcile extender proxy-MAC hosts where one snapshot resolved
  // `realHardwareMac` and the other only observed the ARP proxy `mac` (or vice versa).
  final added = <Map<String, dynamic>>[];
  final pairedRemovedIndices = <int>{};
  for (final curr in unmatchedAdded) {
    final currMacs = allMacs(curr).toSet();
    final currIp = (curr['ip'] ?? '').toString().trim();
    int matchIdx = -1;
    if (currMacs.isNotEmpty) {
      for (int pass = 0; pass < 2 && matchIdx < 0; pass++) {
        for (int i = 0; i < unmatchedRemoved.length; i++) {
          if (pairedRemovedIndices.contains(i)) continue;
          final prev = unmatchedRemoved[i];
          final prevIp = (prev['ip'] ?? '').toString().trim();
          if (pass == 0 && prevIp != currIp) continue;
          final shared = allMacs(prev).where((m) => currMacs.contains(m));
          if (shared.any((m) => prevIp == currIp || !duplicatedMacs.contains(m))) {
            matchIdx = i;
            break;
          }
        }
      }
    }
    if (matchIdx >= 0) {
      pairedRemovedIndices.add(matchIdx);
      final prev = unmatchedRemoved[matchIdx];
      final prevIp = (prev['ip'] ?? '').toString().trim();
      if (prevIp != currIp) {
        ipChanged.add(LanHostIpChange(
          mac: effectiveMac(curr).isNotEmpty ? effectiveMac(curr) : effectiveMac(prev),
          previousIp: prevIp,
          currentIp: currIp,
          host: curr,
        ));
      } else {
        unchangedCount++;
      }
    } else {
      added.add(curr);
    }
  }
  final removed = <Map<String, dynamic>>[
    for (int i = 0; i < unmatchedRemoved.length; i++)
      if (!pairedRemovedIndices.contains(i)) unmatchedRemoved[i],
  ];

  added.sort((a, b) => _compareIps((a['ip'] ?? '').toString(), (b['ip'] ?? '').toString()));
  removed.sort((a, b) => _compareIps((a['ip'] ?? '').toString(), (b['ip'] ?? '').toString()));
  ipChanged.sort((a, b) => _compareIps(a.currentIp, b.currentIp));

  return LanDiffResult(
    added: added,
    removed: removed,
    ipChanged: ipChanged,
    unchangedCount: unchangedCount,
  );
}

/// Builds a 102-byte Wake-on-LAN magic packet for a valid unicast MAC, or returns `null`.
Uint8List? buildWakeOnLanMagicPacket(String macAddress) {
  final norm = Ipv4.normalizeMac(macAddress);
  if (norm.isEmpty ||
      norm == '00:00:00:00:00:00' ||
      norm == 'FF:FF:FF:FF:FF:FF' ||
      Ipv4.isMulticastMac(norm)) {
    return null;
  }
  final parts = norm.split(':');
  if (parts.length != 6) return null;
  final macBytes = <int>[for (final p in parts) int.parse(p, radix: 16)];
  final out = Uint8List(102);
  for (int i = 0; i < 6; i++) {
    out[i] = 0xFF;
  }
  for (int rep = 0; rep < 16; rep++) {
    final offset = 6 + (rep * 6);
    for (int b = 0; b < 6; b++) {
      out[offset + b] = macBytes[b];
    }
  }
  return out;
}

/// True only for 255.255.255.255, RFC 1918 private LAN addresses, or 169.254/16 link-local.
bool isAllowedWolBroadcastTarget(String rawIp) {
  final ip = rawIp.trim();
  if (!Ipv4.isValid(ip)) return false;
  if (ip == '255.255.255.255') return true;
  return Ipv4.isRfc1918(ip) || Ipv4.isLinkLocal(ip);
}

/// Trims [raw], collapses control characters/newlines, and caps length at 120 chars.
String sanitizeVenueTitle(String raw) {
  final cleaned = raw.replaceAll(RegExp(r'[\x00-\x1F\x7F]+'), ' ').replaceAll(RegExp(r'\s+'), ' ').trim();
  if (cleaned.length <= 120) return cleaned;
  return cleaned.substring(0, 120).trim();
}

String _stripTrailingSeparatorsCli(String path) {
  var p = path;
  while (p.length > 1 && (p.endsWith('/') || p.endsWith('\\'))) {
    p = p.substring(0, p.length - 1);
  }
  return p;
}

/// Tokenizes an interactive REPL command line while preserving quoted arguments
/// (e.g. `export --venue "Harbour Cafe" --out '/tmp/my reports'`).
List<String> tokenizeCliLine(String line) {
  final tokens = <String>[];
  final buf = StringBuffer();
  String? quote;
  bool hasToken = false;
  for (int i = 0; i < line.length; i++) {
    final ch = line[i];
    if (quote != null) {
      if (ch == '\\' && quote == '"' && i + 1 < line.length) {
        buf.write(line[++i]);
      } else if (ch == quote) {
        quote = null;
      } else {
        buf.write(ch);
      }
      hasToken = true;
    } else if (ch == '"' || ch == "'") {
      quote = ch;
      hasToken = true;
    } else if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
      if (hasToken) {
        tokens.add(buf.toString());
        buf.clear();
        hasToken = false;
      }
    } else {
      buf.write(ch);
      hasToken = true;
    }
  }
  if (hasToken) {
    tokens.add(buf.toString());
  }
  return tokens;
}

/// Refuses symbolic links at [path] and every ancestor directory leading to it.
Future<void> _refuseSymlinkEntity(String path, {required String kind}) =>
    refuseSymlinkPathAndAncestors(path, kind);

/// Validates and ensures [rawDir] is a real, non-symlinked directory with no symlinked ancestors.
Future<Directory> resolveSafeExportDirectory(String rawDir) async {
  final trimmed = _stripTrailingSeparatorsCli(rawDir.trim());
  if (trimmed.isEmpty) {
    throw ArgumentError('Export directory cannot be empty.');
  }
  await refuseSymlinkPathAndAncestors(trimmed, 'export directory');
  if (await FileSystemEntity.isFile(trimmed)) {
    throw BridgeSecurityException('Export path points to an existing file, not a directory: $trimmed');
  }
  final dir = Directory(trimmed);
  await dir.create(recursive: true);
  await refuseSymlinkPathAndAncestors(dir.path, 'export directory');
  return dir;
}

class _CliContext {
  final StringSink out;
  final StringSink err;
  final bool ansi;
  final bool jsonMode;
  final String? configDirOverride;
  final OuiVendorLookup oui;
  LanInterface? lanInterface;
  String gatewayIp;
  String gatewayMac;
  final BridgeHostEnricher enricher = BridgeHostEnricher();
  final SystemArpReader arpReader = SystemArpReader();
  final SystemIpv6NeighborReader ipv6Reader = SystemIpv6NeighborReader();
  final SystemWifiScanner wifiScanner = SystemWifiScanner();
  final SystemAirspaceClientScanner airspaceScanner = SystemAirspaceClientScanner();

  Map<String, dynamic> lastLanReport = const <String, dynamic>{};
  final Map<String, SubnetAuditSnapshot> siteSubnetsByCidr = <String, SubnetAuditSnapshot>{};
  bool profileLoadCorrupted = false;
  List<WifiNetwork> lastWifiNetworks = const <WifiNetwork>[];
  List<AirspaceClientStation> lastAirspaceStations = const <AirspaceClientStation>[];
  List<Map<String, String>> lastGuestHosts = const <Map<String, String>>[];

  _CliContext({
    required this.out,
    required this.err,
    required this.ansi,
    required this.jsonMode,
    required this.configDirOverride,
    required this.oui,
    required this.lanInterface,
    required this.gatewayIp,
    required this.gatewayMac,
  });

  Future<void> refreshNetworkContext() async {
    final lanIf = await detectLanInterface();
    final gwInfo = await SystemGatewayResolver().resolve();
    final currentArp = await arpReader.read();
    String gwMac = '';
    for (final entry in currentArp) {
      if (entry.ip == gwInfo.ip && entry.mac.isNotEmpty) {
        gwMac = entry.mac;
        break;
      }
    }
    lanInterface = lanIf;
    gatewayIp = gwInfo.ip;
    gatewayMac = gwMac;
  }

  String c(String code, String text) => ansi ? '$code$text\x1B[0m' : text;
  String mint(String text) => c('\x1B[1;38;5;48m', text);
  String cyan(String text) => c('\x1B[38;5;50m', text);
  String dim(String text) => c('\x1B[38;5;245m', text);
  String amber(String text) => c('\x1B[1;38;5;214m', text);
  String red(String text) => c('\x1B[1;38;5;203m', text);
  String bold(String text) => c('\x1B[1;38;5;255m', text);
}

Future<int> runStandaloneCli(
  List<String> args, {
  StringSink? out,
  StringSink? err,
  Map<String, String>? environment,
}) async {
  final outSink = out ?? stdout;
  final errSink = err ?? stderr;
  final parsed = parseCliArgs(args, env: environment);

  if (parsed.routeToBridge) {
    return runBridgeCli(
      parsed.bridgeArgs,
      out: outSink,
      err: errSink,
      environment: environment,
    );
  }
  if (parsed.error != null) {
    errSink.writeln(parsed.error);
    return 2;
  }

  final terminalAnsi = outSink is Stdout ? (outSink.hasTerminal && outSink.supportsAnsiEscapes) : true;
  final useAnsi = !parsed.noColor && !parsed.json && terminalAnsi;

  if (parsed.command == 'help') {
    for (final line in renderBrandBanner(
      version: _cliVersion,
      protocolId: 'Standalone CLI',
      ansi: useAnsi,
    )) {
      outSink.writeln(line);
    }
    outSink.writeln();
    outSink.write(_cliUsage);
    return 0;
  }
  if (parsed.command == 'version') {
    if (parsed.json) {
      outSink.writeln(jsonEncode(<String, dynamic>{
        'name': 'lankinetix',
        'version': _cliVersion,
        'vendor': 'ASAI // Affinity Smart AI',
      }));
    } else {
      outSink.writeln('LanKinetix Standalone CLI v$_cliVersion (ASAI // Affinity Smart AI)');
    }
    return 0;
  }

  if (parsed.command == 'profile') {
    return _runProfileCommand(
      parsed,
      outSink: outSink,
      errSink: errSink,
      useAnsi: useAnsi,
    );
  }
  if (parsed.command == 'oui') {
    return _runOuiCommand(
      parsed,
      outSink: outSink,
      errSink: errSink,
      useAnsi: useAnsi,
    );
  }
  if (parsed.command == 'wol') {
    return _runWolCommand(
      parsed,
      outSink: outSink,
      errSink: errSink,
      useAnsi: useAnsi,
    );
  }
  if (parsed.command == 'mcp') {
    return runMcpCli(
      configDirOverride: parsed.configDir,
      outSink: outSink,
      errSink: errSink,
      useAnsi: useAnsi,
    );
  }
  if (parsed.command == 'web') {
    return _runWebCommand(
      parsed,
      outSink: outSink,
      errSink: errSink,
      useAnsi: useAnsi,
      environment: environment ?? Platform.environment,
    );
  }

  if (!parsed.json) {
    outSink.writeln();
    for (final line in renderBrandBanner(
      version: _cliVersion,
      protocolId: 'Standalone CLI',
      ansi: useAnsi,
    )) {
      outSink.writeln(line);
    }
  }

  final oui = await OuiVendorLookup.loadDefault();
  final lanIf = await detectLanInterface();
  final gwInfo = await SystemGatewayResolver().resolve();
  final initialArp = await SystemArpReader().read();
  String gwMac = '';
  for (final entry in initialArp) {
    if (entry.ip == gwInfo.ip && entry.mac.isNotEmpty) {
      gwMac = entry.mac;
      break;
    }
  }

  final ctx = _CliContext(
    out: outSink,
    err: errSink,
    ansi: useAnsi,
    jsonMode: parsed.json,
    configDirOverride: parsed.configDir,
    oui: oui,
    lanInterface: lanIf,
    gatewayIp: gwInfo.ip,
    gatewayMac: gwMac,
  );

  if (!parsed.json) {
    _printHeaderSummary(ctx);
  }

  if (parsed.command.isNotEmpty) {
    try {
      switch (parsed.command) {
        case 'scan':
          await _runLanScan(ctx);
          if (parsed.json) {
            outSink.writeln(jsonEncode(ctx.lastLanReport));
          }
          return 0;
        case 'wifi':
          await _runWifiScan(ctx);
          return 0;
        case 'airspace':
          await _runAirspaceScan(ctx);
          return 0;
        case 'guest':
          await _runGuestSubnetScan(ctx);
          return 0;
        case 'diff':
          await _runDiffCommand(ctx, saveBaseline: !parsed.noSave);
          return 0;
        case 'export':
          await _runLanScan(ctx, saveProfile: !parsed.currentOnly);
          await _runWifiScan(ctx, emitJson: false);
          await _runGuestSubnetScan(ctx, emitJson: false);
          await _exportReport(
            ctx,
            venueOverride: parsed.venue,
            outDirOverride: parsed.outDir,
            currentOnly: parsed.currentOnly,
          );
          return 0;
      }
    } on BridgeSecurityException catch (e) {
      errSink.writeln('Security error: ${e.message}');
      return 1;
    }
  }

  // Default interactive mode: run initial LAN scan, then open interactive command loop
  try {
    await _runLanScan(ctx);
  } on BridgeSecurityException catch (e) {
    errSink.writeln('Security error: ${e.message}');
    return 1;
  }
  await _runInteractiveLoop(ctx);
  return 0;
}

Future<int> _runProfileCommand(
  CliParsedArgs parsed, {
  required StringSink outSink,
  required StringSink errSink,
  required bool useAnsi,
}) async {
  if (parsed.positionals.length > 1) {
    errSink.writeln('Error: `profile` expects at most one action: list, clear, or reset.');
    return 2;
  }
  final action = parsed.positionals.isEmpty ? 'list' : parsed.positionals.first.trim().toLowerCase();
  if (action != 'list' && action != 'clear' && action != 'reset') {
    errSink.writeln('Error: Unknown profile action "$action". Expected list, clear, or reset.');
    return 2;
  }

  final configDir = resolveConfigDir(override: parsed.configDir);
  final profileFile = File('${configDir.path}${Platform.pathSeparator}site_profile.json');

  try {
    await _refuseSymlinkEntity(configDir.path, kind: 'config directory');
    await _refuseSymlinkEntity(profileFile.path, kind: 'site profile');

    if (action == 'clear' || action == 'reset') {
      final existed = await profileFile.exists();
      if (existed) {
        await _refuseSymlinkEntity(profileFile.path, kind: 'site profile');
        await profileFile.delete();
      }
      if (parsed.json) {
        outSink.writeln(jsonEncode(<String, dynamic>{
          'action': 'clear',
          'cleared': true,
          'existed': existed,
          'profilePath': profileFile.path,
        }));
      } else {
        outSink.writeln(
          existed
              ? '✓ Cleared saved subnets in ${profileFile.path}. Next scan starts a fresh site profile.'
              : 'ℹ No saved site_profile.json found at ${profileFile.path}. Already clean.',
        );
      }
      return 0;
    }

    final subnets = <SubnetAuditSnapshot>[];
    final exists = await profileFile.exists();
    if (exists) {
      final loaded = await _readSiteProfileSnapshots(profileFile);
      subnets.addAll(loaded.values);
      subnets.sort((a, b) => a.subnetCidr.compareTo(b.subnetCidr));
    }

    if (parsed.json) {
      outSink.writeln(jsonEncode(<String, dynamic>{
        'action': 'list',
        'profilePath': profileFile.path,
        'exists': exists,
        'subnetCount': subnets.length,
        'subnets': subnets.map((s) => s.toJson()).toList(),
      }));
    } else {
      _printSavedSubnetsSummary(outSink, profileFile.path, subnets, ansi: useAnsi);
    }
    return 0;
  } on BridgeSecurityException catch (e) {
    errSink.writeln('Security error: ${e.message}');
    return 1;
  } catch (e) {
    errSink.writeln('Error managing site profile: $e');
    return 1;
  }
}

void _printSavedSubnetsSummary(
  StringSink outSink,
  String profilePath,
  List<SubnetAuditSnapshot> subnets, {
  required bool ansi,
}) {
  String mint(String s) => ansi ? '\x1B[1;38;5;48m$s\x1B[0m' : s;
  String dim(String s) => ansi ? '\x1B[38;5;245m$s\x1B[0m' : s;

  outSink.writeln('${mint('■ SAVED SITE PROFILE')} ${dim('($profilePath)')}');
  if (subnets.isEmpty) {
    outSink.writeln('  ${dim('No subnets saved yet. Run `scan` to record your current subnet.')}');
    return;
  }
  for (final s in subnets) {
    final gw = s.gatewayIp.isEmpty ? 'unknown' : s.gatewayIp;
    final iso = s.clientIsolationDetected ? ' [AP CLIENT ISOLATION]' : '';
    outSink.writeln(
      '  • ${s.subnetCidr.padRight(18)}  ${s.hosts.length} host(s)  Gateway $gw  '
      'Scanned ${s.scannedAt.toUtc().toIso8601String()}$iso',
    );
  }
}

Future<int> _runOuiCommand(
  CliParsedArgs parsed, {
  required StringSink outSink,
  required StringSink errSink,
  required bool useAnsi,
}) async {
  if (parsed.positionals.isEmpty) {
    errSink.writeln('Error: `oui` requires at least one MAC address (e.g. `lankinetix oui 00:03:93:11:22:33`).');
    return 2;
  }

  final oui = await OuiVendorLookup.loadDefault();
  final results = <Map<String, dynamic>>[];

  for (final raw in parsed.positionals) {
    final mac = Ipv4.normalizeMac(raw);
    if (mac.isEmpty) {
      errSink.writeln('Error: Invalid MAC address "$raw". Expected XX:XX:XX:XX:XX:XX or XX-XX-XX-XX-XX-XX.');
      return 2;
    }
    final isLaa = Ipv4.isLocallyAdministeredMac(mac);
    final isMcast = Ipv4.isMulticastMac(mac);
    final directVendor = oui.lookup(mac);
    final universalMac = (isLaa && !isMcast) ? Ipv4.clearLocallyAdministeredBit(mac) : '';
    final fallbackVendor = (directVendor.isEmpty && universalMac.isNotEmpty)
        ? oui.lookup(universalMac)
        : '';
    final resolvedVendor = directVendor.isNotEmpty ? directVendor : fallbackVendor;

    results.add(<String, dynamic>{
      'mac': mac,
      'vendor': resolvedVendor,
      'isLocallyAdministered': isLaa,
      'isMulticast': isMcast,
      if (universalMac.isNotEmpty) 'universalMac': universalMac,
      if (isLaa && fallbackVendor.isNotEmpty) 'derivedFromUniversalOUI': true,
    });
  }

  if (parsed.json) {
    outSink.writeln(jsonEncode(<String, dynamic>{
      'databasePrefixes': oui.size,
      'results': results,
    }));
  } else {
    String bold(String s) => useAnsi ? '\x1B[1;38;5;255m$s\x1B[0m' : s;
    String mint(String s) => useAnsi ? '\x1B[1;38;5;48m$s\x1B[0m' : s;
    String dim(String s) => useAnsi ? '\x1B[38;5;245m$s\x1B[0m' : s;
    outSink.writeln('${mint('■ OFFLINE IEEE OUI LOOKUP')} ${dim('(${oui.size} prefixes loaded)')}');
    for (final r in results) {
      final mac = r['mac'] as String;
      final vendor = (r['vendor'] as String).isEmpty ? 'Unknown OUI' : r['vendor'] as String;
      final extras = <String>[
        if (r['isMulticast'] == true) 'Multicast',
        if (r['isLocallyAdministered'] == true) 'LAA (0x02)',
        if (r['universalMac'] != null) 'Universal MAC: ${r['universalMac']}',
      ];
      outSink.writeln('  ${bold(mac)}  →  $vendor${extras.isEmpty ? '' : '  ${dim('[${extras.join(' • ')}]')}'}');
    }
  }
  return 0;
}

Future<int> _runWolCommand(
  CliParsedArgs parsed, {
  required StringSink outSink,
  required StringSink errSink,
  required bool useAnsi,
}) async {
  if (parsed.positionals.length != 1) {
    errSink.writeln('Error: `wol` expects exactly one target MAC address (e.g. `lankinetix wol AA:BB:CC:DD:EE:FF`).');
    return 2;
  }

  final rawMac = parsed.positionals.first;
  final normMac = Ipv4.normalizeMac(rawMac);
  final packet = buildWakeOnLanMagicPacket(rawMac);
  if (packet == null) {
    errSink.writeln('Error: Invalid unicast MAC address "$rawMac" for Wake-on-LAN.');
    return 2;
  }

  final port = parsed.wolPort ?? 9;
  final targets = <String>{};
  if (parsed.wolBroadcast != null) {
    if (!isAllowedWolBroadcastTarget(parsed.wolBroadcast!)) {
      errSink.writeln(
        'Error: --broadcast "${parsed.wolBroadcast}" is outside RFC 1918 / link-local / 255.255.255.255 LAN bounds.',
      );
      return 2;
    }
    targets.add(parsed.wolBroadcast!.trim());
  } else {
    targets.add('255.255.255.255');
    final lanIf = await detectLanInterface();
    final prefix = Ipv4.slash24Prefix(lanIf?.ip ?? '');
    if (prefix.isNotEmpty) {
      final directed = '$prefix.255';
      if (isAllowedWolBroadcastTarget(directed)) {
        targets.add(directed);
      }
    }
  }

  RawDatagramSocket? socket;
  final sentTargets = <String>[];
  SocketException? lastSocketErr;
  try {
    socket = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
    socket.broadcastEnabled = true;
    for (final t in targets) {
      try {
        final sent = socket.send(packet, InternetAddress(t), port);
        if (sent > 0) sentTargets.add(t);
      } on SocketException catch (e) {
        lastSocketErr = e;
      }
    }
  } on SocketException catch (e) {
    errSink.writeln('Socket error sending Wake-on-LAN packet: ${e.message}');
    return 1;
  } catch (e) {
    errSink.writeln('Error sending Wake-on-LAN packet: $e');
    return 1;
  } finally {
    socket?.close();
  }
  if (sentTargets.isEmpty) {
    final detail = lastSocketErr != null ? ' (${lastSocketErr.message})' : '';
    errSink.writeln('Error: Failed to transmit Wake-on-LAN datagram to ${targets.join(', ')}:$port$detail.');
    return 1;
  }

  if (parsed.json) {
    outSink.writeln(jsonEncode(<String, dynamic>{
      'mac': normMac,
      'port': port,
      'targets': sentTargets,
      'attemptedTargets': targets.toList(),
      'bytesSent': packet.length,
      'sent': true,
    }));
  } else {
    String mint(String s) => useAnsi ? '\x1B[1;38;5;48m$s\x1B[0m' : s;
    outSink.writeln(
      '${mint('✓')} Sent ${packet.length}-byte Wake-on-LAN magic packet for $normMac '
      'to ${sentTargets.join(', ')} on UDP/$port.',
    );
  }
  return 0;
}

Future<int> _runWebCommand(
  CliParsedArgs parsed, {
  required StringSink outSink,
  required StringSink errSink,
  required bool useAnsi,
  required Map<String, String> environment,
}) async {
  final bindRaw = (parsed.webBind ?? '127.0.0.1').trim();
  if (!isAllowedWebBindAddress(bindRaw)) {
    errSink.writeln(
      'Error: --bind "$bindRaw" must be 127.0.0.1, 0.0.0.0, or a private RFC 1918 LAN IPv4 address.',
    );
    return 2;
  }
  final bindAddress = InternetAddress.tryParse(bindRaw);
  if (bindAddress == null) {
    errSink.writeln('Error: Invalid --bind IP address "$bindRaw".');
    return 2;
  }

  final port = parsed.wolPort ?? 8788;
  final intervalSec = parsed.webIntervalSeconds ?? 300;
  final configDir = resolveConfigDir(override: parsed.configDir);
  if (!await configDir.exists()) {
    await configDir.create(recursive: true);
  }

  final envPass = (environment['LANKINETIX_WEB_PASS'] ?? '').trim();
  if (envPass.isNotEmpty && envPass.length < 8) {
    errSink.writeln('Warning: LANKINETIX_WEB_PASS is shorter than 8 characters; use 12+ characters on shared LANs.');
  }
  final effectiveSiteName = sanitizeWebSiteName(
    (parsed.webSiteName ?? '').trim().isNotEmpty
        ? parsed.webSiteName
        : environment['LANKINETIX_SITE_NAME'],
  );

  final oui = await OuiVendorLookup.loadDefault();
  final backend = DefaultCliMcpBackend(
    configDirOverride: parsed.configDir,
    oui: oui,
  );

  BridgeServer? bridgeServer;
  WebBridgePairingInfo? bridgePairing;
  if (parsed.webWithBridge) {
    final lanIf = await detectLanInterface();
    final advertisedIp = (lanIf?.ip.isNotEmpty ?? false) ? lanIf!.ip : '127.0.0.1';
    try {
      final token = await loadOrCreateToken(configDir);
      final cert = await loadOrCreateCertificate(configDir, sanIp: advertisedIp);
      if (cert == null) {
        errSink.writeln('Warning: openssl unavailable; skipping optional :8787 Companion L2 Bridge.');
      } else {
        final bridgeConfig = BridgeConfig(
          token: token,
          configDir: configDir,
          bindAddress: bindAddress,
          httpPort: BridgeProtocol.defaultHttpPort,
          advertisedIp: advertisedIp,
          certificate: cert,
          vendorLookup: oui.lookup,
        );
        bridgeServer = BridgeServer(config: bridgeConfig);
        await bridgeServer.start();
        final pairing = BridgePairingInfo(
          ip: advertisedIp,
          port: bridgeServer.httpPort,
          token: token,
          certSha256: bridgeConfig.certPin,
          hostname: bridgeConfig.hostname,
        );
        final fpShort = bridgeConfig.certPin.length >= 16
            ? '${bridgeConfig.certPin.substring(0, 16)}…'
            : bridgeConfig.certPin;
        bridgePairing = WebBridgePairingInfo(
          endpoint: 'https://$advertisedIp:${bridgeServer.httpPort}',
          pairingUri: pairing.toUri(),
          certFingerprintShort: fpShort,
        );
      }
    } catch (e) {
      errSink.writeln('Warning: Companion L2 Bridge failed to start ($e); continuing with Web UI only.');
      await bridgeServer?.stop();
      bridgeServer = null;
      bridgePairing = null;
    }
  }

  final webServer = LanKinetixWebDashboardServer(
    config: WebDashboardConfig(
      bindAddress: bindAddress,
      port: port,
      configDir: configDir,
      scanInterval: Duration(seconds: intervalSec),
      passwordSecret: envPass.isNotEmpty ? envPass : null,
      requireAuth: !parsed.webNoAuth,
      siteName: effectiveSiteName,
      bridgePairing: bridgePairing,
    ),
    backend: backend,
  );

  try {
    await webServer.start();
  } catch (e) {
    await bridgeServer?.stop();
    errSink.writeln('Error: Failed to start LanKinetix Web UI on $bindRaw:$port ($e).');
    return 1;
  }

  for (final line in renderBrandBanner(
    version: _cliVersion,
    protocolId: 'Self-Hosted Web UI',
    ansi: useAnsi,
  )) {
    outSink.writeln(line);
  }
  final displayHost = bindRaw == '0.0.0.0' ? '127.0.0.1' : bindRaw;
  outSink.writeln();
  outSink.writeln('  Web UI URL:      http://$displayHost:${webServer.port}/ (bound to $bindRaw:${webServer.port})');
  if (effectiveSiteName.isNotEmpty) {
    outSink.writeln('  Site Label:      $effectiveSiteName');
  }
  outSink.writeln('  Safe-Mode:       PERMANENTLY LOCKED (TCP 8080, 8081, 9100-9102 quarantined)');
  outSink.writeln('  Auto-Scan:       ${intervalSec > 0 ? 'Every ${intervalSec}s' : 'Manual only'}');
  if (bridgePairing != null) {
    outSink.writeln('  Companion QR:    Enabled (${bridgePairing.endpoint} — open "Pair Phone QR" in Web UI)');
  }
  if (parsed.webNoAuth) {
    outSink.writeln('  Auth:            DISABLED (--no-auth; ensure this port is only reachable on a trusted private LAN)');
  } else if (webServer.generatedStartupToken != null) {
    outSink.writeln('  Startup Token:   ${webServer.generatedStartupToken}');
    outSink.writeln('                   (Sign in once to set a permanent password in-app, or set LANKINETIX_WEB_PASS)');
  } else if (webServer.hasPersistedPassword) {
    outSink.writeln('  Auth:            Enabled via saved local password (web_auth.json, mode 0600)');
  } else {
    outSink.writeln('  Auth:            Enabled via LANKINETIX_WEB_PASS');
  }
  outSink.writeln('  Press Ctrl+C to stop.');

  final done = Completer<void>();
  StreamSubscription<ProcessSignal>? sigIntSub;
  StreamSubscription<ProcessSignal>? sigTermSub;
  void triggerStop(ProcessSignal _) {
    if (!done.isCompleted) done.complete();
  }
  try {
    sigIntSub = ProcessSignal.sigint.watch().listen(triggerStop);
  } catch (_) {}
  if (!Platform.isWindows) {
    try {
      sigTermSub = ProcessSignal.sigterm.watch().listen(triggerStop);
    } catch (_) {}
  }

  await done.future;
  await sigIntSub?.cancel();
  await sigTermSub?.cancel();
  await webServer.stop();
  await bridgeServer?.stop();
  outSink.writeln('\n[LanKinetix Web] Stopped cleanly.');
  return 0;
}

void _printHeaderSummary(_CliContext ctx) {
  final lanLabel = ctx.lanInterface != null
      ? '${ctx.lanInterface!.ip} (${ctx.lanInterface!.name})'
      : 'not detected';
  final gwLabel = ctx.gatewayIp.isNotEmpty
      ? '${ctx.gatewayIp}${ctx.gatewayMac.isNotEmpty ? ' [${ctx.gatewayMac}]' : ''}'
      : 'not detected';
  ctx.out.writeln(ctx.dim('────────────────────────────────────────────────────────────────────────────────────────────────────'));
  ctx.out.writeln(
    '  ${ctx.mint('INTERFACE')}: ${ctx.bold(lanLabel)}   │   '
    '${ctx.mint('GATEWAY')}: ${ctx.bold(gwLabel)}   │   '
    '${ctx.mint('OUI DB')}: ${ctx.bold('${ctx.oui.size} prefixes')}',
  );
  ctx.out.writeln(ctx.dim('────────────────────────────────────────────────────────────────────────────────────────────────────'));
}

String _ansiWrap(bool ansi, String code, String text) => ansi ? '$code$text\x1B[0m' : text;

/// Renders discovered LAN hosts in a formatted terminal table without unsafe casts.
void renderLanScanHostTable(
  List<Map<String, dynamic>> rows, {
  required String gatewayIp,
  required StringSink out,
  bool ansi = false,
}) {
  String mint(String text) => _ansiWrap(ansi, '\x1B[1;38;5;48m', text);
  String cyan(String text) => _ansiWrap(ansi, '\x1B[38;5;50m', text);
  String dim(String text) => _ansiWrap(ansi, '\x1B[38;5;245m', text);
  String bold(String text) => _ansiWrap(ansi, '\x1B[1;38;5;255m', text);

  out.writeln('\n${mint('■ ACTIVE LAN HOSTS DISCOVERED (${rows.length})')}');
  out.writeln(dim('  IP ADDRESS       MAC ADDRESS         VENDOR / HARDWARE              IDENTITY & LINK'));
  out.writeln(dim('  ───────────────  ──────────────────  ─────────────────────────────  ──────────────────────────────'));

  for (final r in rows) {
    final ipRaw = (r['ip'] ?? '').toString();
    final ip = ipRaw.padRight(15);
    final macRaw = (r['mac'] ?? '').toString();
    final mac = (macRaw.isEmpty ? '—' : macRaw).padRight(18);
    final realMac = (r['realHardwareMac'] ?? '').toString();
    final vendorRaw = (r['vendor'] ?? '').toString();
    final vendor = (vendorRaw.isEmpty ? 'Unknown OUI' : vendorRaw).padRight(29);
    final host = (r['hostname'] ?? '').toString();
    final upnpF = (r['upnpFriendlyName'] ?? '').toString();
    final upnpM = (r['upnpModelName'] ?? '').toString();
    final link = (r['linkType'] ?? '').toString();
    final rawLat = r['latencyMs'];
    final double rtt = rawLat is num
        ? (rawLat.isFinite ? rawLat.toDouble() : 0.0)
        : (double.tryParse((rawLat ?? '').toString().trim()) ?? 0.0);
    final rawIpv6 = r['ipv6Addresses'];
    final ipv6List = rawIpv6 is List
        ? rawIpv6.map((e) => e.toString()).where((s) => s.isNotEmpty).toList()
        : const <String>[];

    final labels = <String>[
      if (host.isNotEmpty) host,
      if (upnpF.isNotEmpty && upnpF != host) upnpF,
      if (upnpM.isNotEmpty && upnpM != upnpF && upnpM != host) upnpM,
      if (realMac.isNotEmpty) 'RealMAC:$realMac',
      if (ipv6List.isNotEmpty) 'IPv6:${ipv6List.first}',
      if (link.isNotEmpty) '($link)',
      if (rtt > 0) '${rtt.toStringAsFixed(1)}ms',
    ];
    final isGw = ipRaw == gatewayIp || r['isGateway'] == true;
    final ipDisplay = isGw ? mint(ip) : bold(ip);
    out.writeln(
      '  $ipDisplay  ${cyan(mac)}  ${vendor.length > 29 ? vendor.substring(0, 29) : vendor}  ${labels.join(' • ')}',
    );
  }
}

int _compareIps(String a, String b) {
  final oa = Ipv4.parse(a);
  final ob = Ipv4.parse(b);
  if (oa == null || ob == null) return a.compareTo(b);
  for (int i = 0; i < 4; i++) {
    if (oa[i] != ob[i]) return oa[i].compareTo(ob[i]);
  }
  return 0;
}

bool _isMulticastOrBroadcastIp(String ip) {
  final o = Ipv4.parse(ip);
  if (o == null) return true;
  if (o[0] >= 224) return true;
  if (o[3] == 255) return true;
  return false;
}

String _currentSubnetCidr(_CliContext ctx) {
  final subnetPrefix = Ipv4.slash24Prefix(
    ctx.lanInterface?.ip.isNotEmpty == true ? ctx.lanInterface!.ip : ctx.gatewayIp,
  );
  return subnetPrefix.isEmpty ? 'local/24' : '$subnetPrefix.0/24';
}

Future<void> _runLanScan(_CliContext ctx, {bool saveProfile = true}) async {
  final stopwatch = Stopwatch()..start();
  await _loadCliSiteProfile(ctx);
  await ctx.refreshNetworkContext();
  final subnetPrefix = Ipv4.slash24Prefix(
    ctx.lanInterface?.ip.isNotEmpty == true ? ctx.lanInterface!.ip : ctx.gatewayIp,
  );
  if (!ctx.jsonMode) {
    ctx.out.writeln('\n${ctx.cyan('⟳')} ${ctx.bold('Sweeping /24 ARP table & enriching active LAN hosts (${subnetPrefix.isEmpty ? 'local' : '$subnetPrefix.0/24'})...')}');
  }

  final localIps = await localIpv4Addresses();
  ArpWakeResult wakeRes = const ArpWakeResult.skipped();
  if (subnetPrefix.isNotEmpty) {
    wakeRes = await ctx.enricher.wakeSubnetArpCache(subnetPrefix, excludeIps: localIps);
    if (!wakeRes.succeeded && wakeRes.warning != null && !ctx.jsonMode) {
      ctx.out.writeln('${ctx.amber('!')} ${wakeRes.warning}');
    }
  }
  if (ctx.gatewayIp.isNotEmpty) {
    await ctx.enricher.scrapeGatewayAttachedDevices(ctx.gatewayIp);
  }

  final rawArp = await ctx.arpReader.read();
  final rawIpv6 = await ctx.ipv6Reader.read().timeout(const Duration(seconds: 5), onTimeout: () => const []);
  final reportableIpv6 = rawIpv6.where((e) => isReportableIpv6Neighbor(e.ip, e.mac)).toList();
  final ipv6ByMac = groupIpv6ByMac(reportableIpv6);
  final validEntries = <ArpEntry>[];
  final seenIps = <String>{};
  for (final e in rawArp) {
    final ip = e.ip.trim();
    final mac = Ipv4.normalizeMac(e.mac);
    if (!Ipv4.isValid(ip) || mac.isEmpty) continue;
    if (localIps.contains(ip) || Ipv4.isLoopback(ip) || _isMulticastOrBroadcastIp(ip)) continue;
    if (Ipv4.isMulticastMac(mac) || mac == '00:00:00:00:00:00') continue;
    if (subnetPrefix.isNotEmpty && Ipv4.slash24Prefix(ip) != subnetPrefix) continue;
    if (seenIps.add(ip)) {
      validEntries.add(ArpEntry(ip: ip, mac: mac, interface: e.interface));
    }
  }
  validEntries.sort((a, b) => _compareIps(a.ip, b.ip));

  final allArpByIp = <String, String>{for (final e in validEntries) e.ip: e.mac};
  final enrichmentsByIp = <String, BridgeHostEnrichment>{};

  await ctx.enricher.enrichHostsBounded(
    validEntries,
    allArpByIp,
    vendorLookup: ctx.oui.lookup,
    onHostEnriched: (e, enriched) => enrichmentsByIp[e.ip] = enriched,
  );

  final reconciledByIp = BridgeHostEnricher.reconcileLanArchitecture(
    hosts: validEntries,
    enrichments: enrichmentsByIp,
    gatewayIp: ctx.gatewayIp,
    gatewayClients: ctx.enricher.gatewayAttachedClients,
    vendorLookup: ctx.oui.lookup,
  );

  final rows = <Map<String, dynamic>>[];
  for (final e in validEntries) {
    final arch = reconciledByIp[e.ip];
    final enriched = arch?.enrichment ?? enrichmentsByIp[e.ip] ?? const BridgeHostEnrichment();
    final vendor = arch?.vendor ?? ctx.oui.lookup(enriched.realHardwareMac.isNotEmpty ? enriched.realHardwareMac : e.mac);
    final ipv6s = <String>{
      ...(ipv6ByMac[e.mac] ?? const <String>[]),
      if (enriched.realHardwareMac.isNotEmpty) ...(ipv6ByMac[enriched.realHardwareMac] ?? const <String>[]),
    }.take(4).toList();
    final method = enriched.latencyMs > 0
        ? 'Active Probe + L2 ARP'
        : (e.mac.isNotEmpty ? 'Kernel L2 ARP' : 'Passive Observation');
    rows.add(<String, dynamic>{
      'ip': e.ip,
      'mac': e.mac,
      if (enriched.realHardwareMac.isNotEmpty) 'realHardwareMac': enriched.realHardwareMac,
      'macSource': e.mac.isNotEmpty ? 'ARP_kernel' : 'Unresolved_Standalone',
      'discoveryMethod': method,
      if (e.ip == ctx.gatewayIp) 'isGateway': true,
      'vendor': vendor,
      'hostname': enriched.hostname,
      'upnpFriendlyName': enriched.upnpFriendlyName,
      'upnpModelName': enriched.upnpModelName,
      'linkType': enriched.linkType,
      'latencyMs': enriched.latencyMs,
      'openPorts': enriched.openPorts,
      'upstreamIp': arch?.upstream.upstreamIp ?? '',
      'upstreamSource': arch?.upstream.source ?? '',
      'l2ClientCount': arch?.l2ClientCount ?? 0,
      if (ipv6s.isNotEmpty) 'ipv6Addresses': ipv6s,
    });
  }

  stopwatch.stop();
  rows.sort((a, b) => _compareIps((a['ip'] ?? '').toString(), (b['ip'] ?? '').toString()));
  final cidr = _currentSubnetCidr(ctx);
  final isIsolated = wakeRes.attempted &&
      wakeRes.succeeded &&
      rows.length == 1 &&
      (rows.first['ip'] ?? '').toString() == ctx.gatewayIp;
  final discoveryPlanes = <String>[
    if (wakeRes.attempted && wakeRes.succeeded) 'UDP ARP Warm-Up',
    'Kernel L2 ARP',
    if (rows.any((r) => (r['latencyMs'] as num? ?? 0) > 0 || (r['openPorts'] as List? ?? const []).isNotEmpty))
      'Safe TCP/ICMP Probe',
    if (rows.any((r) => (r['upnpFriendlyName'] ?? '').toString().isNotEmpty || (r['hostname'] ?? '').toString().isNotEmpty))
      'OS PTR / HTTP / UPnP',
    if (reportableIpv6.isNotEmpty) 'IPv6 NDP',
  ];
  ctx.lastLanReport = <String, dynamic>{
    'scannedAt': DateTime.now().toUtc().toIso8601String(),
    'scanDurationMs': stopwatch.elapsedMilliseconds,
    'discoveryMethods': discoveryPlanes,
    'subnetCidr': cidr,
    'gatewayIp': ctx.gatewayIp,
    'gatewayMac': ctx.gatewayMac,
    'clientIsolationDetected': isIsolated,
    'arpSweepSucceeded': wakeRes.succeeded,
    'arpSweepWarning': wakeRes.warning,
    'hostCount': rows.length,
    'ipv6NeighborCount': reportableIpv6.length,
    'hosts': rows,
  };
  ctx.siteSubnetsByCidr[cidr] = SubnetAuditSnapshot(
    subnetCidr: cidr,
    gatewayIp: ctx.gatewayIp,
    gatewayMac: ctx.gatewayMac,
    clientIsolationDetected: isIsolated,
    scannedAt: DateTime.now().toUtc(),
    scanDurationMs: stopwatch.elapsedMilliseconds,
    discoveryMethods: discoveryPlanes,
    hosts: rows,
  );
  if (saveProfile) {
    await _saveCliSiteProfile(ctx);
  }

  if (ctx.jsonMode) return;

  renderLanScanHostTable(
    rows,
    gatewayIp: ctx.gatewayIp,
    out: ctx.out,
    ansi: ctx.ansi,
  );
  if (isIsolated) {
    final gwMac = (rows.first['mac'] ?? '').toString();
    ctx.out.writeln(
      '\n  ${ctx.amber('⚠ 802.11 AP CLIENT ISOLATION DETECTED')}: '
      'Gateway ${ctx.gatewayIp} [$gwMac] blocked peer-to-peer Layer-2 ARP across $subnetPrefix.0/24.\n'
      '    Wireless clients and extenders on this VLAN cannot see each other unless connected directly to the extender SSID (*_EXT).',
    );
  }
}

Future<void> _runDiffCommand(_CliContext ctx, {required bool saveBaseline}) async {
  await _loadCliSiteProfile(ctx);
  await ctx.refreshNetworkContext();
  final cidr = _currentSubnetCidr(ctx);
  final baseline = ctx.siteSubnetsByCidr[cidr];
  final baselineExisted = baseline != null;
  final previousHosts = baseline?.hosts ?? const <Map<String, dynamic>>[];

  await _runLanScan(ctx, saveProfile: saveBaseline);
  final currentHosts = (ctx.lastLanReport['hosts'] as List?)?.cast<Map<String, dynamic>>() ?? const [];
  final diff = computeLanHostDiff(previousHosts, currentHosts);

  if (ctx.jsonMode) {
    ctx.out.writeln(jsonEncode(<String, dynamic>{
      'subnetCidr': cidr,
      'baselineExisted': baselineExisted,
      'savedBaseline': saveBaseline,
      'previousHostCount': previousHosts.length,
      'currentHostCount': currentHosts.length,
      'unchangedCount': diff.unchangedCount,
      'added': diff.added,
      'removed': diff.removed,
      'ipChanged': diff.ipChanged.map((c) => c.toJson()).toList(),
    }));
    return;
  }

  ctx.out.writeln('\n${ctx.mint('■ BASELINE DIFF ($cidr)')}');
  if (!baselineExisted) {
    ctx.out.writeln(
      saveBaseline
          ? '  ${ctx.cyan('ℹ')} No prior baseline existed for $cidr — recorded current scan (${currentHosts.length} hosts).'
          : '  ${ctx.cyan('ℹ')} No prior baseline existed for $cidr — baseline NOT saved (--no-save; ${currentHosts.length} hosts online).',
    );
    return;
  }

  if (!diff.hasChanges) {
    ctx.out.writeln('  ${ctx.mint('✓')} Zero changes vs. previous baseline (${diff.unchangedCount} hosts unchanged).');
    return;
  }

  for (final h in diff.added) {
    ctx.out.writeln('  ${ctx.mint('+ NEW     ')} ${(h['ip'] ?? '').toString().padRight(15)}  ${(h['mac'] ?? '').toString().padRight(18)}  ${_labelForDiffHost(h)}');
  }
  for (final h in diff.removed) {
    ctx.out.writeln('  ${ctx.red('- OFFLINE ')} ${(h['ip'] ?? '').toString().padRight(15)}  ${(h['mac'] ?? '').toString().padRight(18)}  ${_labelForDiffHost(h)}');
  }
  for (final ch in diff.ipChanged) {
    ctx.out.writeln('  ${ctx.amber('~ IP MOVE ')} ${ch.mac.padRight(18)}  ${ch.previousIp} -> ${ch.currentIp}  ${_labelForDiffHost(ch.host)}');
  }
  ctx.out.writeln('  ${ctx.dim('Unchanged: ${diff.unchangedCount} host(s)${saveBaseline ? '' : ' • Baseline NOT updated (--no-save)'}')}');
}

String _labelForDiffHost(Map<String, dynamic> h) {
  final parts = <String>[
    if ((h['hostname'] ?? '').toString().isNotEmpty) h['hostname'].toString(),
    if ((h['vendor'] ?? '').toString().isNotEmpty) h['vendor'].toString(),
  ];
  return parts.join(' • ');
}

Future<void> _runWifiScan(_CliContext ctx, {bool emitJson = true}) async {
  if (!ctx.jsonMode) {
    ctx.out.writeln('\n${ctx.cyan('⟳')} ${ctx.bold('Scanning 802.11 Wi-Fi spectrum & auditing Virtual Guest LAA (0x02) BSSIDs...')}');
  }
  final res = await ctx.wifiScanner.scan();
  if (!res.supported) {
    if (ctx.jsonMode && emitJson) {
      ctx.out.writeln(jsonEncode(<String, dynamic>{
        'scannedAt': DateTime.now().toUtc().toIso8601String(),
        'supported': false,
        'reason': res.reason,
        'radioCount': 0,
        'radios': const <dynamic>[],
      }));
    } else if (!ctx.jsonMode) {
      ctx.out.writeln('  ${ctx.amber('!')} Wi-Fi scan unavailable: ${res.reason}');
    }
    return;
  }
  ctx.lastWifiNetworks = res.networks;

  final primaryBssids = <String>[
    if (ctx.gatewayMac.isNotEmpty) ctx.gatewayMac,
    for (final n in res.networks)
      if (n.isConnected && n.bssid.isNotEmpty) n.bssid,
  ];
  final bssidRedacted = res.networks.isNotEmpty &&
      res.networks.every((n) => Ipv4.normalizeMac(n.bssid).isEmpty);
  final ssidRedacted = res.networks.isNotEmpty &&
      res.networks.every((n) => n.ssid.trim().toLowerCase() == '<redacted>');

  if (ctx.jsonMode) {
    if (emitJson) {
      int openCount = 0;
      int guestCount = 0;
      final enrichedRadios = <Map<String, dynamic>>[];
      for (final n in res.networks) {
        final normBssid = Ipv4.normalizeMac(n.bssid);
        final secUpper = n.security.trim().toUpperCase();
        final isOpen = secUpper.isEmpty || secUpper == 'OPEN' || secUpper == 'NONE';
        final isGuest = normBssid.isNotEmpty &&
            !n.isConnected &&
            primaryBssids.any((p) => Ipv4.isVirtualGuestBssidOf(normBssid, p));
        if (isOpen) openCount++;
        if (isGuest) guestCount++;
        enrichedRadios.add(<String, dynamic>{
          ...n.toJson(),
          'security': isOpen ? 'OPEN' : n.security,
          'vendor': normBssid.isNotEmpty ? ctx.oui.lookup(normBssid) : '',
          'isVirtualGuestLaa': isGuest,
        });
      }
      ctx.out.writeln(jsonEncode(<String, dynamic>{
        'scannedAt': DateTime.now().toUtc().toIso8601String(),
        'supported': true,
        'source': res.source,
        'bssidRedacted': bssidRedacted,
        'ssidRedacted': ssidRedacted,
        'openNetworkCount': openCount,
        'virtualGuestCount': guestCount,
        'radioCount': enrichedRadios.length,
        'radios': enrichedRadios,
      }));
    }
    return;
  }

  ctx.out.writeln('\n${ctx.mint('■ WI-FI SPECTRUM & VIRTUAL GUEST VAP AUDIT (${res.networks.length} radios)')}');
  if (bssidRedacted) {
    ctx.out.writeln(
      '  ${ctx.amber('!')} OS redacted all Wi-Fi BSSIDs (Location Services / OS privacy); OUI vendor and Virtual Guest LAA checks unavailable.',
    );
  }
  ctx.out.writeln(ctx.dim('  SSID                      BSSID               CH / BAND        RSSI      CLASSIFICATION'));
  ctx.out.writeln(ctx.dim('  ────────────────────────  ──────────────────  ───────────────  ────────  ──────────────────────────────'));

  for (final n in res.networks) {
    final ssid = (n.ssid.isEmpty ? '<Hidden SSID>' : n.ssid).padRight(24);
    final bssid = (n.bssid.isEmpty ? '—' : n.bssid).padRight(18);
    final chBand = 'Ch ${n.channel ?? '?'} (${n.band.isEmpty ? '?' : n.band})'.padRight(15);
    final rssi = '${n.rssiDbm ?? '?'} dBm'.padRight(8);

    final isVirtualGuest = primaryBssids.any((p) => Ipv4.isVirtualGuestBssidOf(n.bssid, p));
    final isOwnRouter = n.isConnected ||
        (ctx.gatewayMac.isNotEmpty &&
            Ipv4.clearLocallyAdministeredBit(n.bssid) ==
                Ipv4.clearLocallyAdministeredBit(ctx.gatewayMac) &&
            !isVirtualGuest);

    String badge;
    if (n.isConnected) {
      badge = ctx.mint('★ CONNECTED PRIMARY WLAN');
    } else if (isVirtualGuest) {
      badge = ctx.amber('◆ YOUR GUEST / VIRTUAL WLAN (LAA 0x02)');
    } else if (isOwnRouter) {
      badge = ctx.cyan('● YOUR ROUTER RADIO');
    } else {
      final v = ctx.oui.lookup(n.bssid);
      badge = ctx.dim('○ Neighbour AP${v.isNotEmpty ? ' [$v]' : ''}');
    }

    ctx.out.writeln(
      '  ${ssid.length > 24 ? ssid.substring(0, 24) : ssid}  ${ctx.cyan(bssid)}  $chBand  $rssi  $badge',
    );
  }
}

Future<void> _runGuestSubnetScan(_CliContext ctx, {bool emitJson = true}) async {
  final primaryIp = ctx.lanInterface?.ip.isNotEmpty == true ? ctx.lanInterface!.ip : ctx.gatewayIp;
  final primaryPrefix = Ipv4.slash24Prefix(primaryIp);
  final candidates = Ipv4.candidateGuestSlash24Prefixes(primaryPrefix);
  if (candidates.isEmpty) {
    if (ctx.jsonMode && emitJson) {
      ctx.out.writeln(jsonEncode(<String, dynamic>{
        'scannedAt': DateTime.now().toUtc().toIso8601String(),
        'primarySubnet': '',
        'hostCount': 0,
        'hosts': const <dynamic>[],
      }));
    } else if (!ctx.jsonMode) {
      ctx.out.writeln('  ${ctx.amber('!')} Could not determine primary /24 subnet prefix.');
    }
    return;
  }

  final primaryGuest = candidates.first;
  if (!ctx.jsonMode) {
    ctx.out.writeln('\n${ctx.cyan('⟳')} ${ctx.bold('Sweeping isolated Guest VLAN subnet ($primaryGuest.1–254) via Gateway DNS PTR...')}');
  }

  if (ctx.gatewayIp.isNotEmpty && ctx.enricher.gatewayAttachedClients.isEmpty) {
    await ctx.enricher.scrapeGatewayAttachedDevices(ctx.gatewayIp);
  }

  final discovered = <Map<String, String>>[];
  final seenGuestIps = <String>{};
  for (final row in ctx.enricher.gatewayGuestClientsFor(primaryIp)) {
    final gIp = row.ip.trim();
    if (gIp.isNotEmpty) seenGuestIps.add(gIp);
    discovered.add(<String, String>{
      'ip': gIp,
      'hostname': row.name.isEmpty ? 'Guest WLAN Device' : row.name,
      'mac': row.mac,
      'source': 'Gateway Attached-Devices (${row.linkType})',
    });
  }

  const batchSize = 48;
  for (var start = 1; start <= 254; start += batchSize) {
    final end = (start + batchSize - 1) > 254 ? 254 : (start + batchSize - 1);
    final futures = <Future<void>>[];
    for (var host = start; host <= end; host++) {
      final ip = '$primaryGuest.$host';
      futures.add(() async {
        try {
          final rev = await InternetAddress(ip).reverse().timeout(const Duration(milliseconds: 260));
          final ptr = rev.host.trim();
          if (ptr.isNotEmpty && ptr != ip && !ptr.startsWith('$host.') && seenGuestIps.add(ip)) {
            discovered.add(<String, String>{
              'ip': ip,
              'hostname': ptr,
              'mac': '',
              'source': 'Cross-Subnet Gateway DNS PTR ($primaryGuest.0/24)',
            });
          }
        } catch (_) {}
      }());
    }
    await Future.wait(futures);
  }

  discovered.sort((a, b) => _compareIps(a['ip'] ?? '', b['ip'] ?? ''));
  ctx.lastGuestHosts = discovered;

  if (ctx.jsonMode) {
    if (emitJson) {
      ctx.out.writeln(jsonEncode(<String, dynamic>{
        'scannedAt': DateTime.now().toUtc().toIso8601String(),
        'guestSubnet': '$primaryGuest.0/24',
        'hostCount': discovered.length,
        'hosts': discovered,
      }));
    }
    return;
  }

  ctx.out.writeln('\n${ctx.mint('■ ISOLATED GUEST / CROSS-SUBNET HOSTS (${discovered.length})')}');
  if (discovered.isEmpty) {
    ctx.out.writeln('  ${ctx.dim('No active DNS PTR leases responded on $primaryGuest.0/24.')}');
    return;
  }
  for (final d in discovered) {
    final ip = (d['ip'] ?? '').padRight(15);
    final host = (d['hostname'] ?? '').padRight(34);
    final src = d['source'] ?? '';
    ctx.out.writeln('  ${ctx.amber(ip)}  ${ctx.bold(host)}  ${ctx.dim(src)}');
  }
}

Future<void> _runAirspaceScan(_CliContext ctx) async {
  final dwellSec = (ctx.airspaceScanner.dwellDuration.inMilliseconds / 1000.0).toStringAsFixed(1);
  if (!ctx.jsonMode) {
    ctx.out.writeln('\n${ctx.cyan('⟳')} ${ctx.bold('Capturing 802.11 Radiotap frames (${dwellSec}s dwell via tcpdump -I)...')}');
  }
  if (ctx.lastWifiNetworks.isEmpty) {
    final w = await ctx.wifiScanner.scan();
    if (w.supported) ctx.lastWifiNetworks = w.networks;
  }

  final knownApBssids = <String>{
    if (ctx.gatewayMac.isNotEmpty) Ipv4.normalizeMac(ctx.gatewayMac),
    for (final n in ctx.lastWifiNetworks)
      if (n.bssid.isNotEmpty) Ipv4.normalizeMac(n.bssid),
  };

  final res = await ctx.airspaceScanner.scan(
    knownApBssids: knownApBssids,
    vendorLookup: ctx.oui.lookup,
  );

  if (!res.supported) {
    if (ctx.jsonMode) {
      ctx.out.writeln(jsonEncode(<String, dynamic>{
        'scannedAt': DateTime.now().toUtc().toIso8601String(),
        'supported': false,
        'reason': res.reason,
        'stationCount': 0,
        'stations': const <dynamic>[],
      }));
    } else {
      ctx.out.writeln('  ${ctx.red('✗')} ${res.reason}');
      if (Platform.isMacOS) {
        ctx.out.writeln('  ${ctx.dim('Tip: Run `sudo chmod o+r /dev/bpf*` once in your terminal to allow non-root 802.11 capture.')}');
      } else if (Platform.isLinux) {
        ctx.out.writeln('  ${ctx.dim('Tip: Run with sudo or grant CAP_NET_RAW/CAP_NET_ADMIN to tcpdump on a monitor-capable Wi-Fi adapter.')}');
      }
    }
    return;
  }

  ctx.lastAirspaceStations = res.stations;

  if (ctx.jsonMode) {
    ctx.out.writeln(jsonEncode(<String, dynamic>{
      'scannedAt': DateTime.now().toUtc().toIso8601String(),
      'supported': true,
      'interface': res.interfaceName,
      'stationCount': res.stations.length,
      'stations': res.stations.map((s) => s.toJson()).toList(),
    }));
    return;
  }

  final lanHosts = (ctx.lastLanReport['hosts'] as List?)?.cast<Map<String, dynamic>>() ?? const [];
  final lanByMac = <String, Map<String, dynamic>>{};
  for (final h in lanHosts) {
    final m = Ipv4.normalizeMac((h['mac'] ?? '').toString());
    if (m.isNotEmpty) lanByMac[m] = h;
    final rm = Ipv4.normalizeMac((h['realHardwareMac'] ?? '').toString());
    if (rm.isNotEmpty) lanByMac[rm] = h;
  }

  final primaryBssids = <String>[
    if (ctx.gatewayMac.isNotEmpty) ctx.gatewayMac,
    for (final n in ctx.lastWifiNetworks)
      if (n.isConnected && n.bssid.isNotEmpty) n.bssid,
  ];
  final guestBssids = <String>{
    for (final n in ctx.lastWifiNetworks)
      if (primaryBssids.any((p) => Ipv4.isVirtualGuestBssidOf(n.bssid, p)))
        n.bssid.toUpperCase(),
  };

  ctx.out.writeln('\n${ctx.mint('■ 802.11 AIRSPACE CLIENT STATIONS (${res.stations.length} captured on ${res.interfaceName})')}');
  if (res.stations.isEmpty) {
    ctx.out.writeln('  ${ctx.dim('No 802.11 client data/probe frames captured during dwell window. Run again while devices transmit.')}');
    return;
  }

  ctx.out.writeln(ctx.dim('  STATION MAC         VENDOR / OUI                  SIGNAL / DIST     ATTRIBUTION & BSSID'));
  ctx.out.writeln(ctx.dim('  ──────────────────  ────────────────────────────  ────────────────  ──────────────────────────────────────'));

  for (final s in res.stations) {
    final mac = s.stationMac.toUpperCase();
    final vendorRaw = s.vendor.isNotEmpty
        ? s.vendor
        : (Ipv4.isLocallyAdministeredMac(mac) ? 'Randomized / Private MAC' : 'Unknown OUI');
    final vendor = vendorRaw.length > 28 ? vendorRaw.substring(0, 28) : vendorRaw.padRight(28);

    String sigDist = '—';
    if (s.rssiDbm != null) {
      final freq = (s.frequencyMhz ?? 2412).toDouble();
      // Approximate FSPL assuming typical +15 dBm client TX power (pathLoss = txPower - rssiDbm).
      const assumedTxDbm = 15.0;
      final pathLossDb = (assumedTxDbm - s.rssiDbm!).clamp(10.0, 120.0);
      final exp = (pathLossDb - (20.0 * math.log(freq) / math.ln10) + 27.55) / 20.0;
      final distM = math.pow(10.0, exp).clamp(0.2, 250.0);
      sigDist = '${s.rssiDbm} dBm (~${distM.toStringAsFixed(1)}m)';
    }
    sigDist = sigDist.padRight(16);

    final matchedLan = lanByMac[mac];
    final assoc = s.associatedBssid.toUpperCase();
    final isGuestAssoc = guestBssids.contains(assoc) ||
        primaryBssids.any((p) => Ipv4.isVirtualGuestBssidOf(assoc, p));

    String status;
    if (isGuestAssoc) {
      status = ctx.amber('◆ ISOLATED GUEST WLAN CLIENT (BSSID $assoc)');
    } else if (matchedLan != null) {
      final ip = (matchedLan['ip'] ?? '').toString();
      final hostname = (matchedLan['hostname'] ?? '').toString();
      final friendly = (matchedLan['upnpFriendlyName'] ?? '').toString();
      final name = hostname.isNotEmpty ? hostname : friendly;
      status = ctx.mint('● MATCHED ON LAN • $ip${name.isNotEmpty ? ' ($name)' : ''}');
    } else {
      status = ctx.cyan('◌ L2 AIRSPACE ONLY${assoc.isNotEmpty ? ' • BSSID $assoc' : ''} (${s.frameCount} pkts)');
    }

    ctx.out.writeln('  ${ctx.bold(mac.padRight(18))}  $vendor  $sigDist  $status');
  }
}

File _cliSiteProfileFile(String? configDirOverride) {
  final dir = resolveConfigDir(override: configDirOverride);
  return File('${dir.path}${Platform.pathSeparator}site_profile.json');
}

Future<Map<String, SubnetAuditSnapshot>> _readSiteProfileSnapshots(File f) async {
  await _refuseSymlinkEntity(f.parent.path, kind: 'config directory');
  await _refuseSymlinkEntity(f.path, kind: 'site profile');
  final map = <String, SubnetAuditSnapshot>{};
  if (!await f.exists()) return map;
  final decoded = jsonDecode(await f.readAsString());
  if (decoded is! Map || (decoded['subnets'] != null && decoded['subnets'] is! List)) {
    throw const FormatException('Invalid site_profile.json root structure (expected JSON object with "subnets" list).');
  }
  final rawSubnets = decoded['subnets'];
  if (rawSubnets is List) {
    for (final raw in rawSubnets) {
      if (raw is Map) {
        final snap = SubnetAuditSnapshot.fromJson(Map<String, dynamic>.from(raw));
        if (snap.subnetCidr.isNotEmpty) {
          map[snap.subnetCidr] = snap;
        }
      }
    }
  }
  return map;
}

/// Outcome returned by [loadSiteProfileSnapshotsSafely].
class SiteProfileLoadOutcome {
  final Map<String, SubnetAuditSnapshot> snapshots;
  final bool failed;

  const SiteProfileLoadOutcome(this.snapshots, {this.failed = false});
}

/// Safely loads `site_profile.json`, logging I/O or JSON parse warnings to [err]
/// while rethrowing [BridgeSecurityException] on symlink violations.
Future<SiteProfileLoadOutcome> loadSiteProfileSnapshotsSafely(
  File f, {
  required StringSink err,
}) async {
  try {
    final loaded = await _readSiteProfileSnapshots(f);
    return SiteProfileLoadOutcome(loaded);
  } on BridgeSecurityException {
    rethrow;
  } on FormatException catch (e) {
    err.writeln(
      'Warning: Could not parse ${f.path} (${e.message}); skipping profile overwrite to protect existing data. Run `lankinetix profile clear` to reset.',
    );
    return const SiteProfileLoadOutcome(<String, SubnetAuditSnapshot>{}, failed: true);
  } catch (e) {
    err.writeln('Warning: Failed to read ${f.path}: $e');
    return const SiteProfileLoadOutcome(<String, SubnetAuditSnapshot>{}, failed: true);
  }
}

/// Safely persists `site_profile.json`, refusing to overwrite unreadable files
/// and logging filesystem failures to [err].
Future<bool> saveSiteProfileSnapshotsSafely(
  Directory dir,
  Iterable<SubnetAuditSnapshot> subnets, {
  required StringSink err,
  bool skipDueToCorruptLoad = false,
}) async {
  if (skipDueToCorruptLoad) {
    err.writeln(
      'Warning: Skipping site_profile.json save because the existing profile could not be read cleanly. Fix it or run `lankinetix profile clear` first.',
    );
    return false;
  }
  try {
    await ensurePrivateDir(dir);
    final f = File('${dir.path}${Platform.pathSeparator}site_profile.json');
    final payload = <String, dynamic>{
      'schema': 'lankinetix.site_profile.v3',
      'updatedAt': DateTime.now().toUtc().toIso8601String(),
      'subnets': subnets.map((s) => s.toJson()).toList(),
    };
    final encoded = utf8.encode('${const JsonEncoder.withIndent('  ').convert(payload)}\n');
    await writeSecretFileAtomic(f, encoded);
    return true;
  } on BridgeSecurityException {
    rethrow;
  } catch (e) {
    err.writeln('Warning: Failed to save site_profile.json: $e');
    return false;
  }
}

Future<void> _loadCliSiteProfile(_CliContext ctx) async {
  final f = _cliSiteProfileFile(ctx.configDirOverride);
  final outcome = await loadSiteProfileSnapshotsSafely(f, err: ctx.err);
  ctx.profileLoadCorrupted = outcome.failed;
  if (!outcome.failed) {
    for (final entry in outcome.snapshots.entries) {
      ctx.siteSubnetsByCidr[entry.key] = entry.value;
    }
  }
}

Future<void> _saveCliSiteProfile(_CliContext ctx) async {
  final dir = resolveConfigDir(override: ctx.configDirOverride);
  await saveSiteProfileSnapshotsSafely(
    dir,
    ctx.siteSubnetsByCidr.values,
    err: ctx.err,
    skipDueToCorruptLoad: ctx.profileLoadCorrupted,
  );
}

Future<void> _exportReport(
  _CliContext ctx, {
  String? venueOverride,
  String? outDirOverride,
  bool currentOnly = false,
}) async {
  if (!currentOnly) {
    await _loadCliSiteProfile(ctx);
  }

  final currentCidr = _currentSubnetCidr(ctx);
  SubnetAuditSnapshot? currentSnapshot;
  if (ctx.lastLanReport['hosts'] is List) {
    final hosts = (ctx.lastLanReport['hosts'] as List).cast<Map<String, dynamic>>();
    final scanMs = (ctx.lastLanReport['scanDurationMs'] as num?)?.toInt() ?? 0;
    final rawMethods = ctx.lastLanReport['discoveryMethods'];
    final methods = rawMethods is List ? rawMethods.map((e) => e.toString()).toList() : const <String>[];
    final scannedAt = DateTime.tryParse((ctx.lastLanReport['scannedAt'] ?? '').toString()) ?? DateTime.now().toUtc();
    currentSnapshot = SubnetAuditSnapshot(
      subnetCidr: currentCidr,
      gatewayIp: ctx.gatewayIp,
      gatewayMac: ctx.gatewayMac,
      clientIsolationDetected: ctx.lastLanReport['clientIsolationDetected'] == true,
      scannedAt: scannedAt,
      scanDurationMs: scanMs,
      discoveryMethods: methods,
      hosts: hosts,
    );
    if (!currentOnly) {
      ctx.siteSubnetsByCidr[currentCidr] = currentSnapshot;
      await _saveCliSiteProfile(ctx);
    }
  }

  // Load synced site_survey.json (walk-test waypoints, floorplan, mobile subnets) if present.
  SiteSurveyProjectSnapshot? syncedSurvey;
  final configDir = resolveConfigDir(override: ctx.configDirOverride);
  final surveyFile = File('${configDir.path}${Platform.pathSeparator}${BridgeFiles.siteSurvey}');
  await refuseSymlinkPathAndAncestors(configDir.path, 'config directory');
  await refuseSymlinkPathAndAncestors(surveyFile.path, BridgeFiles.siteSurvey);
  if (await surveyFile.exists()) {
    final store = SiteSurveyStore(surveyFile);
    await store.load();
    syncedSurvey = store.current;
  }

  final subnetsByCidr = <String, SubnetAuditSnapshot>{};
  if (currentOnly) {
    if (currentSnapshot != null) subnetsByCidr[currentSnapshot.subnetCidr] = currentSnapshot;
  } else {
    subnetsByCidr.addAll(ctx.siteSubnetsByCidr);
    if (syncedSurvey != null) {
      for (final raw in syncedSurvey.scannedSubnets) {
        final snap = SubnetAuditSnapshot.fromJson(raw);
        if (snap.subnetCidr.isNotEmpty) {
          subnetsByCidr.putIfAbsent(snap.subnetCidr, () => snap);
        }
      }
    }
  }
  if (ctx.lastGuestHosts.isNotEmpty) {
    final byGuestPrefix = <String, List<Map<String, dynamic>>>{};
    for (final g in ctx.lastGuestHosts) {
      final ip = (g['ip'] ?? '').trim();
      final pfx = Ipv4.slash24Prefix(ip);
      if (pfx.isEmpty) continue;
      final mac = Ipv4.normalizeMac(g['mac'] ?? '');
      byGuestPrefix.putIfAbsent(pfx, () => <Map<String, dynamic>>[]).add(<String, dynamic>{
        'ip': ip,
        'mac': mac,
        'macSource': mac.isNotEmpty ? 'Gateway_Guest_Table' : 'Unresolved_Standalone',
        'discoveryMethod': g['source'] ?? 'Cross-Subnet Gateway DNS PTR',
        'vendor': mac.isNotEmpty ? ctx.oui.lookup(mac) : '',
        'hostname': g['hostname'] ?? '',
      });
    }
    for (final entry in byGuestPrefix.entries) {
      final guestCidr = '${entry.key}.0/24';
      subnetsByCidr.putIfAbsent(
        guestCidr,
        () => SubnetAuditSnapshot(
          subnetCidr: guestCidr,
          ssid: 'Isolated Guest Subnet',
          gatewayIp: '${entry.key}.1',
          clientIsolationDetected: true,
          scannedAt: DateTime.now().toUtc(),
          discoveryMethods: const <String>['Gateway Attached-Devices / DNS PTR'],
          hosts: entry.value,
        ),
      );
    }
  }
  final subnetsList = subnetsByCidr.values.toList()
    ..sort((a, b) => a.subnetCidr.compareTo(b.subnetCidr));

  final walkWaypoints = syncedSurvey?.zoneSurveyWaypoints ?? const <Map<String, dynamic>>[];
  final floorplanData = syncedSurvey?.floorplan != null
      ? FloorplanSurveyData.fromJson(syncedSurvey!.floorplan)
      : null;

  final cleanedVenue = venueOverride != null ? sanitizeVenueTitle(venueOverride) : '';
  final venueTitle = cleanedVenue.isNotEmpty
      ? cleanedVenue
      : (syncedSurvey != null && syncedSurvey.projectName.isNotEmpty
          ? syncedSurvey.projectName
          : 'Multi-Subnet Network Audit (${subnetsList.length} Subnet${subnetsList.length == 1 ? '' : 's'})');

  final outDir = outDirOverride != null
      ? await resolveSafeExportDirectory(outDirOverride)
      : Directory.current;
  final prefix = '${outDir.path}${Platform.pathSeparator}';

  final ts = DateTime.now().toUtc().toIso8601String().replaceAll(':', '-');
  final file = File('${prefix}lankinetix_report_$ts.json');
  final htmlFile = File('${prefix}lankinetix_audit_$ts.html');
  await _refuseSymlinkEntity(file.path, kind: 'JSON report output');
  await _refuseSymlinkEntity(htmlFile.path, kind: 'HTML report output');

  final wifiRows = <Map<String, dynamic>>[
    for (final n in ctx.lastWifiNetworks)
      <String, dynamic>{
        ...n.toJson(),
        'vendor': Ipv4.normalizeMac(n.bssid).isNotEmpty ? ctx.oui.lookup(n.bssid) : '',
      },
  ];

  final payload = <String, dynamic>{
    'generator': 'LanKinetix Standalone CLI v$_cliVersion',
    'developer': 'Patrick Matthews | ASAI (Affinity Smart AI)',
    'venueTitle': venueTitle,
    'currentOnly': currentOnly,
    'exportedAt': DateTime.now().toUtc().toIso8601String(),
    'gatewayIp': ctx.gatewayIp,
    'gatewayMac': ctx.gatewayMac,
    'multiSubnetSiteProfile': subnetsList.map((s) => s.toJson()).toList(),
    'lanReport': ctx.lastLanReport,
    'guestSubnetHosts': ctx.lastGuestHosts,
    'wifiSpectrum': wifiRows,
    'airspaceStations': ctx.lastAirspaceStations.map((s) => s.toJson()).toList(),
    if (walkWaypoints.isNotEmpty) 'walkTestWaypoints': walkWaypoints,
    if (floorplanData != null) 'floorplan': floorplanData.toJson(),
  };
  await file.writeAsString('${const JsonEncoder.withIndent('  ').convert(payload)}\n');

  // Keep Commercial white-label branding reserved strictly for Commercial v2.5 tier.
  final html = CommercialAuditReportBuilder.renderHtmlReport(
    venueTitle: venueTitle,
    platformLabel: 'LanKinetix Standalone CLI v$_cliVersion (${Platform.operatingSystem})',
    subnets: subnetsList,
    wifiNetworks: wifiRows,
    walkTestWaypoints: walkWaypoints,
    floorplan: floorplanData,
  );
  await htmlFile.writeAsString(html);

  if (ctx.jsonMode) {
    ctx.out.writeln(jsonEncode(<String, dynamic>{
      'jsonPath': file.path,
      'htmlPath': htmlFile.path,
      'venueTitle': venueTitle,
      'currentOnly': currentOnly,
      'subnetCount': subnetsList.length,
      'subnets': subnetsList.map((s) => s.subnetCidr).toList(),
    }));
    return;
  }

  ctx.out.writeln('\n  ${ctx.mint('✓')} Exported forensic JSON report to ${ctx.bold(file.path)}');
  ctx.out.writeln('  ${ctx.mint('✓')} Exported Print-to-PDF HTML5 Network Audit Report to ${ctx.bold(htmlFile.path)}');
  ctx.out.writeln('  ${ctx.cyan('ℹ')} Report includes ${ctx.bold('${subnetsList.length}')} audited subnet(s): ${subnetsList.map((s) => s.subnetCidr).join(', ')}');
}

Future<void> _runInteractiveLoop(_CliContext ctx) async {
  while (true) {
    ctx.out.writeln();
    ctx.out.writeln(ctx.dim('┌──────────────────────────────────────────────────────────────────────────────────────────────────┐'));
    ctx.out.writeln(
      '${ctx.dim('│')}  ${ctx.mint('[1]')} Scan LAN Hosts    '
      '${ctx.mint('[2]')} Wi-Fi & Guest VAPs    '
      '${ctx.mint('[3]')} Capture 802.11 Airspace    '
      '${ctx.mint('[4]')} Probe Guest /24   ${ctx.dim('│')}',
    );
    ctx.out.writeln(
      '${ctx.dim('│')}  ${ctx.mint('[5]')} Export Report    '
      '${ctx.mint('[6]')} Start L2 Bridge (:8787)   '
      '${ctx.mint('[d]')} Diff Baseline              '
      '${ctx.mint('[p]')} Site Profile      ${ctx.dim('│')}',
    );
    ctx.out.writeln(
      '${ctx.dim('│')}  ${ctx.mint('[h]')} Help & Flags     '
      '${ctx.mint('[q]')} Quit CLI                  '
      '${ctx.dim('Also: oui <mac> • wol <mac> • profile clear        │')}',
    );
    ctx.out.writeln(ctx.dim('└──────────────────────────────────────────────────────────────────────────────────────────────────┘'));
    ctx.out.write('${ctx.mint('lankinetix>')} ');

    final line = stdin.readLineSync();
    if (line == null) break;
    final trimmed = line.trim();
    if (trimmed.isEmpty) continue;
    final parts = tokenizeCliLine(trimmed);
    if (parts.isEmpty) continue;
    final cmd = parts.first.toLowerCase();

    try {
      if (cmd == 'q' || cmd == 'quit' || cmd == 'exit') {
        ctx.out.writeln(ctx.dim('Shutting down LanKinetix CLI...'));
        break;
      } else if (cmd == '1' || cmd == 'scan' || cmd == 'lan') {
        await _runLanScan(ctx);
      } else if (cmd == '2' || cmd == 'wifi') {
        await _runWifiScan(ctx);
      } else if (cmd == '3' || cmd == 'airspace' || cmd == 'rf') {
        await _runAirspaceScan(ctx);
      } else if (cmd == '4' || cmd == 'guest') {
        await _runGuestSubnetScan(ctx);
      } else if (cmd == '5' || cmd == 'export') {
        final exportArgs = <String>['export', ...parts.sublist(1)];
        final exportParsed = parseCliArgs(exportArgs);
        if (exportParsed.error != null) {
          ctx.err.writeln(exportParsed.error);
        } else {
          await _exportReport(
            ctx,
            venueOverride: exportParsed.venue,
            outDirOverride: exportParsed.outDir,
            currentOnly: exportParsed.currentOnly,
          );
        }
      } else if (cmd == '6' || cmd == 'bridge' || cmd == '--bridge') {
        final forwarded = parts.sublist(1);
        final hasConfigDir = forwarded.any((a) => a == '--config-dir' || a.startsWith('--config-dir='));
        final bridgeArgs = <String>[
          ...forwarded,
          if (!hasConfigDir && ctx.configDirOverride != null) ...<String>['--config-dir', ctx.configDirOverride!],
        ];
        await runBridgeCli(bridgeArgs, out: ctx.out, err: ctx.err);
      } else if (cmd == 'd' || cmd == 'diff') {
        final diffParsed = parseCliArgs(<String>['diff', ...parts.sublist(1)]);
        if (diffParsed.error != null) {
          ctx.err.writeln(diffParsed.error);
        } else {
          await _runDiffCommand(ctx, saveBaseline: !diffParsed.noSave);
        }
      } else if (cmd == 'p' || cmd == 'profile') {
        final profParsed = parseCliArgs(<String>['profile', ...parts.sublist(1)]);
        if (profParsed.error != null) {
          ctx.err.writeln(profParsed.error);
        } else {
          final effective = CliParsedArgs(
            command: 'profile',
            positionals: profParsed.positionals.isEmpty ? const <String>['list'] : profParsed.positionals,
            json: profParsed.json,
            noColor: profParsed.noColor,
            configDir: profParsed.configDir ?? ctx.configDirOverride,
          );
          final resCode = await _runProfileCommand(
            effective,
            outSink: ctx.out,
            errSink: ctx.err,
            useAnsi: ctx.ansi && !effective.noColor,
          );
          final action = effective.positionals.first.toLowerCase();
          if (resCode == 0 && (action == 'clear' || action == 'reset')) {
            ctx.siteSubnetsByCidr.clear();
            ctx.profileLoadCorrupted = false;
          }
        }
      } else if (cmd == 'oui') {
        final ouiParsed = parseCliArgs(<String>['oui', ...parts.sublist(1)]);
        if (ouiParsed.error != null) {
          ctx.err.writeln(ouiParsed.error);
        } else {
          await _runOuiCommand(
            ouiParsed,
            outSink: ctx.out,
            errSink: ctx.err,
            useAnsi: ctx.ansi && !ouiParsed.noColor,
          );
        }
      } else if (cmd == 'wol') {
        final wolParsed = parseCliArgs(<String>['wol', ...parts.sublist(1)]);
        if (wolParsed.error != null) {
          ctx.err.writeln(wolParsed.error);
        } else {
          await _runWolCommand(
            wolParsed,
            outSink: ctx.out,
            errSink: ctx.err,
            useAnsi: ctx.ansi && !wolParsed.noColor,
          );
        }
      } else if (cmd == 'h' || cmd == 'help' || cmd == '?') {
        ctx.out.write(_cliUsage);
      } else {
        ctx.out.writeln('  ${ctx.amber('!')} Unknown command "$trimmed". Type 1–6, d, p, oui <mac>, wol <mac>, or q.');
      }
    } on BridgeSecurityException catch (e) {
      ctx.err.writeln('Security error: ${e.message}');
    } catch (e) {
      ctx.err.writeln('Error: $e');
    }
  }
}
