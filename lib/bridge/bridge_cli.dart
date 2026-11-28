/// LanKinetix Desktop Bridge: command-line entrypoint (`bin/lankinetix_desktop_bridge.dart`).
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import '../shared/bridge_protocol.dart';
import 'bridge_credentials.dart';
import 'bridge_server.dart';
import 'system_probes.dart';
import 'terminal_output.dart';

const String _usage = '''
LanKinetix Desktop Bridge v$bridgeVersion (protocol $bridgeProtocolId)

Usage:
  dart run bin/lankinetix_desktop_bridge.dart [options]

Options:
  -h, --help                  Show this usage information and exit.
      --version               Print version and protocol identifier and exit.
      --bind <ip>             IPv4 address to bind (default: 0.0.0.0).
      --port <1..65535>       HTTPS/HTTP port (default: ${BridgeProtocol.defaultHttpPort}).
      --udp-port <0..65535>   UDP discovery port; 0 disables UDP (default: ${BridgeProtocol.discoveryUdpPort}).
      --config-dir <path>     Configuration & credentials directory override.
      --rotate-token          Regenerate the 128-bit pairing secret before starting.
      --allow-plaintext-lan   Run without TLS (HTTP/WS) if openssl is unavailable or opted in.
      --no-qr                 Suppress terminal QR / pairing URI output (still writes pairing_uri.txt).
      --no-color              Disable ANSI colours (also active when NO_COLOR env var is set).
''';

/// Formats a `guestVlanHosts` row (`ip`, `mac`, `name`, `linkType`, `vendor`) with
/// fallback for `hostname` / `source` so discovered guest hosts never render empty brackets.
String formatBridgeGuestHostLine(Map<dynamic, dynamic> raw) {
  final ip = (raw['ip'] ?? '').toString().trim().padRight(14);
  final mac = (raw['mac'] ?? '').toString().trim();
  final name = (raw['name'] ?? raw['hostname'] ?? '').toString().trim();
  final vendor = (raw['vendor'] ?? '').toString().trim();
  final link = (raw['linkType'] ?? raw['source'] ?? '').toString().trim();

  final extras = <String>[
    if (mac.isNotEmpty) mac,
    if (name.isNotEmpty) name,
    if (vendor.isNotEmpty) '[$vendor]',
    if (link.isNotEmpty) '($link)',
  ];
  return extras.isEmpty ? '  • ${ip.trimRight()}' : '  • $ip ${extras.join('  ')}';
}

/// Runs the LanKinetix Desktop Bridge CLI and returns a POSIX exit code.
Future<int> runBridgeCli(
  List<String> args, {
  StringSink? out,
  StringSink? err,
  Future<void>? stopSignal,
  Map<String, String>? environment,
}) async {
  final outSink = out ?? stdout;
  final errSink = err ?? stderr;

  String bindRaw = '0.0.0.0';
  int httpPort = BridgeProtocol.defaultHttpPort;
  int udpPort = BridgeProtocol.discoveryUdpPort;
  String? configDirOverride;
  bool rotateToken = false;
  bool allowPlaintextLan = false;
  bool noQr = false;

  String? takeValue(int index, String flag, List<String> argv) {
    final arg = argv[index];
    final eq = arg.indexOf('=');
    if (eq != -1) return arg.substring(eq + 1);
    if (index + 1 < argv.length && !argv[index + 1].startsWith('-')) {
      return argv[index + 1];
    }
    errSink.writeln('Error: Missing value for $flag.');
    return null;
  }

  final effectiveEnv = environment ?? Platform.environment;
  final envNoColor = (effectiveEnv['NO_COLOR'] ?? '').isNotEmpty;
  final hasNoColorFlag = args.contains('--no-color');
  final useAnsi = !envNoColor &&
      !hasNoColorFlag &&
      (outSink is Stdout ? (outSink.hasTerminal && outSink.supportsAnsiEscapes) : true);

  for (int i = 0; i < args.length; i++) {
    final arg = args[i];
    if (arg == '--no-color') {
      continue;
    }
    if (arg == '-h' || arg == '--help') {
      for (final line in renderBrandBanner(
        version: bridgeVersion,
        protocolId: bridgeProtocolId,
        ansi: useAnsi,
      )) {
        outSink.writeln(line);
      }
      outSink.writeln();
      outSink.write(_usage);
      return 0;
    }
    if (arg == '-v' || arg == '--version') {
      outSink.writeln('LanKinetix Desktop Bridge v$bridgeVersion (protocol $bridgeProtocolId)');
      return 0;
    }
    if (arg == '--rotate-token') {
      rotateToken = true;
      continue;
    }
    if (arg == '--allow-plaintext-lan') {
      allowPlaintextLan = true;
      continue;
    }
    if (arg == '--no-qr') {
      noQr = true;
      continue;
    }
    if (arg == '--open-lan-broadcast' ||
        arg == '--strict-qr-auth-only' ||
        arg == '--strict-qr-auth') {
      errSink.writeln(
        'Warning: $arg is deprecated in $bridgeProtocolId and has no effect '
        '(the pairing secret is never broadcast over UDP).',
      );
      continue;
    }
    if (arg == '--bind' || arg.startsWith('--bind=')) {
      final v = takeValue(i, '--bind', args);
      if (v == null) return 2;
      if (!arg.contains('=')) i++;
      bindRaw = v.trim();
      continue;
    }
    if (arg == '--port' || arg.startsWith('--port=')) {
      final v = takeValue(i, '--port', args);
      if (v == null) return 2;
      if (!arg.contains('=')) i++;
      final parsed = int.tryParse(v.trim());
      if (parsed == null || parsed < 1 || parsed > 65535) {
        errSink.writeln('Error: --port must be an integer between 1 and 65535 (got "$v").');
        return 2;
      }
      httpPort = parsed;
      continue;
    }
    if (arg == '--udp-port' || arg.startsWith('--udp-port=')) {
      final v = takeValue(i, '--udp-port', args);
      if (v == null) return 2;
      if (!arg.contains('=')) i++;
      final parsed = int.tryParse(v.trim());
      if (parsed == null || parsed < 0 || parsed > 65535) {
        errSink.writeln('Error: --udp-port must be an integer between 0 and 65535 (got "$v").');
        return 2;
      }
      udpPort = parsed;
      continue;
    }
    if (arg == '--config-dir' || arg.startsWith('--config-dir=')) {
      final v = takeValue(i, '--config-dir', args);
      if (v == null || v.trim().isEmpty) {
        errSink.writeln('Error: --config-dir requires a non-empty path.');
        return 2;
      }
      if (!arg.contains('=')) i++;
      configDirOverride = v.trim();
      continue;
    }
    errSink.writeln('Error: Unknown option "$arg". Run with --help for usage.');
    return 2;
  }

  final bindAddress = InternetAddress.tryParse(bindRaw);
  if (bindAddress == null || bindAddress.type != InternetAddressType.IPv4) {
    errSink.writeln('Error: --bind must be a valid IPv4 address (got "$bindRaw").');
    return 2;
  }

  void logLine(String msg) {
    outSink.writeln('[LanKinetix Bridge] ${BridgeProtocol.sanitizeText(msg, maxLength: 300)}');
  }

  final configDir = resolveConfigDir(override: configDirOverride);
  final String token;
  try {
    await ensurePrivateDir(configDir);
    token = await loadOrCreateToken(configDir, rotate: rotateToken, log: logLine);
  } on BridgeSecurityException catch (e) {
    errSink.writeln('Security error: ${e.message}');
    return 1;
  } catch (e) {
    errSink.writeln('Failed to initialise credentials directory ${configDir.path}: $e');
    return 1;
  }

  final lanInterface = await detectLanInterface();
  final String advertisedIp;
  if (bindAddress.isLoopback) {
    advertisedIp = bindAddress.address;
  } else if (bindAddress != InternetAddress.anyIPv4) {
    advertisedIp = bindAddress.address;
  } else if (lanInterface != null && lanInterface.ip.isNotEmpty) {
    advertisedIp = lanInterface.ip;
  } else {
    advertisedIp = '127.0.0.1';
  }

  BridgeCertificate? cert;
  if (!allowPlaintextLan) {
    try {
      cert = await loadOrCreateCertificate(
        configDir,
        sanIp: advertisedIp,
        rotate: rotateToken,
        log: logLine,
      );
    } on BridgeSecurityException catch (e) {
      errSink.writeln('Security error: ${e.message}');
      return 1;
    } catch (e) {
      errSink.writeln('Failed to load or generate TLS certificate: $e');
      return 1;
    }
    if (cert == null) {
      errSink.writeln(
        'Error: Could not load or generate a TLS certificate (is openssl installed?). '
        'Pass --allow-plaintext-lan only if you explicitly accept unencrypted LAN transport.',
      );
      return 1;
    }
  } else {
    logLine('WARNING: Running in plaintext HTTP/WS mode (--allow-plaintext-lan).');
  }

  final ouiLookup = await OuiVendorLookup.loadDefault();
  final config = BridgeConfig(
    token: token,
    configDir: configDir,
    bindAddress: bindAddress,
    httpPort: httpPort,
    udpPort: udpPort == 0 ? null : udpPort,
    advertisedIp: advertisedIp,
    certificate: cert,
    vendorLookup: ouiLookup.lookup,
  );

  final server = BridgeServer(
    config: config,
    log: (line) => outSink.writeln(line),
  );

  try {
    await server.start();
  } catch (e) {
    errSink.writeln('Failed to start LanKinetix Desktop Bridge: $e');
    return 1;
  }

  final pairingInfo = BridgePairingInfo(
    ip: advertisedIp,
    port: server.httpPort,
    token: token,
    certSha256: config.certPin,
    hostname: config.hostname,
  );
  final pairingUri = pairingInfo.toUri();
  final pairingFile = File('${configDir.path}${Platform.pathSeparator}${BridgeFiles.pairingUri}');
  try {
    await writeSecretFileAtomic(pairingFile, utf8.encode('$pairingUri\n'));
  } catch (e) {
    await server.stop();
    errSink.writeln('Failed to write pairing URI file: $e');
    return 1;
  }

  final fp = BridgeProtocol.tokenFingerprint(token);
  final snap = server.latestSnapshot;
  final snapHosts = (snap['hosts'] is List) ? (snap['hosts'] as List) : const [];
  final snapGuestHosts =
      (snap['guestVlanHosts'] is List) ? (snap['guestVlanHosts'] as List) : const [];
  final gwIp = (snap['gatewayIp'] ?? '').toString();
  outSink.writeln();
  for (final line in renderBrandBanner(
    version: bridgeVersion,
    protocolId: bridgeProtocolId,
    ansi: useAnsi,
  )) {
    outSink.writeln(line);
  }
  outSink.writeln('================================================================');
  outSink.writeln('LanKinetix Desktop Bridge v$bridgeVersion ($bridgeProtocolId)');
  outSink.writeln('Developed by Patrick Matthews | ASAI (Affinity Smart AI)');
  outSink.writeln('----------------------------------------------------------------');
  outSink.writeln('Bind Address      : ${bindAddress.address}:${server.httpPort}');
  outSink.writeln('Advertised LAN IP : $advertisedIp${lanInterface != null ? ' (${lanInterface.name})' : ''}');
  if (gwIp.isNotEmpty) {
    outSink.writeln('Default Gateway   : $gwIp');
  }
  outSink.writeln('UDP Discovery     : ${config.udpPort == null ? 'disabled' : ':${server.udpPort}'}');
  outSink.writeln('Transport Security: ${config.tls ? 'TLS (HTTPS/WSS)' : 'PLAINTEXT (HTTP/WS)'}');
  if (config.tls) {
    outSink.writeln('Certificate Pin   : ${config.certPin}');
  }
  outSink.writeln('Token Fingerprint : $fp');
  outSink.writeln('OUI Vendor DB     : ${ouiLookup.size} IEEE MAC Prefixes Loaded');
  outSink.writeln('Config Directory  : ${configDir.path}');
  outSink.writeln('Pairing URI File  : ${pairingFile.path} (mode 0600)');
  if (snapHosts.isNotEmpty) {
    outSink.writeln('----------------------------------------------------------------');
    outSink.writeln('Active LAN Hosts Discovered (${snapHosts.length}):');
    for (final raw in snapHosts) {
      if (raw is! Map) continue;
      final ip = (raw['ip'] ?? '').toString().padRight(14);
      final mac = (raw['mac'] ?? '').toString();
      final realMac = (raw['realHardwareMac'] ?? '').toString();
      final vendor = (raw['vendor'] ?? '').toString();
      final host = (raw['hostname'] ?? '').toString();
      final upnpF = (raw['upnpFriendlyName'] ?? '').toString();
      final upnpM = (raw['upnpModelName'] ?? '').toString();
      final link = (raw['linkType'] ?? '').toString();
      final labelParts = <String>[
        if (host.isNotEmpty) host,
        if (upnpF.isNotEmpty && upnpF != host) upnpF,
        if (upnpM.isNotEmpty && upnpM != upnpF && upnpM != host) upnpM,
        if (vendor.isNotEmpty) '[$vendor]',
        if (link.isNotEmpty) '($link)',
      ];
      final macDisplay = realMac.isNotEmpty ? '$mac -> Real: $realMac' : mac;
      outSink.writeln('  • $ip $macDisplay  ${labelParts.join(' ')}');
    }
  }
  if (snapGuestHosts.isNotEmpty) {
    outSink.writeln('----------------------------------------------------------------');
    outSink.writeln('Isolated Guest / Cross-Subnet Hosts (${snapGuestHosts.length}):');
    for (final raw in snapGuestHosts) {
      if (raw is! Map) continue;
      outSink.writeln(formatBridgeGuestHostLine(raw));
    }
  }
  if (!noQr) {
    outSink.writeln('----------------------------------------------------------------');
    outSink.writeln('Scan this QR code in the LanKinetix app to pair:');
    for (final line in renderTerminalQr(pairingUri, ansi: useAnsi)) {
      outSink.writeln(line);
    }
    outSink.writeln('Pairing URI: $pairingUri');
  } else {
    outSink.writeln('Terminal QR suppressed (--no-qr). Read ${pairingFile.path} to pair.');
  }
  outSink.writeln('================================================================');

  final done = Completer<void>();
  final subs = <StreamSubscription<ProcessSignal>>[];
  void completeStop() {
    if (!done.isCompleted) done.complete();
  }

  try {
    subs.add(ProcessSignal.sigint.watch().listen((_) {
      logLine('Received SIGINT; shutting down...');
      completeStop();
    }));
  } catch (_) {}
  if (!Platform.isWindows) {
    try {
      subs.add(ProcessSignal.sigterm.watch().listen((_) {
        logLine('Received SIGTERM; shutting down...');
        completeStop();
      }));
    } catch (_) {}
  }

  if (stopSignal != null) {
    unawaited(stopSignal.then((_) => completeStop()));
  }

  await done.future;
  for (final s in subs) {
    await s.cancel();
  }
  await server.stop();
  logLine('Stopped.');
  return 0;
}
