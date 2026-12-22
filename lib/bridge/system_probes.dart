/// LanKinetix Desktop Bridge: OS probes (ARP table, default gateway, Wi-Fi scan, LAN IP).
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
///
/// The bridge reads tables the operating system already maintains (neighbour/ARP cache,
/// routing table, Wi-Fi scan results) and resolves each host's L2 parent from the ARP table.
/// `BridgeHostEnricher` adds bounded safe-port TCP/HTTP/UPnP probes of ARP neighbours
/// (quarantined printer/payment ports are never touched). It never injects packets.
///
/// All probes are behind small interfaces so the server can be tested with fakes.
library;

import 'dart:async';
import 'dart:collection' show Queue;
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import '../shared/bridge_protocol.dart';
import '../shared/ipv4.dart';
import '../shared/safe_mode_catalog.dart';
import 'platform_parsers.dart';

/// Validates OS network interface names before passing them as CLI arguments to
/// `iw` or `tcpdump`, blocking leading hyphens, path separators, whitespace, and control bytes.
bool isSafeNetworkInterfaceName(String name) =>
    RegExp(r'^[A-Za-z0-9._][A-Za-z0-9._-]{0,31}$').hasMatch(name);

/// Reads the OS neighbour (ARP) table.
abstract class ArpReader {
  Future<List<ArpEntry>> read();
}

/// Reads the OS IPv6 neighbor discovery (NDP / SLAAC) cache.
abstract class Ipv6NeighborReader {
  Future<List<Ipv6NeighborEntry>> read();
}

/// Resolves the OS default gateway from the routing table.
abstract class GatewayResolver {
  Future<GatewayInfo> resolve();
}

/// Result of a Wi-Fi scan. `supported: false` carries a human-readable [reason].
class WifiScanResult {
  final bool supported;
  final String source;
  final String reason;
  final List<WifiNetwork> networks;
  final DateTime scannedAt;

  WifiScanResult({
    required this.supported,
    this.source = '',
    this.reason = '',
    this.networks = const [],
    DateTime? scannedAt,
  }) : scannedAt = scannedAt ?? DateTime.now().toUtc();

  factory WifiScanResult.unsupported(String reason) => WifiScanResult(supported: false, reason: reason);

  Map<String, dynamic> toJson() => {
        'ok': true,
        'supported': supported,
        if (source.isNotEmpty) 'source': source,
        if (!supported) 'reason': reason,
        'scannedAt': scannedAt.toIso8601String(),
        'wifiSpectrum': networks.map((n) => n.toJson()).toList(),
      };
}

/// Performs a Wi-Fi scan using whatever real data source the OS offers.
abstract class WifiScanner {
  Future<WifiScanResult> scan();
}

/// Runs an external tool with a hard timeout and bounded output.
/// Returns stdout, or null if the tool is missing, fails, or times out.
Future<String?> runTool(
  String executable,
  List<String> args, {
  Duration timeout = const Duration(seconds: 8),
  int maxOutputBytes = 2 * 1024 * 1024,
}) async {
  Process proc;
  try {
    proc = await Process.start(executable, args, runInShell: false);
  } catch (_) {
    return null; // tool not installed / not on PATH
  }
  final out = BytesBuilder(copy: false);
  var overflow = false;
  final outDone = Completer<void>();
  final outSub = proc.stdout.listen(
    (chunk) {
      if (out.length + chunk.length > maxOutputBytes) {
        overflow = true;
        proc.kill();
      } else {
        out.add(chunk);
      }
    },
    onDone: () {
      if (!outDone.isCompleted) outDone.complete();
    },
    onError: (Object _) {
      if (!outDone.isCompleted) outDone.complete();
    },
    cancelOnError: true,
  );
  final errDone = Completer<void>();
  final errSub = proc.stderr.listen(
    (_) {},
    onDone: () {
      if (!errDone.isCompleted) errDone.complete();
    },
    onError: (Object _) {
      if (!errDone.isCompleted) errDone.complete();
    },
    cancelOnError: true,
  );
  int code;
  try {
    code = await proc.exitCode.timeout(timeout);
    await Future.wait([outDone.future, errDone.future]).timeout(const Duration(seconds: 2));
  } on TimeoutException {
    proc.kill(ProcessSignal.sigkill);
    unawaited(outSub.cancel());
    unawaited(errSub.cancel());
    return null;
  } catch (_) {
    unawaited(outSub.cancel());
    unawaited(errSub.cancel());
    return null;
  }
  if (code != 0 || overflow) return null;
  return utf8.decode(out.takeBytes(), allowMalformed: true);
}

/// Detects the active wireless interface name on Linux/macOS (avoiding running `iw` or
/// `tcpdump -I` against a wired Ethernet NIC on dual-homed workstations).
/// Detects the host's 802.11 wireless interface name (`en0`, `wlan0`, `wlp3s0`, etc.).
///
/// When [allowWiredFallback] is false (default), returns `''` on wired/headless hosts
/// instead of falling back to wired `eth0`/`en0`.
Future<String> detectWirelessInterface({bool allowWiredFallback = false}) async {
  if (Platform.isLinux) {
    final iwDev = await runTool('iw', ['dev'], timeout: const Duration(seconds: 3)) ??
        await runTool('/usr/sbin/iw', ['dev'], timeout: const Duration(seconds: 3)) ??
        await runTool('/sbin/iw', ['dev'], timeout: const Duration(seconds: 3));
    if (iwDev != null) {
      final m = RegExp(r'^\s*Interface\s+(\S+)', multiLine: true).firstMatch(iwDev);
      final name = m?.group(1)?.trim() ?? '';
      if (isSafeNetworkInterfaceName(name)) return name;
    }
    try {
      final netDir = Directory('/sys/class/net');
      if (await netDir.exists()) {
        await for (final entity in netDir.list(followLinks: false)) {
          final name = entity.path.split(Platform.pathSeparator).last;
          if (!isSafeNetworkInterfaceName(name)) continue;
          if (await Directory('${entity.path}/wireless').exists()) {
            return name;
          }
        }
      }
    } catch (_) {}
  } else if (Platform.isMacOS) {
    final hwPorts = await runTool('/usr/sbin/networksetup', ['-listallhardwareports'],
        timeout: const Duration(seconds: 3));
    if (hwPorts != null) {
      final m = RegExp(
        r'Hardware Port:\s*(?:Wi-Fi|AirPort)\s*\r?\nDevice:\s*(\S+)',
        caseSensitive: false,
      ).firstMatch(hwPorts);
      final name = m?.group(1)?.trim() ?? '';
      if (isSafeNetworkInterfaceName(name)) return name;
    }
  }
  if (!allowWiredFallback) return '';
  final lan = await detectLanInterface();
  final candidate = lan?.name.trim() ?? '';
  if (isSafeNetworkInterfaceName(candidate)) return candidate;
  return Platform.isMacOS ? 'en0' : 'wlan0';
}

/// Real ARP reader: macOS `arp -an`, Linux `ip -4 neigh show` (fallback `/proc/net/arp`),
/// Windows `arp -a`.
class SystemArpReader implements ArpReader {
  @override
  Future<List<ArpEntry>> read() async {
    if (Platform.isMacOS) {
      final out = await runTool('/usr/sbin/arp', ['-an']) ?? await runTool('arp', ['-an']);
      return out == null ? const [] : parseMacosArp(out);
    }
    if (Platform.isLinux) {
      final out = await runTool('ip', ['-4', 'neigh', 'show']);
      if (out != null) return parseLinuxIpNeigh(out);
      try {
        return parseProcNetArp(await File('/proc/net/arp').readAsString());
      } catch (_) {
        return const [];
      }
    }
    if (Platform.isWindows) {
      final out = await runTool('arp', ['-a']);
      return out == null ? const [] : parseWindowsArp(out);
    }
    return const [];
  }
}

/// Real IPv6 neighbor reader: macOS `ndp -an`, Linux `ip -6 neigh show`,
/// Windows `netsh interface ipv6 show neighbors`. Fails soft when unavailable.
class SystemIpv6NeighborReader implements Ipv6NeighborReader {
  @override
  Future<List<Ipv6NeighborEntry>> read() async {
    if (Platform.isMacOS) {
      final out = await runTool('/usr/sbin/ndp', ['-an']) ?? await runTool('ndp', ['-an']);
      return out == null ? const [] : parseMacosNdp(out, excludePermanent: true);
    }
    if (Platform.isLinux) {
      final out = await runTool('ip', ['-6', 'neigh', 'show']);
      return out == null ? const [] : parseLinuxIp6Neigh(out);
    }
    if (Platform.isWindows) {
      final out = await runTool('netsh', ['interface', 'ipv6', 'show', 'neighbors']);
      return out == null ? const [] : parseWindowsIpv6Neighbors(out);
    }
    return const [];
  }
}

/// Real gateway resolver: macOS `route -n get default`, Linux `ip route show default`
/// (fallback `/proc/net/route`), Windows `route print -4 0.0.0.0`.
class SystemGatewayResolver implements GatewayResolver {
  @override
  Future<GatewayInfo> resolve() async {
    if (Platform.isMacOS) {
      final out = await runTool('/sbin/route', ['-n', 'get', 'default']) ?? await runTool('route', ['-n', 'get', 'default']);
      return out == null ? GatewayInfo.none : parseMacosRouteGetDefault(out);
    }
    if (Platform.isLinux) {
      final out = await runTool('ip', ['-4', 'route', 'show', 'default']);
      if (out != null) {
        final g = parseLinuxIpRouteDefault(out);
        if (g.isKnown) return g;
      }
      try {
        return parseProcNetRoute(await File('/proc/net/route').readAsString());
      } catch (_) {
        return GatewayInfo.none;
      }
    }
    if (Platform.isWindows) {
      final out = await runTool('route', ['print', '-4', '0.0.0.0']);
      return out == null ? GatewayInfo.none : parseWindowsRoutePrint(out);
    }
    return GatewayInfo.none;
  }
}

/// Real Wi-Fi scanner. Uses only genuine OS data; never fabricates networks.
/// - macOS: legacy `airport -s` if present and working, else `system_profiler SPAirPortDataType -json`.
/// - Linux: `nmcli` (NetworkManager).
/// - Windows: `netsh wlan show networks mode=bssid` (English and localized output via value-pattern parsing).
class SystemWifiScanner implements WifiScanner {
  static const String _airportPath =
      '/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport';

  @override
  Future<WifiScanResult> scan() async {
    if (Platform.isMacOS) {
      if (File(_airportPath).existsSync()) {
        final out = await runTool(_airportPath, ['-s'], timeout: const Duration(seconds: 12));
        final nets = out == null ? const <WifiNetwork>[] : parseAirportScan(out);
        if (nets.isNotEmpty) return WifiScanResult(supported: true, source: 'airport', networks: nets);
      }
      final out = await runTool('/usr/sbin/system_profiler', ['SPAirPortDataType', '-json'],
          timeout: const Duration(seconds: 25));
      if (out == null) return WifiScanResult.unsupported('system_profiler unavailable or timed out');
      if (!systemProfilerHasWifiInterface(out)) {
        return WifiScanResult.unsupported(
          'No active macOS Wi-Fi interface reported by system_profiler (Wi-Fi off, headless Mac, or sandboxed).',
        );
      }
      return WifiScanResult(supported: true, source: 'system_profiler', networks: parseSystemProfilerWifi(out));
    }
    if (Platform.isLinux) {
      final out = await runTool(
        'nmcli',
        ['-t', '-f', 'IN-USE,SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY', 'dev', 'wifi', 'list'],
        timeout: const Duration(seconds: 15),
      );
      if (out != null) {
        final nets = parseNmcliWifi(out);
        if (nets.isNotEmpty) {
          return WifiScanResult(supported: true, source: 'nmcli', networks: nets);
        }
      }
      // Fallback for Linux / Raspberry Pi OS systems using `iw` without NetworkManager
      final iface = await detectWirelessInterface();
      if (iface.isEmpty) {
        return WifiScanResult.unsupported(
          'No wireless (802.11) interface found and nmcli Wi-Fi scan returned no results.',
        );
      }
      final iwScan = await runTool('iw', ['dev', iface, 'scan'], timeout: const Duration(seconds: 12)) ??
          await runTool('/usr/sbin/iw', ['dev', iface, 'scan'], timeout: const Duration(seconds: 12)) ??
          await runTool('/sbin/iw', ['dev', iface, 'scan'], timeout: const Duration(seconds: 12));
      if (iwScan != null) {
        final iwNets = parseLinuxIwScan(iwScan);
        if (iwNets.isNotEmpty) {
          return WifiScanResult(supported: true, source: 'iw', networks: iwNets);
        }
      }
      final iwLink = await runTool('iw', ['dev', iface, 'link'], timeout: const Duration(seconds: 4)) ??
          await runTool('/usr/sbin/iw', ['dev', iface, 'link'], timeout: const Duration(seconds: 4)) ??
          await runTool('/sbin/iw', ['dev', iface, 'link'], timeout: const Duration(seconds: 4));
      if (iwLink != null) {
        final link = parseLinuxIwLink(iwLink);
        if (link.connected) {
          final ch = link.frequencyMhz > 0 ? _frequencyToChannelFallback(link.frequencyMhz) : null;
          return WifiScanResult(
            supported: true,
            source: 'iw_link',
            networks: [
              WifiNetwork(
                ssid: link.ssid,
                bssid: link.bssid,
                channel: ch,
                frequencyMhz: link.frequencyMhz > 0 ? link.frequencyMhz : null,
                band: bandForFrequency(link.frequencyMhz > 0 ? link.frequencyMhz : null),
                rssiDbm: link.rssiDbm < 0 ? link.rssiDbm : null,
                rssiEstimated: false,
                isConnected: true,
              ),
            ],
          );
        }
      }
      return WifiScanResult.unsupported('Neither nmcli (NetworkManager) nor iw Wi-Fi scan output is available');
    }
    if (Platform.isWindows) {
      final out = await runTool('netsh', ['wlan', 'show', 'networks', 'mode=bssid'], timeout: const Duration(seconds: 15));
      if (out == null) return WifiScanResult.unsupported('netsh wlan unavailable (no WLAN service/adapter)');
      final outLower = out.toLowerCase();
      final nets = parseNetshWlanNetworks(out);
      if (nets.isEmpty &&
          (outLower.contains('there is no wireless interface') ||
              outLower.contains('wlansvc') ||
              outLower.contains('wireless autoconfig') ||
              outLower.contains('drahtlosnetzwerkschnittstelle') ||
              outLower.contains('interface sans fil') ||
              outLower.contains('interfaz inal'))) {
        return WifiScanResult.unsupported('No wireless interface or WLAN AutoConfig service active on Windows host');
      }
      final ifaceOut = await runTool('netsh', ['wlan', 'show', 'interfaces'], timeout: const Duration(seconds: 4));
      final enrichedNets = ifaceOut != null ? markConnectedNetshNetworks(nets, ifaceOut) : nets;
      return WifiScanResult(supported: true, source: 'netsh', networks: enrichedNets);
    }
    return WifiScanResult.unsupported('Unsupported platform: ${Platform.operatingSystem}');
  }

  static int? _frequencyToChannelFallback(int mhz) {
    if (mhz == 2484) return 14;
    if (mhz >= 2412 && mhz <= 2472) return (mhz - 2407) ~/ 5;
    if (mhz >= 5160 && mhz <= 5885) return (mhz - 5000) ~/ 5;
    if (mhz == 5935) return 2;
    if (mhz >= 5955 && mhz <= 7115) return (mhz - 5950) ~/ 5;
    return null;
  }
}

/// Result of an on-demand 802.11 airspace client station capture (`GET /api/airspace`).
class AirspaceScanResult {
  final bool supported;
  final String source;
  final String interfaceName;
  final String reason;
  final List<AirspaceClientStation> stations;
  final DateTime scannedAt;

  AirspaceScanResult({
    required this.supported,
    this.source = '',
    this.interfaceName = '',
    this.reason = '',
    this.stations = const [],
    DateTime? scannedAt,
  }) : scannedAt = scannedAt ?? DateTime.now().toUtc();

  factory AirspaceScanResult.unsupported(String reason, {String interfaceName = ''}) =>
      AirspaceScanResult(supported: false, interfaceName: interfaceName, reason: reason);

  Map<String, dynamic> toJson() => {
        'ok': true,
        'supported': supported,
        if (source.isNotEmpty) 'source': source,
        if (interfaceName.isNotEmpty) 'interface': interfaceName,
        if (!supported && reason.isNotEmpty) 'reason': reason,
        'scannedAt': scannedAt.toIso8601String(),
        'stationCount': stations.length,
        'airspaceClients': stations.map((s) => s.toJson()).toList(),
      };
}

/// Performs an on-demand 802.11 cleartext MAC header capture for associated/probing client stations.
abstract class AirspaceClientScanner {
  Future<AirspaceScanResult> scan({
    Set<String> knownApBssids = const {},
    String Function(String mac)? vendorLookup,
  });
}

/// Real on-demand 802.11 client station scanner using `tcpdump -I -n -e -tt` on macOS/Linux.
class SystemAirspaceClientScanner implements AirspaceClientScanner {
  final Duration dwellDuration;
  final int maxPackets;

  const SystemAirspaceClientScanner({
    this.dwellDuration = const Duration(milliseconds: 1600),
    this.maxPackets = 160,
  });

  @override
  Future<AirspaceScanResult> scan({
    Set<String> knownApBssids = const {},
    String Function(String mac)? vendorLookup,
  }) async {
    if (!Platform.isMacOS && !Platform.isLinux) {
      return AirspaceScanResult.unsupported(
        '802.11 monitor-mode station capture is supported on macOS and Linux Desktop Bridges only.',
      );
    }

    final iface = await detectWirelessInterface();
    if (iface.isEmpty) {
      return AirspaceScanResult.unsupported(
        'No wireless (802.11) interface detected on host (refusing to run monitor capture on wired Ethernet).',
      );
    }

    final execCandidates = Platform.isMacOS
        ? const <String>['/usr/sbin/tcpdump', 'tcpdump']
        : const <String>['/usr/bin/tcpdump', '/usr/sbin/tcpdump', 'tcpdump'];

    Process? proc;
    for (final bin in execCandidates) {
      try {
        proc = await Process.start(
          bin,
          ['-I', '-i', iface, '-n', '-e', '-tt', '-l', '-c', '$maxPackets'],
          runInShell: false,
        );
        break;
      } catch (_) {}
    }

    if (proc == null) {
      return AirspaceScanResult.unsupported('tcpdump binary not found on host', interfaceName: iface);
    }

    final p = proc;
    final outBuf = BytesBuilder(copy: false);
    final errBuf = BytesBuilder(copy: false);
    const maxBytes = 1024 * 1024;

    final outDone = Completer<void>();
    final outSub = p.stdout.listen(
      (chunk) {
        if (outBuf.length + chunk.length <= maxBytes) outBuf.add(chunk);
      },
      onDone: () {
        if (!outDone.isCompleted) outDone.complete();
      },
      onError: (Object _) {
        if (!outDone.isCompleted) outDone.complete();
      },
      cancelOnError: true,
    );
    final errDone = Completer<void>();
    final errSub = p.stderr.listen(
      (chunk) {
        if (errBuf.length + chunk.length <= 65536) errBuf.add(chunk);
      },
      onDone: () {
        if (!errDone.isCompleted) errDone.complete();
      },
      onError: (Object _) {
        if (!errDone.isCompleted) errDone.complete();
      },
      cancelOnError: true,
    );

    final dwellTimer = Timer(dwellDuration, () {
      p.kill(ProcessSignal.sigint);
    });

    int exitCode = -1;
    try {
      exitCode = await p.exitCode.timeout(dwellDuration + const Duration(milliseconds: 900));
      await Future.wait([outDone.future, errDone.future]).timeout(const Duration(milliseconds: 500));
    } on TimeoutException {
      p.kill(ProcessSignal.sigkill);
      unawaited(outSub.cancel());
      unawaited(errSub.cancel());
    } catch (_) {
      unawaited(outSub.cancel());
      unawaited(errSub.cancel());
    } finally {
      dwellTimer.cancel();
    }

    final stdoutText = utf8.decode(outBuf.takeBytes(), allowMalformed: true);
    final stderrText = utf8.decode(errBuf.takeBytes(), allowMalformed: true);
    final errLower = stderrText.toLowerCase();

    final hasBpfPermissionError = errLower.contains('permission denied') ||
        errLower.contains('operation not permitted') ||
        errLower.contains("don't have permission") ||
        errLower.contains('/dev/bpf') ||
        errLower.contains('rfmon') ||
        errLower.contains('monitor mode');
    final isNormalStop = exitCode == 0 || exitCode == -2 || exitCode == 130;

    if (stdoutText.trim().isEmpty && (hasBpfPermissionError || !isNormalStop)) {
      final permHint = Platform.isMacOS
          ? '802.11 monitor capture requires BPF read access (run bridge with sudo or chmod g+r /dev/bpf*).'
          : '802.11 monitor capture requires CAP_NET_RAW/CAP_NET_ADMIN and a monitor-capable Wi-Fi driver (run with sudo or grant cap_net_raw,cap_net_admin=eip to tcpdump).';
      return AirspaceScanResult.unsupported(
        hasBpfPermissionError
            ? permHint
            : '802.11 monitor capture failed on $iface (exit $exitCode).',
        interfaceName: iface,
      );
    }

    final stations = parseTcpdump80211Stations(
      stdoutText,
      knownApBssids: knownApBssids,
      vendorLookup: vendorLookup,
    );
    return AirspaceScanResult(
      supported: true,
      source: 'tcpdump_80211',
      interfaceName: iface,
      stations: stations,
    );
  }
}

/// The bridge host's primary LAN address.
class LanInterface {
  final String ip;
  final String name;
  const LanInterface(this.ip, this.name);
}

/// Interface-name prefixes of virtual/tunnel adapters that are never the LAN uplink.
const List<String> _virtualPrefixes = [
  'utun', 'bridge', 'vmnet', 'vboxnet', 'docker', 'veth', 'br-', 'virbr', 'awdl', 'llw', 'tun', 'tap',
  'vethernet', 'virtualbox', 'vmware', 'zt', 'zerotier', 'tailscale', 'wg', 'ham', 'gif', 'stf', 'anpi', 'ap1',
];

/// Picks the most plausible LAN address from [candidates] (name, ip):
/// RFC 1918 on a non-virtual interface first, preferring en*/eth*/wl*/Wi-Fi/Ethernet names.
LanInterface? chooseLanInterface(List<LanInterface> candidates) {
  int score(LanInterface c) {
    final n = c.name.toLowerCase();
    if (!Ipv4.isRfc1918(c.ip)) return -1;
    if (_virtualPrefixes.any(n.startsWith)) return 1;
    if (n.startsWith('en') || n.startsWith('eth') || n.startsWith('wl') || n.startsWith('wi-fi') || n.startsWith('ethernet')) {
      return 3;
    }
    return 2;
  }

  LanInterface? best;
  int bestScore = 0;
  for (final c in candidates) {
    final s = score(c);
    if (s > bestScore) {
      best = c;
      bestScore = s;
    }
  }
  return best;
}

/// Lists local IPv4 interfaces and returns the best LAN candidate (or null).
Future<LanInterface?> detectLanInterface() async {
  try {
    final ifs = await NetworkInterface.list(includeLoopback: false, type: InternetAddressType.IPv4);
    final c = <LanInterface>[
      for (final i in ifs)
        for (final a in i.addresses) LanInterface(a.address, i.name),
    ];
    return chooseLanInterface(c);
  } catch (_) {
    return null;
  }
}

/// All local IPv4 addresses of this host (used to exclude the bridge's own entries).
Future<Set<String>> localIpv4Addresses() async {
  try {
    final ifs = await NetworkInterface.list(includeLoopback: true, type: InternetAddressType.IPv4);
    return {for (final i in ifs) for (final a in i.addresses) a.address};
  } catch (_) {
    return <String>{};
  }
}

/// One row of a device's own Attached-Devices / DHCP client table (`attach_dev`).
class L2AttachedClient {
  final String ip;
  final String mac;
  final String name;
  final String linkType;

  const L2AttachedClient({this.ip = '', this.mac = '', this.name = '', this.linkType = ''});
}

/// Resolved Layer-2 upstream (parent) for a host, taken from real device tables.
class L2UpstreamResolution {
  final String upstreamIp;

  /// Human-readable provenance, e.g. `Attached-Devices table @ 192.168.0.4`.
  final String source;

  const L2UpstreamResolution(this.upstreamIp, this.source);
}

/// Enriched L4/L7 metadata discovered by the Desktop Bridge for a LAN neighbour.
class BridgeHostEnrichment {
  final String hostname;
  final String linkType;
  final String realHardwareMac;

  /// This host's own Attached-Devices table (non-empty => it is a real L2 parent:
  /// extender / mesh node / AP / switch serving clients).
  final List<L2AttachedClient> l2AttachedClients;
  final List<int> openPorts;
  final double latencyMs;
  final String httpPageTitle;
  final String httpServerHeader;
  final String upnpFriendlyName;
  final String upnpModelName;
  final String upnpManufacturer;
  final String extraForensicNote;

  const BridgeHostEnrichment({
    this.hostname = '',
    this.linkType = '',
    this.realHardwareMac = '',
    this.l2AttachedClients = const [],
    this.openPorts = const [],
    this.latencyMs = 0,
    this.httpPageTitle = '',
    this.httpServerHeader = '',
    this.upnpFriendlyName = '',
    this.upnpModelName = '',
    this.upnpManufacturer = '',
    this.extraForensicNote = '',
  });
}

/// Reconciled Layer-2/Layer-7 architecture record for a discovered LAN host.
class ReconciledHostArchitecture {
  final BridgeHostEnrichment enrichment;
  final L2UpstreamResolution upstream;
  final int l2ClientCount;
  final List<String> l2ChildIps;
  final String vendor;

  const ReconciledHostArchitecture({
    required this.enrichment,
    required this.upstream,
    required this.l2ClientCount,
    required this.l2ChildIps,
    required this.vendor,
  });
}

class _AsyncSemaphore {
  final int maxPermits;
  int _inUse = 0;
  final Queue<Completer<void>> _waiters = Queue<Completer<void>>();

  _AsyncSemaphore(this.maxPermits) : assert(maxPermits > 0);

  Future<void> acquire() {
    if (_inUse < maxPermits) {
      _inUse++;
      return Future<void>.value();
    }
    final completer = Completer<void>();
    _waiters.addLast(completer);
    return completer.future;
  }

  void release() {
    if (_waiters.isNotEmpty) {
      final next = _waiters.removeFirst();
      next.complete();
      return;
    }
    if (_inUse > 0) {
      _inUse--;
    }
  }

  Future<T> run<T>(Future<T> Function() fn) async {
    await acquire();
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

/// Outcome of an unprivileged UDP `/24` ARP-cache warm-up sweep.
class ArpWakeResult {
  final bool attempted;
  final bool succeeded;
  final bool throttled;
  final int packetsSent;
  final int sendFailures;
  final bool permissionDenied;
  final String? warning;

  const ArpWakeResult({
    required this.attempted,
    required this.succeeded,
    this.throttled = false,
    this.packetsSent = 0,
    this.sendFailures = 0,
    this.permissionDenied = false,
    this.warning,
  });

  const ArpWakeResult.skipped({this.throttled = false})
      : attempted = false,
        succeeded = true,
        packetsSent = 0,
        sendFailures = 0,
        permissionDenied = false,
        warning = null;
}

/// Multi-layer L4/L7 LAN host enricher for the Desktop Bridge.
///
/// Strictly avoids quarantined printer/ECR ports (`8080, 8081, 9100, 9101, 9102`)
/// and extracts real hardware MACs behind locally-administered L2 proxy MACs (range extenders)
/// dynamically without any hardcoded MACs or IPs.
class BridgeHostEnricher {
  static const int defaultMaxConcurrentHosts = 12;
  static const int defaultMaxConcurrentSockets = 64;

  static const List<int> safeProbePorts = <int>[
    22, 53, 80, 443, 445, 554, 1900, 4000, 5000, 5431, 5555, 8000, 8008, 8009,
    8443, 8787, 8888, 9000, 9006, 9197, 9295, 20002, 37777, 49152, 49153, 62078,
  ];

  /// Quarantined printer, LPD/IPPspooler, and EPOS payment ports that must never
  /// receive raw TCP or HTTP/0.9 payloads from the Desktop Bridge.
  static const Set<int> quarantinedPrinterAndPosPorts = <int>{
    515, 631, 8080, 8081, 9100, 9101, 9102,
  };

  static const int maxGatewayHtmlBytes = 262144;

  static bool isSensitivePrinterOrPosLabel(String text) => SafeModeCatalog.isSensitiveBridgeLabel(text);

  static bool _isLocalNetworkBlockedError(SocketException e) {
    final code = e.osError?.errorCode;
    // EPERM (1), EACCES (13), ENETUNREACH (51 macOS/BSD, 101 Linux),
    // EHOSTUNREACH (65 macOS/BSD — macOS Local Network privacy blocks UDP sendto with errno 65, 113 Linux),
    // WSAEACCES (10013 Windows).
    if (code != null && const <int>{1, 13, 51, 65, 101, 113, 10013}.contains(code)) {
      return true;
    }
    final msg = '${e.message} ${e.osError?.message ?? ''}'.toLowerCase();
    return msg.contains('operation not permitted') ||
        msg.contains('permission denied') ||
        msg.contains('no route to host');
  }

  static String _formatSocketError(SocketException e) {
    final os = e.osError;
    if (os != null && os.message.isNotEmpty) {
      return '${os.message} (errno ${os.errorCode})';
    }
    return e.message;
  }

  final Map<String, ({String dhcpName, String linkType})> _routerDhcpByMac = {};
  final Map<String, ({String dhcpName, String linkType, String mac})> _routerDhcpByIp = {};
  DateTime _lastGatewayScrape = DateTime.fromMillisecondsSinceEpoch(0);
  DateTime _lastArpWakeSweep = DateTime.fromMillisecondsSinceEpoch(0);
  String _lastSweptPrefix = '';
  String _lastScrapedGatewayIp = '';

  /// Sends a 1-byte UDP datagram to port 33434 across `.1`–`.254` on [subnetPrefix]
  /// (excluding the host's own local IPv4 addresses) so the OS kernel resolves ARP
  /// entries for every active host on the /24 LAN.
  ///
  /// Returns an [ArpWakeResult] indicating whether the sweep transmitted packets or
  /// was blocked (e.g. macOS Local Network privacy returning `EPERM` / `EHOSTUNREACH`).
  Future<ArpWakeResult> wakeSubnetArpCache(
    String subnetPrefix, {
    Set<String> excludeIps = const {},
  }) async {
    if (subnetPrefix.isEmpty ||
        subnetPrefix.startsWith('127.') ||
        !Ipv4.isLanAddress('$subnetPrefix.1')) {
      return const ArpWakeResult.skipped();
    }
    if (_lastSweptPrefix == subnetPrefix &&
        DateTime.now().difference(_lastArpWakeSweep) < const Duration(seconds: 25)) {
      return const ArpWakeResult.skipped(throttled: true);
    }
    final excluded = excludeIps.isNotEmpty ? excludeIps : await localIpv4Addresses();
    RawDatagramSocket? sock;
    int packetsSent = 0;
    int sendFailures = 0;
    int permissionDeniedErrors = 0;
    String? firstError;
    try {
      sock = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
      const payload = <int>[0x00];
      bool aborted = false;
      // Two paced passes across .1-.254 catch Wi-Fi DTIM-sleeping clients and
      // BSD/macOS kernel ARP-queue drops without triggering flood drops.
      for (int pass = 0; pass < 2 && !aborted; pass++) {
        for (int i = 1; i <= 254; i++) {
          final targetIp = '$subnetPrefix.$i';
          if (excluded.contains(targetIp)) continue;
          try {
            final written = sock.send(payload, InternetAddress(targetIp), 33434);
            if (written > 0) {
              packetsSent++;
            } else {
              sendFailures++;
            }
          } on SocketException catch (e) {
            sendFailures++;
            firstError ??= _formatSocketError(e);
            if (_isLocalNetworkBlockedError(e)) {
              permissionDeniedErrors++;
            }
            if ((packetsSent == 0 && (permissionDeniedErrors >= 16 || sendFailures >= 32)) ||
                (permissionDeniedErrors >= 16 && packetsSent < 5)) {
              aborted = true;
              break;
            }
          }
          if (i % 24 == 0) {
            await Future<void>.delayed(const Duration(milliseconds: 15));
          }
        }
        if (pass == 0 && !aborted && packetsSent > 0) {
          await Future<void>.delayed(const Duration(milliseconds: 200));
        }
      }
      final blockedByPermission = permissionDeniedErrors >= 16 && packetsSent < 5;
      if (packetsSent > 0 && !blockedByPermission) {
        _lastSweptPrefix = subnetPrefix;
        _lastArpWakeSweep = DateTime.now();
        await Future<void>.delayed(const Duration(milliseconds: 550));
        return ArpWakeResult(
          attempted: true,
          succeeded: true,
          packetsSent: packetsSent,
          sendFailures: sendFailures,
        );
      }
      final isPerm = permissionDeniedErrors > 0 || blockedByPermission;
      final detail = firstError ?? '0 UDP datagrams transmitted';
      final warning = (isPerm && Platform.isMacOS)
          ? 'ARP warm-up UDP sweep was blocked ($detail). On macOS, enable System Settings -> Privacy & Security -> Local Network for your MCP host app (e.g. Claude Desktop, Cursor, Antigravity) or terminal, then re-run.'
          : 'ARP warm-up UDP sweep failed ($detail); results reflect only pre-existing kernel ARP cache entries.';
      return ArpWakeResult(
        attempted: true,
        succeeded: false,
        packetsSent: packetsSent,
        sendFailures: sendFailures,
        permissionDenied: isPerm,
        warning: warning,
      );
    } on SocketException catch (e) {
      final isPerm = _isLocalNetworkBlockedError(e);
      final detail = _formatSocketError(e);
      final warning = (isPerm && Platform.isMacOS)
          ? 'ARP warm-up UDP sweep was blocked ($detail). On macOS, enable System Settings -> Privacy & Security -> Local Network for your MCP host app (e.g. Claude Desktop, Cursor, Antigravity) or terminal, then re-run.'
          : 'ARP warm-up UDP sweep failed ($detail); results reflect only pre-existing kernel ARP cache entries.';
      return ArpWakeResult(
        attempted: true,
        succeeded: false,
        sendFailures: sendFailures + 1,
        permissionDenied: isPerm,
        warning: warning,
      );
    } catch (e) {
      return ArpWakeResult(
        attempted: true,
        succeeded: false,
        sendFailures: sendFailures + 1,
        warning: 'ARP warm-up UDP sweep failed ($e); results reflect only pre-existing kernel ARP cache entries.',
      );
    } finally {
      sock?.close();
    }
  }

  /// Scrapes unauthenticated Attached Devices table (`attach_dev = '...'`) from the gateway router.
  /// Supports both Sky/Netgear 3-field comma format (`name,mac,linkType`) and 4-field semicolon
  /// format (`ip;name;mac;linkType`).
  Future<void> scrapeGatewayAttachedDevices(
    String gatewayIp, {
    int port = 80,
  }) async {
    if (!Ipv4.isValid(gatewayIp) ||
        (!allowLoopbackForTesting && Ipv4.isLoopback(gatewayIp)) ||
        port <= 0 ||
        port > 65535 ||
        quarantinedPrinterAndPosPorts.contains(port)) {
      return;
    }
    if (_lastScrapedGatewayIp != gatewayIp) {
      _routerDhcpByMac.clear();
      _routerDhcpByIp.clear();
      _gatewayAttachedClients = const [];
      _lastScrapedGatewayIp = gatewayIp;
    } else if (DateTime.now().difference(_lastGatewayScrape) < const Duration(seconds: 30) &&
        _routerDhcpByMac.isNotEmpty) {
      return;
    }
    _lastGatewayScrape = DateTime.now();
    final client = HttpClient()..connectionTimeout = const Duration(milliseconds: 900);
    try {
      final uri = port == 80 ? Uri.parse('http://$gatewayIp/') : Uri.parse('http://$gatewayIp:$port/');
      final req = await client.getUrl(uri).timeout(const Duration(milliseconds: 1100));
      req.followRedirects = false;
      req.maxRedirects = 0;
      final resp = await req.close().timeout(const Duration(milliseconds: 1100));
      if (resp.statusCode >= 300 && resp.statusCode < 400) {
        await resp.drain<void>();
        return;
      }
      final bytes = <int>[];
      await for (final chunk in resp.timeout(const Duration(milliseconds: 1100))) {
        final remaining = maxGatewayHtmlBytes - bytes.length;
        if (remaining <= 0) break;
        if (chunk.length <= remaining) {
          bytes.addAll(chunk);
        } else {
          bytes.addAll(chunk.sublist(0, remaining));
          break;
        }
      }
      final body = utf8.decode(bytes, allowMalformed: true);

      final rows = parseAttachedDevicesTable(body);
      if (rows.isNotEmpty) _gatewayAttachedClients = rows;
      for (final r in rows) {
        if (r.mac.isNotEmpty) {
          _routerDhcpByMac[r.mac] = (dhcpName: r.name, linkType: r.linkType);
        }
        if (r.ip.isNotEmpty) {
          _routerDhcpByIp[r.ip] = (dhcpName: r.name, linkType: r.linkType, mac: r.mac);
        }
      }
    } catch (_) {
    } finally {
      client.close(force: true);
    }
  }

  List<L2AttachedClient> _gatewayAttachedClients = const [];
  final bool allowLoopbackForTesting;
  final int maxConcurrentHosts;
  final int maxConcurrentSockets;
  final Future<bool> Function(String ip, int port, Duration timeout)? _tcpProbeOverride;
  late final _AsyncSemaphore _hostSemaphore = _AsyncSemaphore(maxConcurrentHosts);
  late final _AsyncSemaphore _socketSemaphore = _AsyncSemaphore(maxConcurrentSockets);

  BridgeHostEnricher({
    this.allowLoopbackForTesting = false,
    this.maxConcurrentHosts = defaultMaxConcurrentHosts,
    this.maxConcurrentSockets = defaultMaxConcurrentSockets,
    Future<bool> Function(String ip, int port, Duration timeout)? tcpProbeOverride,
  })  : assert(maxConcurrentHosts > 0),
        assert(maxConcurrentSockets > 0),
        _tcpProbeOverride = tcpProbeOverride;

  /// Enriches [hosts] concurrently using bounded host and TCP-socket worker pools so
  /// dense `/24` or `/22` networks never exhaust OS open-file limits (`EMFILE`).
  Future<Map<String, BridgeHostEnrichment>> enrichHostsBounded(
    List<ArpEntry> hosts,
    Map<String, String> allArpByIp, {
    String Function(String mac)? vendorLookup,
    void Function(ArpEntry host, BridgeHostEnrichment enrichment)? onHostEnriched,
    int? maxHosts,
  }) async {
    if (hosts.isEmpty) return const <String, BridgeHostEnrichment>{};
    if (maxHosts != null && maxHosts <= 0) {
      throw ArgumentError.value(maxHosts, 'maxHosts', 'Must be positive');
    }
    final pool = maxHosts != null ? _AsyncSemaphore(maxHosts) : _hostSemaphore;
    final results = <String, BridgeHostEnrichment>{};
    await Future.wait(hosts.map((e) => pool.run(() async {
          final vendor = vendorLookup != null ? vendorLookup(e.mac) : '';
          final enriched = await enrichHost(
            e.ip,
            e.mac,
            allArpByIp,
            vendor: vendor,
          );
          results[e.ip] = enriched;
          onHostEnriched?.call(e, enriched);
        })));
    return results;
  }

  /// The gateway's own Attached-Devices table from the last scrape.
  List<L2AttachedClient> get gatewayAttachedClients => _gatewayAttachedClients;

  /// Attached-Devices rows from the gateway that reside on an adjacent Guest `/24` subnet
  /// or carry a `Guest` link label (zero-privilege cross-subnet guest harvest).
  List<L2AttachedClient> gatewayGuestClientsFor(String primarySubnetIp) {
    final primaryPrefix = Ipv4.slash24Prefix(primarySubnetIp);
    return _gatewayAttachedClients.where((c) {
      final isGuestLink = c.linkType.toLowerCase().contains('guest');
      final hasDifferentSubnet = c.ip.isNotEmpty &&
          Ipv4.isRfc1918(c.ip) &&
          primaryPrefix.isNotEmpty &&
          Ipv4.slash24Prefix(c.ip) != primaryPrefix;
      return isGuestLink || hasDifferentSubnet;
    }).toList();
  }

  /// Parses an Attached-Devices table (`attach_dev = '...'`) served by any LAN device
  /// (gateway, extender, mesh node, AP). Supports the 4-field `ip;name;mac;linkType`
  /// and 3-field `name,mac,linkType` row formats separated by `<lf>`.
  static List<L2AttachedClient> parseAttachedDevicesTable(String body) {
    final match = RegExp(r"attach_dev\s*=\s*'([^']+)'").firstMatch(body);
    if (match == null) return const [];
    final out = <L2AttachedClient>[];
    for (final entry in match.group(1)!.split('<lf>')) {
      if (entry.contains(';')) {
        final parts = entry.split(';');
        if (parts.length < 4) continue;
        final ip = parts[0].trim();
        final mac = Ipv4.normalizeMac(parts[2].trim());
        if (mac.isEmpty && !Ipv4.isValid(ip)) continue;
        out.add(L2AttachedClient(
          ip: Ipv4.isValid(ip) ? ip : '',
          mac: mac,
          name: _cleanDhcpHostname(parts[1].trim()),
          linkType: _normalizeLinkType(parts[3].trim()),
        ));
      } else if (entry.contains(',')) {
        final parts = entry.split(',');
        if (parts.length < 3) continue;
        final mac = Ipv4.normalizeMac(parts[1].trim());
        if (mac.isEmpty) continue;
        out.add(L2AttachedClient(
          mac: mac,
          name: _cleanDhcpHostname(parts[0].trim()),
          linkType: _normalizeLinkType(parts[2].trim()),
        ));
      }
    }
    return out;
  }

  /// True when a host's own protocol responses (UPnP description, HTTP title/server,
  /// DHCP name) identify it as L2 infrastructure, or it serves an Attached-Devices table.
  static bool advertisesL2Infrastructure(BridgeHostEnrichment info) {
    if (info.l2AttachedClients.isNotEmpty) return true;
    final text = [info.upnpModelName, info.upnpFriendlyName, info.httpPageTitle, info.hostname]
        .join(' ')
        .toLowerCase();
    if (RegExp(r'access\s?point|extender|repeater|\bmesh\b').hasMatch(text)) return true;
    if (RegExp(r'\b(?:ex|re|wa|wn\d+rp)\d{3,4}\b').hasMatch(text)) return true;
    return false;
  }

  /// Normalizes a hostname into its alphabetic stem (stripping trailing `-2`, `_1`, etc.)
  /// so peer devices of the same hardware family on the LAN can be correlated.
  static String normalizeHostnameStem(String raw) {
    var s = raw.trim().toLowerCase();
    if (s.isEmpty) return '';
    s = s.replaceAll(RegExp(r'\.(local|lan|home)$'), '');
    s = s.replaceAll(RegExp(r'[-_]?\d+$'), '');
    if (s.length < 3 || s == 'unknown' || s == 'localhost') return '';
    return s;
  }

  /// True when the hostname, model, or hardware vendor identifies a payment card reader.
  static bool isCardReaderSignature({
    required String hostname,
    required String model,
    required String vendor,
  }) {
    final text = '$hostname $model $vendor'.toLowerCase();
    return RegExp(
      r'card[-_\s]?reader|pos[-_\s]?reader|zhong\s*ge|pax\s*tech|verifone|ingenico|sumup|zettle|miura|castles\s*tech',
    ).hasMatch(text);
  }

  /// Reconciles the complete Layer-2/Layer-7 LAN architecture across all discovered ARP hosts:
  /// 1. Resolves L2 proxy parents (Wi-Fi range extenders / repeaters / APs) and child counts.
  /// 2. Unmasks proxy-rewritten client OUIs (`02:0F:B5:...`) by correlating against direct
  ///    universal-MAC peers on the same LAN that share the same normalized hostname stem
  ///    (e.g. `card-reader-2` ↔ `Card-Reader`) or `(4th MAC byte + open TCP port signature)`.
  /// 3. Classifies hardwired POS / payment terminals (`TCP/4000 POS Data Bus` on RJ45 Ethernet
  ///    behind the extender) and wireless payment card readers (`POS Payment Card Reader`).
  /// 4. Overrides false router `Ethernet` (`Cabled`) link flags for LAA Wi-Fi extenders,
  ///    extender-bridged clients, and wireless card readers, and ensures downstream extender
  ///    clients never inherit the extender's `Virtual/Extender LAA` vendor label.
  static Map<String, ReconciledHostArchitecture> reconcileLanArchitecture({
    required List<ArpEntry> hosts,
    required Map<String, BridgeHostEnrichment> enrichments,
    required String gatewayIp,
    List<L2AttachedClient> gatewayClients = const [],
    required String Function(String mac) vendorLookup,
  }) {
    final arpTable = <String, String>{
      for (final h in hosts) h.ip: Ipv4.normalizeMac(h.mac),
    };
    final l2Parents = <String, List<L2AttachedClient>>{
      for (final e in enrichments.entries)
        if (e.key != gatewayIp && e.value.l2AttachedClients.isNotEmpty) e.key: e.value.l2AttachedClients,
    };
    final proxyParentByPrefix = <String, String>{};
    for (final h in hosts) {
      final m = Ipv4.normalizeMac(h.mac);
      if (m.isEmpty || !Ipv4.isLocallyAdministeredMac(m) || h.ip == gatewayIp) continue;
      final info = enrichments[h.ip];
      if (info != null && advertisesL2Infrastructure(info)) {
        proxyParentByPrefix.putIfAbsent(m.substring(0, 8), () => h.ip);
      }
    }

    final upstreams = <String, L2UpstreamResolution>{
      for (final h in hosts)
        h.ip: resolveL2Upstream(
          ip: h.ip,
          mac: h.mac,
          realHardwareMac: enrichments[h.ip]?.realHardwareMac ?? '',
          gatewayIp: gatewayIp,
          arpTable: arpTable,
          proxyParentByPrefix: proxyParentByPrefix,
          l2Parents: l2Parents,
          gatewayClients: gatewayClients,
        ),
    };

    // On an isolated Guest VLAN where the gateway uses a Virtual Guest LAA BSSID/MAC (0x02)
    // and AP Client Isolation is enforced, non-gateway hosts visible when connected to a single
    // local Wi-Fi Range Extender (*_EXT) are bridged through that extender.
    final gwMac = arpTable[gatewayIp] ?? '';
    final l2InfraHosts = <String>[
      for (final h in hosts)
        if (h.ip != gatewayIp &&
            enrichments[h.ip] != null &&
            advertisesL2Infrastructure(enrichments[h.ip]!))
          h.ip,
    ];
    if (gwMac.isNotEmpty &&
        Ipv4.isLocallyAdministeredMac(gwMac) &&
        l2InfraHosts.length == 1) {
      final extIp = l2InfraHosts.first;
      for (final h in hosts) {
        if (h.ip == gatewayIp || h.ip == extIp) continue;
        final cur = upstreams[h.ip];
        if (cur == null || cur.upstreamIp.isEmpty || cur.upstreamIp == gatewayIp) {
          upstreams[h.ip] = L2UpstreamResolution(
            extIp,
            'Bridged via Guest Extender @ $extIp',
          );
        }
      }
    }

    final childIpsByParent = <String, List<String>>{};
    for (final h in hosts) {
      final u = upstreams[h.ip];
      if (u != null && u.upstreamIp.isNotEmpty && u.upstreamIp != gatewayIp) {
        (childIpsByParent[u.upstreamIp] ??= <String>[]).add(h.ip);
      }
    }

    String parentShortLabel(String parentIp) {
      final pInfo = enrichments[parentIp];
      final lastOctet = parentIp.split('.').last;
      if (pInfo != null) {
        final candidate = pInfo.hostname.isNotEmpty
            ? pInfo.hostname
            : (pInfo.upnpModelName.isNotEmpty ? pInfo.upnpModelName : pInfo.upnpFriendlyName);
        if (candidate.isNotEmpty) {
          return '$candidate .$lastOctet';
        }
      }
      return '.$lastOctet';
    }

    final result = <String, ReconciledHostArchitecture>{};
    for (final h in hosts) {
      final mac = Ipv4.normalizeMac(h.mac);
      final base = enrichments[h.ip] ?? const BridgeHostEnrichment();
      final upstream = upstreams[h.ip] ?? const L2UpstreamResolution('', '');
      final childIps = childIpsByParent[h.ip] ?? const <String>[];
      final isL2Parent = childIps.isNotEmpty || advertisesL2Infrastructure(base);
      final isBridgedViaExtender =
          upstream.upstreamIp.isNotEmpty && upstream.upstreamIp != gatewayIp && !isL2Parent;

      String realMac = Ipv4.normalizeMac(base.realHardwareMac);
      String hostname = base.hostname;
      String linkType = base.linkType;
      String upnpFriendly = base.upnpFriendlyName;
      String upnpModel = base.upnpModelName;
      String extraNote = base.extraForensicNote;

      // Peer-correlation OUI unmasking ONLY for downstream proxy-masked clients behind
      // an L2 extender with a specific non-generic device stem match (never for generic
      // stems like camera/phone/pc or bare port collisions).
      if (realMac.isEmpty &&
          isBridgedViaExtender &&
          !isL2Parent &&
          isProxyGroupMac(mac, arpTable.values) &&
          mac.length == 17) {
        const genericStems = <String>{
          'host', 'pc', 'desktop', 'laptop', 'phone', 'iphone', 'android',
          'ipad', 'tablet', 'camera', 'cam', 'tv', 'printer', 'router', 'ap', 'node', 'device',
        };
        final stem = normalizeHostnameStem(hostname);
        if (stem.length >= 4 && !genericStems.contains(stem)) {
          for (final peer in hosts) {
            if (peer.ip == h.ip) continue;
            final peerMac = Ipv4.normalizeMac(peer.mac);
            if (peerMac.length != 17 || Ipv4.isLocallyAdministeredMac(peerMac)) continue;
            final peerInfo = enrichments[peer.ip];
            final peerStem = normalizeHostnameStem(peerInfo?.hostname ?? '');
            if (peerStem == stem) {
              realMac = '${peerMac.substring(0, 8)}:${mac.substring(9)}';
              break;
            }
          }
        }
      }

      final lookupMac = realMac.isNotEmpty ? realMac : mac;
      String vendor = vendorLookup(lookupMac);
      if ((vendor.isEmpty || vendor.contains('Virtual/Extender LAA')) &&
          base.upnpManufacturer.isNotEmpty) {
        vendor = base.upnpManufacturer;
      }

      // 0. Virtual Guest VLAN Gateway link metadata
      if (h.ip == gatewayIp && Ipv4.isLocallyAdministeredMac(mac)) {
        if (linkType.isEmpty) {
          linkType = '802.11 Guest AP Isolation';
        }
      }

      // 1. L2 Extender / AP Parent link & vendor reconciliation
      if (isL2Parent && h.ip != gatewayIp) {
        if ((Ipv4.isLocallyAdministeredMac(mac) || base.openPorts.contains(20002)) &&
            (linkType.isEmpty || linkType == 'Ethernet')) {
          linkType = 'Wi-Fi Extender Uplink';
        }
        if (vendor.contains('(Virtual/Extender LAA)') && realMac.isNotEmpty) {
          final realVendor = vendorLookup(realMac);
          if (realVendor.isNotEmpty) vendor = realVendor;
        }
      }

      // 2. Payment Card Reader link classification (direct or extender-bridged)
      final isCardReader = isCardReaderSignature(
        hostname: hostname,
        model: '$upnpFriendly $upnpModel',
        vendor: vendor,
      );
      if (isCardReader && !isL2Parent) {
        if (isBridgedViaExtender) {
          final pLabel = parentShortLabel(upstream.upstreamIp);
          linkType = 'Wi-Fi via $pLabel';
        } else if (linkType.isEmpty || linkType == 'Ethernet') {
          linkType = 'Wi-Fi';
        }
      }

      // 3. Hardwired POS / Payment Terminal link classification (TCP/4000)
      final hasEposPort = base.openPorts.contains(4000);
      if (hasEposPort && !isL2Parent && !isCardReader) {
        if (isBridgedViaExtender) {
          final pLabel = parentShortLabel(upstream.upstreamIp);
          linkType = 'RJ45 Ethernet via $pLabel';
        }
      }

      // 4. Hardwired x86 Appliance link classification
      if (!isL2Parent &&
          (vendor.toLowerCase().contains('pc partner') || lookupMac.startsWith('00:01:2E')) &&
          base.openPorts.isEmpty) {
        if (isBridgedViaExtender) {
          final pLabel = parentShortLabel(upstream.upstreamIp);
          linkType = 'RJ45 Ethernet via $pLabel';
        }
      }

      // 5. General downstream client behind an L2 Extender: never attribute the extender's LAA OUI as client vendor
      if (isBridgedViaExtender) {
        final pLabel = parentShortLabel(upstream.upstreamIp);
        if (vendor.contains('Virtual/Extender LAA')) {
          vendor = '';
        }
        if (!linkType.contains('via ')) {
          // Do not guess RJ45 Ethernet solely from <=20ms latency (modern Wi-Fi routinely achieves 2–15ms).
          linkType = 'Bridged via $pLabel';
        }
      }

      final reconciledEnrichment = BridgeHostEnrichment(
        hostname: hostname,
        linkType: linkType,
        realHardwareMac: realMac,
        l2AttachedClients: base.l2AttachedClients,
        openPorts: base.openPorts,
        latencyMs: base.latencyMs,
        httpPageTitle: base.httpPageTitle,
        httpServerHeader: base.httpServerHeader,
        upnpFriendlyName: upnpFriendly,
        upnpModelName: upnpModel,
        upnpManufacturer: base.upnpManufacturer,
        extraForensicNote: extraNote,
      );

      result[h.ip] = ReconciledHostArchitecture(
        enrichment: reconciledEnrichment,
        upstream: upstream,
        l2ClientCount: childIps.length,
        l2ChildIps: childIps,
        vendor: vendor,
      );
    }
    return result;
  }

  /// True when [mac] is a locally-administered L2 proxy MAC: LAA bit set AND at least one
  /// other ARP neighbour shares the same first 3 octets (a proxy group). Randomised phone
  /// MACs are LAA too but have unique prefixes, so they are not treated as proxied.
  static bool isProxyGroupMac(String mac, Iterable<String> allMacs) => Ipv4.isProxyGroupMac(mac, allMacs);

  /// Resolves the real L2 upstream of a host from the Desktop Bridge's own OS ARP table.
  ///
  /// Primary source — [arpTable] (IP → MAC from `arp -an` / `ip neigh` / `arp -a`):
  /// an L2 proxy (extender / repeater / bridge) answers ARP for its clients with a
  /// locally-administered MAC built from *its own* OUI with the LAA bit set, plus the
  /// client's IEEE lower 3 bytes. So the parent is the ARP neighbour whose universal MAC
  /// carries that same OUI once the LAA bit (0x02) is cleared. Pure IEEE bit math —
  /// no vendor prefixes are assumed.
  ///
  /// Secondary source — [l2Parents]: any device's Attached-Devices table, when one exists.
  /// Falls back to the gateway (direct link) when nothing claims the host.
  static L2UpstreamResolution resolveL2Upstream({
    required String ip,
    required String mac,
    required String realHardwareMac,
    required String gatewayIp,
    Map<String, String> arpTable = const {},
    Map<String, String> proxyParentByPrefix = const {},
    Map<String, List<L2AttachedClient>> l2Parents = const {},
    List<L2AttachedClient> gatewayClients = const [],
  }) {
    if (ip.isEmpty || ip == gatewayIp) return const L2UpstreamResolution('', '');
    final nMac = Ipv4.normalizeMac(mac);
    final nReal = Ipv4.normalizeMac(realHardwareMac);
    final isProxyMac = nMac.isNotEmpty && Ipv4.isLocallyAdministeredMac(nMac);
    final proxySuffix = isProxyMac ? nMac.substring(8) : '';

    // 1. OS ARP table: proxy MAC OUI (LAA bit cleared) == parent's universal OUI.
    // Guarded to proxy groups or verified L2 parents so direct randomized-MAC phones/laptops
    // are not falsely attached under unrelated LAN hosts whose OUI happens to collide.
    final inProxyGroup = isProxyMac &&
        (isProxyGroupMac(nMac, arpTable.values) || proxyParentByPrefix.containsKey(nMac.substring(0, 8)));
    if (isProxyMac) {
      final first = int.parse(nMac.substring(0, 2), radix: 16) & ~0x02;
      final parentOui = '${first.toRadixString(16).padLeft(2, '0').toUpperCase()}${nMac.substring(2, 8)}';
      final candidates = <String>[];
      for (final e in arpTable.entries) {
        if (e.key == ip) continue;
        final m = Ipv4.normalizeMac(e.value);
        if (m.isNotEmpty && !Ipv4.isLocallyAdministeredMac(m) && m.startsWith(parentOui)) {
          if (inProxyGroup || l2Parents.containsKey(e.key)) {
            candidates.add(e.key);
          }
        }
      }
      // Prefer a non-gateway proxy; the gateway only wins if it is the sole OUI match.
      final nonGw = candidates.where((c) => c != gatewayIp).toList();
      final pick = nonGw.length == 1 ? nonGw.first : (nonGw.isEmpty && candidates.length == 1 ? candidates.first : '');
      if (pick.isNotEmpty) {
        return L2UpstreamResolution(pick, 'Bridge ARP: proxy MAC $nMac → OUI $parentOui @ $pick');
      }
      // The proxy also rewrites its own MAC, so its universal MAC never reaches the ARP
      // table. The member of this proxy-MAC group that advertises itself as an AP /
      // extender / repeater is the parent of the rest of the group.
      final groupParent = proxyParentByPrefix[nMac.substring(0, 8)];
      if (groupParent != null && groupParent != ip) {
        return L2UpstreamResolution(groupParent, 'Bridge ARP: proxy-MAC group ${nMac.substring(0, 8)} @ $groupParent');
      }
    }

    // 2. Device Attached-Devices tables (supplementary, only when a device exposes one).
    bool listed(List<L2AttachedClient> table) {
      for (final c in table) {
        if (c.ip.isNotEmpty && c.ip == ip) return true;
        if (c.mac.isEmpty) continue;
        if (c.mac == nMac || (nReal.isNotEmpty && c.mac == nReal)) return true;
        if (isProxyMac && !Ipv4.isLocallyAdministeredMac(c.mac) && c.mac.endsWith(proxySuffix)) return true;
      }
      return false;
    }

    for (final p in l2Parents.entries) {
      if (p.key == ip) continue;
      if (listed(p.value)) {
        return L2UpstreamResolution(p.key, 'Attached-Devices table @ ${p.key}');
      }
    }
    if (gatewayIp.isEmpty) return const L2UpstreamResolution('', '');
    return L2UpstreamResolution(gatewayIp, 'Bridge ARP: direct L2 neighbour of gateway');
  }

  static String _cleanUpnpLabel(String raw) {
    final cleaned = BridgeProtocol.sanitizeText(raw, maxLength: 96).replaceAll(RegExp(r'\s+'), ' ').trim();
    if (cleaned.isEmpty || Ipv4.isValid(cleaned)) return '';
    final lower = cleaned.toLowerCase();
    if (lower == 'unknown' ||
        lower == '--' ||
        lower == 'n/a' ||
        lower == 'none' ||
        lower == 'default' ||
        lower == 'localhost' ||
        lower == 'ralinkaps' ||
        lower == 'ralink wireless access point' ||
        lower == 'wireless access point') {
      return '';
    }
    return cleaned;
  }

  static String _cleanDhcpHostname(String rawName) {
    final upper = rawName.trim().toUpperCase();
    if (upper.isEmpty || upper == 'UNKNOWN' || upper == '--') return '';
    return BridgeProtocol.sanitizeText(rawName.trim(), maxLength: 96);
  }

  static String _normalizeLinkType(String linkRaw) {
    final u = linkRaw.toUpperCase();
    if (u == 'ETH' || u == 'CABLED' || u == 'WIRED') return 'Ethernet';
    if (u.contains('5G')) return '5 GHz Wi-Fi';
    if (u.contains('2.4')) return '2.4 GHz Wi-Fi';
    if (u == 'WIRELESS' || u == 'WIFI' || u == 'WI-FI') return 'Wi-Fi';
    if (u == 'UNKNOWN' || u.isEmpty) return '';
    return BridgeProtocol.sanitizeText(linkRaw, maxLength: 32);
  }

  /// Configures `SO_LINGER={1,0}` on [sock] so `destroy()` sends an immediate TCP RST
  /// instead of leaving sockets in `TIME_WAIT` or wedging single-socket embedded appliances.
  static void _applyLingerZero(Socket sock) {
    try {
      final int soLingerOpt;
      final Uint8List lingerBytes;
      if (Platform.isWindows) {
        soLingerOpt = 0x0080;
        lingerBytes = Uint8List.fromList(const <int>[1, 0, 0, 0]);
      } else {
        soLingerOpt = (Platform.isMacOS || Platform.isIOS) ? 0x0080 : 13;
        final bd = ByteData(8)
          ..setInt32(0, 1, Endian.host)
          ..setInt32(4, 0, Endian.host);
        lingerBytes = bd.buffer.asUint8List();
      }
      sock.setRawOption(RawSocketOption(RawSocketOption.levelSocket, soLingerOpt, lingerBytes));
    } catch (_) {}
  }

  /// Actively probes a single LAN neighbour across safe TCP/HTTP/UPnP/ADB endpoints.
  Future<BridgeHostEnrichment> enrichHost(
    String ip,
    String mac,
    Map<String, String> allArpByIp, {
    String vendor = '',
  }) async {
    if (!Ipv4.isValid(ip) || (!allowLoopbackForTesting && Ipv4.isLoopback(ip))) {
      return const BridgeHostEnrichment();
    }
    final normMac = Ipv4.normalizeMac(mac);
    final openPorts = <int>[];
    double bestRtt = 0;
    final isProxyMac = normMac.isNotEmpty && isProxyGroupMac(normMac, allArpByIp.values);

    await Future.wait(safeProbePorts.map((port) async {
      if (quarantinedPrinterAndPosPorts.contains(port)) return;
      await _socketSemaphore.run(() async {
        final sw = Stopwatch()..start();
        try {
          if (_tcpProbeOverride != null) {
            final isOpen = await _tcpProbeOverride(ip, port, const Duration(milliseconds: 350));
            sw.stop();
            if (isOpen) {
              final rtt = sw.elapsedMicroseconds / 1000.0;
              if (bestRtt == 0 || rtt < bestRtt) bestRtt = rtt;
              openPorts.add(port);
            }
            return;
          }
          final sock = await Socket.connect(ip, port, timeout: const Duration(milliseconds: 350));
          _applyLingerZero(sock);
          sock.done.ignore();
          sw.stop();
          final rtt = sw.elapsedMicroseconds / 1000.0;
          if (bestRtt == 0 || rtt < bestRtt) bestRtt = rtt;
          openPorts.add(port);
          sock.destroy();
        } on SocketException catch (e) {
          sw.stop();
          final code = e.osError?.errorCode;
          final msg = (e.osError?.message ?? e.message).toLowerCase();
          if (code == 61 || code == 111 || code == 10061 || msg.contains('refused')) {
            final rtt = sw.elapsedMicroseconds / 1000.0;
            if (rtt > 0 && (bestRtt == 0 || rtt < bestRtt)) bestRtt = rtt;
          }
        } catch (_) {}
      });
    }));
    openPorts.sort();

    if (_tcpProbeOverride == null && bestRtt == 0) {
      final icmpRtt = await _measureIcmpRttMs(ip);
      if (icmpRtt > 0) bestRtt = icmpRtt;
    }

    String hostname = '';
    String linkType = '';
    final dhcpByMac = normMac.isNotEmpty ? _routerDhcpByMac[normMac] : null;
    final dhcpByIp = _routerDhcpByIp[ip];
    if (dhcpByMac != null) {
      hostname = dhcpByMac.dhcpName;
      linkType = dhcpByMac.linkType;
    } else if (dhcpByIp != null) {
      hostname = dhcpByIp.dhcpName;
      linkType = dhcpByIp.linkType;
    }

    if (_tcpProbeOverride == null && hostname.isEmpty) {
      try {
        final rev = await InternetAddress(ip).reverse().timeout(const Duration(milliseconds: 450));
        if (rev.host.isNotEmpty && rev.host != ip) {
          final cleaned = rev.host.replaceAll(RegExp(r'\.(local|lan|home)$', caseSensitive: false), '').trim();
          if (cleaned.toUpperCase() != 'UNKNOWN') {
            hostname = BridgeProtocol.sanitizeText(cleaned, maxLength: 96);
          }
        }
      } catch (_) {}
    }

    String title = '';
    String server = '';
    String upnpFriendly = '';
    String upnpModel = '';
    String upnpManufacturer = '';
    String realHardwareMac = '';
    String extraNote = '';
    List<L2AttachedClient> l2AttachedClients = const [];
    bool isSensitiveHw =
        isSensitivePrinterOrPosLabel(vendor) || isSensitivePrinterOrPosLabel(hostname);

    void recheckSensitiveFromMetadata() {
      if (isSensitiveHw) return;
      if (isSensitivePrinterOrPosLabel(title) ||
          isSensitivePrinterOrPosLabel(server) ||
          isSensitivePrinterOrPosLabel(upnpFriendly) ||
          isSensitivePrinterOrPosLabel(upnpModel) ||
          isSensitivePrinterOrPosLabel(upnpManufacturer)) {
        isSensitiveHw = true;
      }
    }

    // 1. Set-Top Box JSON system info (:9006/as/system/information)
    if (_tcpProbeOverride == null && !isSensitiveHw && openPorts.contains(9006)) {
      final body = await _httpGet(ip, 9006, '/as/system/information');
      if (body.isNotEmpty) {
        try {
          final json = jsonDecode(body);
          if (json is Map) {
            upnpFriendly = BridgeProtocol.sanitizeText(json['airplayID'] ?? json['btID'] ?? '', maxLength: 96);
            final hwModel = BridgeProtocol.sanitizeText(json['hardwareModel'], maxLength: 48);
            final hwName = BridgeProtocol.sanitizeText(json['hardwareName'], maxLength: 48);
            final meshEnabled = json['meshEnabled'] == true;
            final meshTag = meshEnabled ? ' • Mesh Active' : '';
            final paren = hwName.isNotEmpty
                ? '($hwName$meshTag)'
                : (meshEnabled ? '(Mesh Active)' : '');
            upnpModel = '$hwModel $paren'.trim();
            final mf = BridgeProtocol.sanitizeText(json['manufacturer'], maxLength: 64);
            if (mf.isNotEmpty && upnpManufacturer.isEmpty) upnpManufacturer = mf;
            final jsonMac = Ipv4.normalizeMac((json['MACAddress'] ?? '').toString());
            if (jsonMac.isNotEmpty && realHardwareMac.isEmpty) realHardwareMac = jsonMac;
            final serial = BridgeProtocol.sanitizeText(json['serialNumber'], maxLength: 48);
            final ver = BridgeProtocol.sanitizeText(json['versionNumber'], maxLength: 48);
            final devType = BridgeProtocol.sanitizeText(json['deviceType'], maxLength: 32);
            extraNote = [
              if (serial.isNotEmpty) 'Serial: $serial',
              if (ver.isNotEmpty) 'OS: $ver',
              if (meshEnabled) 'Mesh Node: Enabled${devType.isNotEmpty ? " ($devType)" : ""}',
            ].join(' • ');
          }
        } catch (_) {}
      }
    }

    // 2. Samsung Smart TV / Signage DLNA (:9197/dmr)
    if (_tcpProbeOverride == null && !isSensitiveHw && openPorts.contains(9197)) {
      final xml = await _httpGet(ip, 9197, '/dmr');
      if (xml.isNotEmpty) {
        final fn = _cleanUpnpLabel(_xmlTag(xml, 'friendlyName'));
        final mn = _cleanUpnpLabel(_xmlTag(xml, 'modelName'));
        final mf = _xmlTag(xml, 'manufacturer');
        if (fn.isNotEmpty) upnpFriendly = fn;
        if (mn.isNotEmpty) upnpModel = mn;
        if (mf.isNotEmpty) upnpManufacturer = mf;
        final udnMac = _extractMacFromText(xml);
        if (udnMac.isNotEmpty) realHardwareMac = udnMac;
      }
    }

    // 3. UPnP XML on :49152/description.xml or :5431/ (strictly skipped on sensitive hardware)
    if (_tcpProbeOverride == null && !isSensitiveHw) {
      for (final p in const <int>[49152, 5431]) {
        if (!openPorts.contains(p)) continue;
        final path = p == 49152 ? '/description.xml' : '/';
        final xml = await _httpGet(ip, p, path);
        if (xml.isNotEmpty) {
          final fn = _cleanUpnpLabel(_xmlTag(xml, 'friendlyName'));
          final mn = _cleanUpnpLabel(_xmlTag(xml, 'modelName'));
          final mf = _xmlTag(xml, 'manufacturer');
          if (fn.isNotEmpty && upnpFriendly.isEmpty) upnpFriendly = fn;
          if (mn.isNotEmpty && upnpModel.isEmpty) upnpModel = mn;
          if (mf.isNotEmpty && upnpManufacturer.isEmpty) upnpManufacturer = mf;
          final udnMac = _extractMacFromText(xml);
          if (udnMac.isNotEmpty && realHardwareMac.isEmpty) realHardwareMac = udnMac;
        }
      }
    }

    // 4. Port 80 HTTP metadata + /currentsetting.htm + /ip_info.htm embedded status page
    if (_tcpProbeOverride == null && !isSensitiveHw && openPorts.contains(80)) {
      final res = await _httpGetWithServer(
        ip,
        80,
        '/',
        allowHttp09Fallback: !isSensitiveHw,
      );
      if (res.server.isNotEmpty) server = res.server;
      if (res.body.isNotEmpty) {
        // Any device that serves its own Attached-Devices table is a real L2 parent.
        final ownTable = parseAttachedDevicesTable(res.body);
        if (ownTable.isNotEmpty) l2AttachedClients = ownTable;
        final t = _extractTitle(res.body);
        if (t.isNotEmpty) title = t;
        final metaDesc = RegExp(
          r'<META\s+content="([^"]{1,80})"\s+name=Description>',
          caseSensitive: false,
        ).firstMatch(res.body);
        if (metaDesc != null && upnpModel.isEmpty) {
          final cleanedMeta = _cleanUpnpLabel(metaDesc.group(1) ?? '');
          if (cleanedMeta.isNotEmpty) upnpModel = cleanedMeta;
        }
      }
      // Re-check Hardware Safe-Mode after GET / HTTP metadata before firing any secondary probes.
      recheckSensitiveFromMetadata();
      if (!isSensitiveHw &&
          (res.body.contains('login.html') ||
              res.body.contains('currentsetting.htm') ||
              isProxyMac)) {
        final csBody = await _httpGet(ip, 80, '/currentsetting.htm');
        if (csBody.isNotEmpty) {
          final mMatch = RegExp(r'Model=([^\r\n]+)', caseSensitive: false).firstMatch(csBody);
          final fwMatch = RegExp(r'Firmware=([^\r\n]+)', caseSensitive: false).firstMatch(csBody);
          if (mMatch != null) {
            final parsedModel = _cleanUpnpLabel(mMatch.group(1) ?? '');
            if (parsedModel.isNotEmpty) {
              upnpModel = parsedModel;
              if (hostname.isEmpty) hostname = parsedModel;
            }
          }
          if (fwMatch != null) {
            final fw = BridgeProtocol.sanitizeText(fwMatch.group(1)?.trim(), maxLength: 48);
            if (fw.isNotEmpty) {
              extraNote = extraNote.isEmpty ? 'Firmware: $fw' : '$extraNote • Firmware: $fw';
            }
          }
        }
      }
      if (!isSensitiveHw && (res.body.contains('ip_info.htm') || isProxyMac)) {
        final infoBody = await _httpGet(ip, 80, '/ip_info.htm');
        if (infoBody.isNotEmpty) {
          final macMatch = RegExp(
            r'MAC(?:\s+Address)?[\s:<>/tdTDbB="\x27-]*([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})',
            caseSensitive: false,
          ).firstMatch(infoBody);
          if (macMatch != null) {
            final m = Ipv4.normalizeMac(macMatch.group(1) ?? '');
            if (m.isNotEmpty && !Ipv4.isLocallyAdministeredMac(m)) {
              realHardwareMac = m;
            }
          }
        }
      }
    }

    // 5. Port 5555 Android Debug Bridge (ADB) CNXN probe
    if (_tcpProbeOverride == null && !isSensitiveHw && openPorts.contains(5555)) {
      final adbBanner = await _probeAdbBanner(ip);
      if (adbBanner.isNotEmpty) {
        if (upnpFriendly.isEmpty && !adbBanner.contains('AUTH Required')) {
          upnpFriendly = adbBanner;
        }
        extraNote = extraNote.isEmpty ? 'ADB TCP/5555: $adbBanner' : '$extraNote • ADB: $adbBanner';
      }
    }

    // 5b. Port 9295 Sony PlayStation Remote Play + UDP 987/9302 DDP discovery probe
    if (_tcpProbeOverride == null && !isSensitiveHw && openPorts.contains(9295)) {
      final ps = await _probePlayStationDdp(ip);
      if (ps.hostName.isNotEmpty && hostname.isEmpty) hostname = ps.hostName;
      if (ps.modelLabel.isNotEmpty && upnpModel.isEmpty) upnpModel = ps.modelLabel;
      if (ps.runningApp.isNotEmpty && upnpFriendly.isEmpty) {
        upnpFriendly = 'Running: ${ps.runningApp}';
      }
    }

    // 6. L2 proxy MAC (LAA proxy group) lower-3-byte `:XX:YY:ZZ` correlation to a universal MAC
    if (isProxyMac && realHardwareMac.isEmpty && normMac.length == 17) {
      final suffix = normMac.substring(8); // ":XX:YY:ZZ"
      for (final knownMac in <String>{..._routerDhcpByMac.keys, ...allArpByIp.values}) {
        final kNorm = Ipv4.normalizeMac(knownMac);
        if (kNorm.isNotEmpty &&
            kNorm != normMac &&
            !Ipv4.isLocallyAdministeredMac(kNorm) &&
            kNorm.endsWith(suffix)) {
          realHardwareMac = kNorm;
          break;
        }
      }
    }
    if (realHardwareMac.isNotEmpty) {
      final realDhcp = _routerDhcpByMac[realHardwareMac];
      if (realDhcp != null) {
        if (hostname.isEmpty && realDhcp.dhcpName.isNotEmpty) hostname = realDhcp.dhcpName;
        if (linkType.isEmpty && realDhcp.linkType.isNotEmpty) linkType = realDhcp.linkType;
      }
    }

    return BridgeHostEnrichment(
      hostname: hostname,
      linkType: linkType,
      realHardwareMac: realHardwareMac,
      l2AttachedClients: l2AttachedClients,
      openPorts: openPorts,
      latencyMs: double.parse(bestRtt.toStringAsFixed(2)),
      httpPageTitle: title,
      httpServerHeader: server,
      upnpFriendlyName: upnpFriendly,
      upnpModelName: upnpModel,
      upnpManufacturer: upnpManufacturer,
      extraForensicNote: BridgeProtocol.sanitizeText(extraNote, maxLength: 196),
    );
  }

  Future<double> _measureIcmpRttMs(String ip) async {
    if (!Ipv4.isValid(ip) || (!allowLoopbackForTesting && Ipv4.isLoopback(ip))) {
      return 0;
    }
    try {
      String? out;
      if (Platform.isMacOS) {
        out = await runTool('/sbin/ping', ['-c', '1', '-W', '800', ip], timeout: const Duration(milliseconds: 950));
      } else if (Platform.isLinux) {
        out = await runTool('ping', ['-c', '1', '-W', '1', ip], timeout: const Duration(milliseconds: 950));
      } else if (Platform.isWindows) {
        out = await runTool('ping', ['-n', '1', '-w', '800', ip], timeout: const Duration(milliseconds: 950));
      }
      if (out != null && out.isNotEmpty) {
        return parsePingRttMs(out);
      }
    } catch (_) {}
    return 0;
  }

  Future<({String hostName, String modelLabel, String runningApp})> _probePlayStationDdp(String ip) async {
    for (final udpPort in const <int>[987, 9302]) {
      RawDatagramSocket? sock;
      try {
        sock = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
        final req = ascii.encode('SRCH * HTTP/1.1\r\ndevice-discovery-protocol-version:00030010\r\n\r\n');
        sock.send(req, InternetAddress(ip), udpPort);
        final completer = Completer<String>();
        final sub = sock.listen(
          (ev) {
            if (ev == RawSocketEvent.read) {
              try {
                final dg = sock?.receive();
                if (dg != null && !completer.isCompleted) {
                  completer.complete(utf8.decode(dg.data, allowMalformed: true));
                }
              } catch (_) {}
            }
          },
          onError: (Object _) {
            if (!completer.isCompleted) completer.complete('');
          },
          cancelOnError: true,
        );
        final resp = await completer.future.timeout(const Duration(milliseconds: 450), onTimeout: () => '');
        await sub.cancel();
        if (resp.isNotEmpty) {
          String field(String key) {
            final m = RegExp('^$key:\\s*(.+)\$', multiLine: true, caseSensitive: false).firstMatch(resp);
            return m == null ? '' : BridgeProtocol.sanitizeText(m.group(1)?.trim(), maxLength: 64);
          }

          final hName = field('host-name');
          final hType = field('host-type');
          final app = field('running-app-name');
          return (hostName: hName, modelLabel: hType, runningApp: app);
        }
      } catch (_) {
      } finally {
        sock?.close();
      }
    }
    return (hostName: '', modelLabel: '', runningApp: '');
  }

  Future<String> _httpGet(String ip, int port, String path) async {
    final res = await _httpGetWithServer(ip, port, path);
    return res.body;
  }

  Future<({String body, String server})> _httpGetWithServer(
    String ip,
    int port,
    String path, {
    bool allowHttp09Fallback = true,
  }) async {
    if (!Ipv4.isValid(ip) ||
        (!allowLoopbackForTesting && Ipv4.isLoopback(ip)) ||
        quarantinedPrinterAndPosPorts.contains(port) ||
        port <= 0 ||
        port > 65535) {
      return (body: '', server: '');
    }
    return _socketSemaphore.run(() async {
      final client = HttpClient()..connectionTimeout = const Duration(milliseconds: 700);
      try {
        final req = await client.getUrl(Uri.parse('http://$ip:$port$path')).timeout(const Duration(milliseconds: 800));
        req.followRedirects = false;
        req.maxRedirects = 0;
        req.headers.set('User-Agent', 'LanKinetix-Bridge/3.0');
        final resp = await req.close().timeout(const Duration(milliseconds: 900));
        if (resp.statusCode >= 300 && resp.statusCode < 400) {
          await resp.drain<void>();
          return (body: '', server: '');
        }
        final srv = BridgeProtocol.sanitizeText(resp.headers.value('server'), maxLength: 96);
        final bytes = <int>[];
        final deadline = DateTime.now().add(const Duration(milliseconds: 1200));
        await for (final chunk in resp.timeout(const Duration(milliseconds: 900))) {
          final remaining = 16384 - bytes.length;
          if (remaining <= 0) break;
          if (chunk.length <= remaining) {
            bytes.addAll(chunk);
          } else {
            bytes.addAll(chunk.sublist(0, remaining));
            break;
          }
          if (DateTime.now().isAfter(deadline)) break;
        }
        return (body: utf8.decode(bytes, allowMalformed: true), server: srv);
      } on HttpException {
        if (!allowHttp09Fallback) return (body: '', server: '');
        // Fallback for embedded HTTP/0.9 status pages that omit HTTP status lines
        Socket? sock;
        try {
          sock = await Socket.connect(ip, port, timeout: const Duration(milliseconds: 600));
          _applyLingerZero(sock);
          sock.done.ignore();
          sock.add(ascii.encode('GET $path HTTP/1.0\r\nHost: $ip\r\nConnection: close\r\n\r\n'));
          final bytes = <int>[];
          final deadline = DateTime.now().add(const Duration(milliseconds: 1000));
          await for (final chunk in sock.timeout(const Duration(milliseconds: 800))) {
            final remaining = 16384 - bytes.length;
            if (remaining <= 0) break;
            if (chunk.length <= remaining) {
              bytes.addAll(chunk);
            } else {
              bytes.addAll(chunk.sublist(0, remaining));
              break;
            }
            if (DateTime.now().isAfter(deadline)) break;
          }
          return (body: utf8.decode(bytes, allowMalformed: true), server: 'HTTP/0.9 Embedded');
        } catch (_) {
          return (body: '', server: '');
        } finally {
          sock?.destroy();
        }
      } catch (_) {
        return (body: '', server: '');
      } finally {
        client.close(force: true);
      }
    });
  }

  /// Exposed for security & safe-mode regression tests.
  Future<({String body, String server})> probeHttpForTest(
    String ip,
    int port,
    String path, {
    bool allowHttp09Fallback = true,
  }) =>
      _httpGetWithServer(ip, port, path, allowHttp09Fallback: allowHttp09Fallback);

  Future<String> _probeAdbBanner(String ip) async {
    return _socketSemaphore.run(() async {
      Socket? sock;
      try {
        sock = await Socket.connect(ip, 5555, timeout: const Duration(milliseconds: 500));
        _applyLingerZero(sock);
        sock.done.ignore();
        final payload = ascii.encode('host::\x00');
        final msg = ByteData(24 + payload.length);
        msg.setUint32(0, 0x4e584e43, Endian.little); // CNXN
        msg.setUint32(4, 0x01000000, Endian.little);
        msg.setUint32(8, 4096, Endian.little);
        msg.setUint32(12, payload.length, Endian.little);
        var sum = 0;
        for (final b in payload) {
          sum = (sum + b) & 0xFFFFFFFF;
        }
        msg.setUint32(16, sum, Endian.little);
        msg.setUint32(20, 0x4e584e43 ^ 0xFFFFFFFF, Endian.little);
        for (int i = 0; i < payload.length; i++) {
          msg.setUint8(24 + i, payload[i]);
        }
        sock.add(msg.buffer.asUint8List());
        final data = await sock.first.timeout(const Duration(milliseconds: 600));
        if (data.length >= 4) {
          final cmd = String.fromCharCodes(data.sublist(0, 4));
          if (cmd == 'CNXN' && data.length > 24) {
            final banner = utf8.decode(data.sublist(24), allowMalformed: true).trim();
            final modelMatch = RegExp(r'ro\.product\.model=([^;\s\x00]+)').firstMatch(banner);
            if (modelMatch != null) {
              final model = BridgeProtocol.sanitizeText(modelMatch.group(1), maxLength: 48);
              if (model.isNotEmpty) {
                return model;
              }
            }
            return BridgeProtocol.sanitizeText(banner, maxLength: 96);
          }
          if (cmd == 'AUTH') {
            return 'ADB TCP/5555 (AUTH Required)';
          }
        }
      } catch (_) {
      } finally {
        sock?.destroy();
      }
      return '';
    });
  }

  static String _extractTitle(String html) {
    final m = RegExp(r'<title[^>]*>([\s\S]*?)</title>', caseSensitive: false).firstMatch(html);
    return m == null ? '' : BridgeProtocol.sanitizeText(m.group(1), maxLength: 96);
  }

  static String _xmlTag(String xml, String tag) {
    final m = RegExp('<(?:\\w+:)?$tag[^>]*>([^<]*)</(?:\\w+:)?$tag>', caseSensitive: false).firstMatch(xml);
    return m == null ? '' : BridgeProtocol.sanitizeText(m.group(1), maxLength: 96);
  }

  static String _extractMacFromText(String text) {
    final uuidMatch = RegExp(
      r'uuid:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-([0-9a-fA-F]{12})',
    ).firstMatch(text);
    if (uuidMatch != null) {
      final m = Ipv4.normalizeMac(uuidMatch.group(1) ?? '');
      if (m.isNotEmpty && !Ipv4.isLocallyAdministeredMac(m)) return m;
    }
    return '';
  }
}
