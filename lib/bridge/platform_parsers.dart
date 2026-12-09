/// LanKinetix Desktop Bridge: pure, side-effect-free parsers for OS tool output.
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
///
/// Every function in this file takes captured command output (a `String`) and
/// returns plain data. Nothing here shells out, touches the network or the file
/// system, so all of it is unit-tested against captured macOS, Linux and Windows
/// samples (see `test/bridge_platform_parsers_test.dart`).
///
/// Honesty rule: values that the OS does not report are returned as `null`/`''`.
/// Nothing is invented (no synthetic BSSIDs, no default RSSI, no guessed vendor).
library;

import 'dart:convert';
import 'dart:io';

import '../shared/bridge_protocol.dart';
import '../shared/ipv4.dart';

/// One neighbour (ARP / NDP-IPv4) table entry.
class ArpEntry {
  final String ip;
  final String mac; // normalised AA:BB:CC:DD:EE:FF
  final String interface;

  const ArpEntry({required this.ip, required this.mac, this.interface = ''});

  @override
  String toString() => 'ArpEntry($ip, $mac, $interface)';
}

/// Default-route information read from the OS routing table.
class GatewayInfo {
  final String ip;
  final String interface;
  const GatewayInfo({required this.ip, this.interface = ''});

  static const GatewayInfo none = GatewayInfo(ip: '');
  bool get isKnown => ip.isNotEmpty;
}

/// One observed Wi-Fi BSS (access point radio).
class WifiNetwork {
  final String ssid; // '' for hidden / redacted networks
  final String bssid; // '' when the OS redacts or does not report it
  final int? channel;
  final int? frequencyMhz;
  final String band; // '2.4 GHz' | '5 GHz' | '6 GHz' | ''
  final int? channelWidthMhz;
  final int? rssiDbm;
  final bool rssiEstimated; // true when derived from a 0-100 % quality value
  final int? noiseDbm;
  final String security;
  final bool isConnected;

  const WifiNetwork({
    required this.ssid,
    this.bssid = '',
    this.channel,
    this.frequencyMhz,
    this.band = '',
    this.channelWidthMhz,
    this.rssiDbm,
    this.rssiEstimated = false,
    this.noiseDbm,
    this.security = '',
    this.isConnected = false,
  });

  Map<String, dynamic> toJson() => {
        'ssid': ssid,
        'bssid': bssid,
        'channel': channel,
        'frequencyMhz': frequencyMhz,
        'band': band,
        if (channelWidthMhz != null) 'channelWidthMhz': channelWidthMhz,
        'rssiDbm': rssiDbm,
        'rssiEstimated': rssiEstimated,
        if (noiseDbm != null) 'noiseDbm': noiseDbm,
        'security': security,
        'isConnected': isConnected,
      };
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// True for neighbour entries that must never be reported as hosts:
/// invalid IPs, IPv4 multicast/broadcast, and group (multicast/broadcast) or all-zero MACs.
bool isReportableNeighbour(String ip, String mac) {
  final o = Ipv4.parse(ip);
  if (o == null) return false;
  if (o[0] >= 224) return false; // 224/4 multicast, 240/4 reserved, 255.255.255.255
  if (o[0] == 0) return false;
  final m = Ipv4.normalizeMac(mac);
  if (m.isEmpty || m == '00:00:00:00:00:00') return false;
  if (Ipv4.isMulticastMac(m)) return false; // includes FF:FF:FF:FF:FF:FF and 01:00:5E:*
  return true;
}

ArpEntry? _entry(String ip, String mac, String iface) {
  if (!isReportableNeighbour(ip, mac)) return null;
  return ArpEntry(ip: ip, mac: Ipv4.normalizeMac(mac), interface: BridgeProtocol.sanitizeText(iface, maxLength: 32));
}

List<ArpEntry> _dedupe(Iterable<ArpEntry> entries) {
  final byIp = <String, ArpEntry>{};
  for (final e in entries) {
    byIp.putIfAbsent(e.ip, () => e);
  }
  return byIp.values.toList();
}

// ---------------------------------------------------------------------------
// ARP / neighbour tables
// ---------------------------------------------------------------------------

/// macOS / BSD `arp -an` (or `arp -a`):
/// `? (192.168.1.5) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]`
/// Incomplete entries (`(incomplete)`) are skipped.
List<ArpEntry> parseMacosArp(String output) {
  final re = RegExp(r'^\S+\s+\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+(\S+)\s+on\s+(\S+)');
  final out = <ArpEntry>[];
  for (final raw in const LineSplitter().convert(output)) {
    final line = raw.trim();
    if (line.contains('(incomplete)')) continue;
    final m = re.firstMatch(line);
    if (m == null) continue;
    final e = _entry(m.group(1)!, m.group(2)!, m.group(3)!);
    if (e != null) out.add(e);
  }
  return _dedupe(out);
}

/// Linux `ip neigh show` / `ip -4 neigh show`:
/// `192.168.1.5 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE`
/// `192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:01 router STALE`
/// Entries without `lladdr` (INCOMPLETE/FAILED) and IPv6 lines are skipped.
List<ArpEntry> parseLinuxIpNeigh(String output) {
  final re = RegExp(r'^(\d{1,3}(?:\.\d{1,3}){3})\s+dev\s+(\S+)\s+lladdr\s+(\S+)');
  final out = <ArpEntry>[];
  for (final raw in const LineSplitter().convert(output)) {
    final line = raw.trim();
    if (line.endsWith('FAILED') || line.endsWith('INCOMPLETE')) continue;
    final m = re.firstMatch(line);
    if (m == null) continue;
    final e = _entry(m.group(1)!, m.group(3)!, m.group(2)!);
    if (e != null) out.add(e);
  }
  return _dedupe(out);
}

/// Linux `/proc/net/arp` fallback:
/// `IP address       HW type     Flags       HW address            Mask     Device`
/// `192.168.1.5      0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlan0`
/// Flags `0x0` means incomplete.
List<ArpEntry> parseProcNetArp(String output) {
  final out = <ArpEntry>[];
  for (final raw in const LineSplitter().convert(output)) {
    final cols = raw.trim().split(RegExp(r'\s+'));
    if (cols.length < 6 || !Ipv4.isValid(cols[0])) continue;
    if (cols[2] == '0x0') continue;
    final e = _entry(cols[0], cols[3], cols[5]);
    if (e != null) out.add(e);
  }
  return _dedupe(out);
}

/// Windows `arp -a`:
/// ```
/// Interface: 192.168.1.10 --- 0x5
///   Internet Address      Physical Address      Type
///   192.168.1.5           aa-bb-cc-dd-ee-ff     dynamic
/// ```
/// The interface is reported as the interface's IPv4 address (Windows prints no name).
List<ArpEntry> parseWindowsArp(String output) {
  final ifaceRe = RegExp(r'^\s*[^:\r\n]+:\s+(\d{1,3}(?:\.\d{1,3}){3})\s+---');
  final rowRe = RegExp(r'^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})\s+(\S+)');
  String iface = '';
  final out = <ArpEntry>[];
  for (final raw in const LineSplitter().convert(output)) {
    final im = ifaceRe.firstMatch(raw);
    if (im != null) {
      iface = im.group(1)!;
      continue;
    }
    final m = rowRe.firstMatch(raw);
    if (m == null) continue;
    final e = _entry(m.group(1)!, m.group(2)!, iface);
    if (e != null) out.add(e);
  }
  return _dedupe(out);
}

// ---------------------------------------------------------------------------
// Default gateway (routing table)
// ---------------------------------------------------------------------------

/// macOS `route -n get default`:
/// `    gateway: 192.168.1.1` / `  interface: en0`
GatewayInfo parseMacosRouteGetDefault(String output) {
  final gw = RegExp(r'^\s*gateway:\s*(\S+)', multiLine: true).firstMatch(output)?.group(1) ?? '';
  final iface = RegExp(r'^\s*interface:\s*(\S+)', multiLine: true).firstMatch(output)?.group(1) ?? '';
  if (!Ipv4.isValid(gw)) return GatewayInfo.none;
  return GatewayInfo(ip: gw, interface: BridgeProtocol.sanitizeText(iface, maxLength: 32));
}

/// Linux `ip route show default`:
/// `default via 192.168.1.1 dev wlan0 proto dhcp metric 600`
/// When several default routes exist the lowest metric wins.
GatewayInfo parseLinuxIpRouteDefault(String output) {
  final re = RegExp(r'^default\s+via\s+(\d{1,3}(?:\.\d{1,3}){3})(?:.*?\sdev\s+(\S+))?(?:.*?\smetric\s+(\d+))?');
  GatewayInfo best = GatewayInfo.none;
  int bestMetric = 1 << 30;
  for (final raw in const LineSplitter().convert(output)) {
    final m = re.firstMatch(raw.trim());
    if (m == null || !Ipv4.isValid(m.group(1)!)) continue;
    final metric = int.tryParse(m.group(3) ?? '') ?? 0;
    if (metric < bestMetric) {
      bestMetric = metric;
      best = GatewayInfo(ip: m.group(1)!, interface: BridgeProtocol.sanitizeText(m.group(2) ?? '', maxLength: 32));
    }
  }
  return best;
}

/// Linux `/proc/net/route` fallback. Destination `00000000` is the default route;
/// the gateway is little-endian hex (e.g. `0101A8C0` = 192.168.1.1).
GatewayInfo parseProcNetRoute(String output) {
  GatewayInfo best = GatewayInfo.none;
  int bestMetric = 1 << 30;
  for (final raw in const LineSplitter().convert(output)) {
    final cols = raw.trim().split(RegExp(r'\s+'));
    // Require both Destination == 00000000 and Mask == 00000000 so 0.0.0.0/1 VPN split-routes
    // (Mask 00000080) are never mistaken for the default gateway.
    if (cols.length < 8 || cols[1] != '00000000' || cols[7] != '00000000' || cols[2].length != 8) {
      continue;
    }
    final v = int.tryParse(cols[2], radix: 16);
    if (v == null || v == 0) continue;
    final ip = '${v & 0xFF}.${(v >> 8) & 0xFF}.${(v >> 16) & 0xFF}.${(v >> 24) & 0xFF}';
    final metric = int.tryParse(cols[6]) ?? 0;
    if (metric < bestMetric) {
      bestMetric = metric;
      best = GatewayInfo(ip: ip, interface: BridgeProtocol.sanitizeText(cols[0], maxLength: 32));
    }
  }
  return best;
}

/// Windows `route print -4 0.0.0.0`:
/// `          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.10     25`
/// The interface column is the local interface IPv4 address. Lowest metric wins;
/// `On-link` routes and `Persistent Routes:` entries are ignored.
GatewayInfo parseWindowsRoutePrint(String output) {
  final re = RegExp(r'^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+)');
  GatewayInfo best = GatewayInfo.none;
  int bestMetric = 1 << 30;
  for (final raw in const LineSplitter().convert(output)) {
    final lower = raw.trim().toLowerCase();
    if (lower.startsWith('persistent routes') ||
        lower.startsWith('ständige routen') ||
        lower.startsWith('itinéraires persistants') ||
        lower.startsWith('rutas persistentes') ||
        lower.startsWith('rotas persistentes') ||
        lower.startsWith('route permanenti')) {
      break;
    }
    final m = re.firstMatch(raw);
    if (m == null || !Ipv4.isValid(m.group(1)!)) continue;
    final metric = int.tryParse(m.group(3)!) ?? 0;
    if (metric < bestMetric) {
      bestMetric = metric;
      best = GatewayInfo(ip: m.group(1)!, interface: m.group(2)!);
    }
  }
  return best;
}

/// Parses ICMP ping RTT (ms) across macOS, Linux, and English/non-English Windows locales
/// (`time=`, `Zeit=`, `temps=`, `tiempo=`, `tempo=`, `czas=`, `tijd=`, `時間=`, etc.).
double parsePingRttMs(String output) {
  final localizedRe = RegExp(
    r'(?:time|zeit|temps|tiempo|tempo|czas|tijd|tid|aika|время|時間|时间|시간)\s*[=<]\s*([\d]+(?:[.,]\d+)?)\s*ms',
    caseSensitive: false,
  );
  final m = localizedRe.firstMatch(output);
  if (m != null) {
    return double.tryParse(m.group(1)!.replaceAll(',', '.')) ?? 0;
  }
  // Fallback for other localized Windows reply lines containing `=3ms` / `<1ms` alongside TTL.
  for (final line in const LineSplitter().convert(output)) {
    if (!line.toLowerCase().contains('ttl')) continue;
    final fm = RegExp(r'[=<]\s*([\d]+(?:[.,]\d+)?)\s*ms\b', caseSensitive: false).firstMatch(line);
    if (fm != null) {
      return double.tryParse(fm.group(1)!.replaceAll(',', '.')) ?? 0;
    }
  }
  return 0;
}

// ---------------------------------------------------------------------------
// Wi-Fi channel / frequency helpers (IEEE 802.11 channel plan)
// ---------------------------------------------------------------------------

/// Normalised band label from a hint such as `2GHz`, `2.4`, `5 GHz`, `6GHz`.
String normalizeBand(String hint) {
  final h = hint.toLowerCase().replaceAll(' ', '');
  if (h.startsWith('6')) return '6 GHz';
  if (h.startsWith('5')) return '5 GHz';
  if (h.startsWith('2')) return '2.4 GHz';
  return '';
}

/// Centre frequency (MHz) for [channel] in [band] (`2.4 GHz`/`5 GHz`/`6 GHz`, or '' to infer).
/// - 2.4 GHz: 2407 + 5*ch (ch 1..13), ch 14 = 2484
/// - 5 GHz:   5000 + 5*ch (ch 32..177)
/// - 6 GHz:   5950 + 5*ch (ch 1..233), ch 2 = 5935
/// When [band] is empty, channels 1..14 are assumed 2.4 GHz and 32..177 are 5 GHz
/// (6 GHz cannot be inferred from the channel number alone, so it requires a band hint).
int? channelToFrequencyMhz(int channel, {String band = ''}) {
  final b = band.isEmpty ? '' : normalizeBand(band);
  if (b == '6 GHz') {
    if (channel == 2) return 5935;
    if (channel >= 1 && channel <= 233) return 5950 + 5 * channel;
    return null;
  }
  if (b == '2.4 GHz' || (b.isEmpty && channel >= 1 && channel <= 14)) {
    if (channel == 14) return 2484;
    if (channel >= 1 && channel <= 13) return 2407 + 5 * channel;
    return null;
  }
  if (b == '5 GHz' || (b.isEmpty && channel >= 32 && channel <= 177)) {
    if (channel >= 32 && channel <= 177) return 5000 + 5 * channel;
    return null;
  }
  return null;
}

/// Band label for a centre frequency in MHz.
String bandForFrequency(int? mhz) {
  if (mhz == null) return '';
  if (mhz >= 2400 && mhz < 2500) return '2.4 GHz';
  if (mhz >= 5925 && mhz <= 7125) return '6 GHz';
  if (mhz >= 5150 && mhz < 5925) return '5 GHz';
  return '';
}

/// Converts a 0..100 % link-quality value (nmcli SIGNAL, netsh Signal) to an
/// approximate dBm (`quality/2 - 100`). Callers must flag the value as estimated.
int qualityPercentToDbm(int percent) => (percent.clamp(0, 100) ~/ 2) - 100;

// ---------------------------------------------------------------------------
// Wi-Fi scans
// ---------------------------------------------------------------------------

/// Splits one `nmcli -t` line on unescaped `:` and unescapes `\:` and `\\`.
List<String> splitNmcliTerse(String line) {
  final fields = <String>[];
  final sb = StringBuffer();
  for (int i = 0; i < line.length; i++) {
    final c = line[i];
    if (c == '\\' && i + 1 < line.length) {
      sb.write(line[i + 1]);
      i++;
    } else if (c == ':') {
      fields.add(sb.toString());
      sb.clear();
    } else {
      sb.write(c);
    }
  }
  fields.add(sb.toString());
  return fields;
}

/// Linux `nmcli -t -f IN-USE,SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY dev wifi list`:
/// `*:HomeNet:AA\:BB\:CC\:DD\:EE\:FF:36:5180 MHz:74:WPA2`
/// SIGNAL is a 0..100 quality value, so `rssiDbm` is estimated (`rssiEstimated: true`).
List<WifiNetwork> parseNmcliWifi(String output) {
  final out = <WifiNetwork>[];
  for (final raw in const LineSplitter().convert(output)) {
    if (raw.trim().isEmpty) continue;
    final f = splitNmcliTerse(raw);
    if (f.length < 7) continue;
    final freq = int.tryParse(f[4].replaceAll(RegExp(r'[^0-9]'), ''));
    final ch = int.tryParse(f[3].trim());
    final sig = int.tryParse(f[5].trim());
    final sec = f.sublist(6).join(':').trim();
    out.add(WifiNetwork(
      ssid: BridgeProtocol.sanitizeText(f[1], maxLength: 64),
      bssid: Ipv4.normalizeMac(f[2]),
      channel: ch,
      frequencyMhz: freq ?? (ch == null ? null : channelToFrequencyMhz(ch)),
      band: bandForFrequency(freq ?? (ch == null ? null : channelToFrequencyMhz(ch))),
      rssiDbm: sig == null ? null : qualityPercentToDbm(sig),
      rssiEstimated: sig != null,
      security: BridgeProtocol.sanitizeText(
        (sec.isEmpty || sec == '--') ? 'OPEN' : sec,
        maxLength: 48,
      ),
      isConnected: f[0].trim() == '*',
    ));
  }
  return out;
}

/// Linux `iw dev <iface> scan` BSS parser.
/// Fallback for minimal Linux / Raspberry Pi OS systems without NetworkManager (`nmcli`).
List<WifiNetwork> parseLinuxIwScan(String output) {
  final out = <WifiNetwork>[];
  final bssHeaderRe = RegExp(r'^BSS\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b(.*)$');
  String? bssid;
  String ssid = '';
  int? freq;
  int? channel;
  int? rssiDbm;
  int? widthMhz;
  String security = '';
  bool hasPrivacy = false;
  bool isConnected = false;
  bool inRsnSection = false;

  void flush() {
    if (bssid == null) return;
    final normB = Ipv4.normalizeMac(bssid!);
    if (normB.isNotEmpty) {
      final effCh = channel ?? (freq == null ? null : _frequencyToChannel(freq!));
      final effFreq = freq ?? (effCh == null ? null : channelToFrequencyMhz(effCh));
      final effSec = security.isNotEmpty ? security : (hasPrivacy ? 'WEP' : 'OPEN');
      out.add(WifiNetwork(
        ssid: BridgeProtocol.sanitizeText(ssid, maxLength: 64),
        bssid: normB,
        channel: effCh,
        frequencyMhz: effFreq,
        band: bandForFrequency(effFreq),
        channelWidthMhz: widthMhz,
        rssiDbm: rssiDbm,
        rssiEstimated: false,
        security: BridgeProtocol.sanitizeText(effSec, maxLength: 48),
        isConnected: isConnected,
      ));
    }
    bssid = null;
    ssid = '';
    freq = null;
    channel = null;
    rssiDbm = null;
    widthMhz = null;
    security = '';
    hasPrivacy = false;
    isConnected = false;
    inRsnSection = false;
  }

  for (final raw in const LineSplitter().convert(output)) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) continue;
    final bssMatch = bssHeaderRe.firstMatch(trimmed);
    if (bssMatch != null) {
      flush();
      bssid = bssMatch.group(1);
      final tail = (bssMatch.group(2) ?? '').toLowerCase();
      isConnected = tail.contains('associated');
      continue;
    }
    if (bssid == null) continue;
    if (!trimmed.startsWith('*')) {
      inRsnSection = false;
    }
    if (trimmed.startsWith('SSID:')) {
      ssid = trimmed.substring(5).trim();
    } else if (trimmed.startsWith('freq:')) {
      final fVal = double.tryParse(trimmed.substring(5).trim().split(' ').first);
      if (fVal != null) freq = fVal.round();
    } else if (trimmed.startsWith('signal:')) {
      final sVal = double.tryParse(trimmed.substring(7).trim().split(' ').first);
      if (sVal != null) rssiDbm = sVal.round();
    } else if (trimmed.startsWith('DS Parameter set: channel')) {
      channel = int.tryParse(trimmed.split('channel').last.trim());
    } else if (trimmed.startsWith('* primary channel:')) {
      channel ??= int.tryParse(trimmed.split(':').last.trim());
    } else if (trimmed.startsWith('* channel width:')) {
      final m = RegExp(r'(\d+)\s*MHz', caseSensitive: false).firstMatch(trimmed);
      if (m != null) widthMhz = int.tryParse(m.group(1)!);
    } else if (trimmed.startsWith('capability:') && trimmed.contains('Privacy')) {
      hasPrivacy = true;
    } else if (trimmed.startsWith('RSN:')) {
      inRsnSection = true;
      if (security.isEmpty) security = 'WPA2';
    } else if (trimmed.startsWith('WPA:')) {
      if (security.isEmpty) security = 'WPA';
    } else if (inRsnSection && trimmed.startsWith('* Authentication suites:')) {
      final suites = trimmed.substring('* Authentication suites:'.length);
      if (RegExp(r'\bSAE\b').hasMatch(suites)) {
        security = 'WPA3';
      } else if (RegExp(r'\bOWE\b').hasMatch(suites)) {
        security = 'OWE';
      }
    }
  }
  flush();
  return out;
}

int? _frequencyToChannel(int mhz) {
  if (mhz == 2484) return 14;
  if (mhz >= 2412 && mhz <= 2472) return (mhz - 2407) ~/ 5;
  if (mhz >= 5160 && mhz <= 5885) return (mhz - 5000) ~/ 5;
  if (mhz == 5935) return 2;
  if (mhz >= 5955 && mhz <= 7115) return (mhz - 5950) ~/ 5;
  return null;
}

/// Windows `netsh wlan show networks mode=bssid` (Multi-locale & English resilient).
/// Matches both English (`Authentication`, `Signal`, `Channel`, `Band`) and localized
/// Windows `netsh` output by inspecting value patterns (`%` for signal, `GHz` for band,
/// `WPA`/`Open`/`WEP` for auth, and integer channel numbers).
List<WifiNetwork> parseNetshWlanNetworks(String output) {
  final out = <WifiNetwork>[];
  String ssid = '';
  String auth = '';
  String? bssid;
  int? signal;
  int? channel;
  String band = '';

  void flush() {
    if (bssid == null) return;
    final freq = channel == null ? null : channelToFrequencyMhz(channel!, band: band);
    out.add(WifiNetwork(
      ssid: ssid,
      bssid: Ipv4.normalizeMac(bssid!),
      channel: channel,
      frequencyMhz: freq,
      band: band.isNotEmpty ? normalizeBand(band) : bandForFrequency(freq),
      rssiDbm: signal == null ? null : qualityPercentToDbm(signal!),
      rssiEstimated: signal != null,
      security: auth,
    ));
    bssid = null;
    signal = null;
    channel = null;
    band = '';
  }

  final kv = RegExp(r'^\s*([^:]+?)\s*:\s?(.*)$');
  final macValRe = RegExp(r'^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$');
  final pctValRe = RegExp(r'^(\d{1,3})\s*%$');
  final intValRe = RegExp(r'^(\d{1,3})$');
  for (final raw in const LineSplitter().convert(output)) {
    final m = kv.firstMatch(raw);
    if (m == null) continue;
    final key = m.group(1)!.trim();
    final keyLower = key.toLowerCase();
    final value = m.group(2)!.trim();
    if (RegExp(r'^SSID\s+\d+$', caseSensitive: false).hasMatch(key)) {
      flush();
      ssid = BridgeProtocol.sanitizeText(value, maxLength: 64);
      auth = '';
    } else if (RegExp(r'^BSSID\s+\d+$', caseSensitive: false).hasMatch(key) ||
        macValRe.hasMatch(value)) {
      flush();
      bssid = value;
    } else if (key == 'Authentication' ||
        keyLower.contains('authent') ||
        keyLower.contains('autent') ||
        (auth.isEmpty &&
            bssid == null &&
            RegExp(r'\b(WPA[23]?|Open|Offen|Ouvert|Abierta|Aperta|Aberta|WEP|OWE|802\.1x)\b', caseSensitive: false)
                .hasMatch(value))) {
      final cleanedAuth = BridgeProtocol.sanitizeText(value, maxLength: 48);
      final authLow = cleanedAuth.toLowerCase();
      auth = (authLow == 'open' ||
              authLow == 'offen' ||
              authLow == 'ouvert' ||
              authLow == 'abierta' ||
              authLow == 'aperta' ||
              authLow == 'aberta')
          ? 'OPEN'
          : cleanedAuth;
    } else if (key == 'Signal' ||
        keyLower.contains('signal') ||
        keyLower.contains('se\u00f1al') ||
        keyLower.contains('segnale') ||
        (bssid != null && pctValRe.hasMatch(value))) {
      signal = int.tryParse(value.replaceAll('%', '').trim());
    } else if (key == 'Channel' ||
        keyLower.contains('kanal') ||
        keyLower.contains('canal') ||
        keyLower.contains('canale') ||
        (bssid != null &&
            channel == null &&
            intValRe.hasMatch(value) &&
            !keyLower.contains('station') &&
            !keyLower.contains('util') &&
            !keyLower.contains('count') &&
            !keyLower.contains('capacity') &&
            !keyLower.contains('admission'))) {
      final parsedCh = int.tryParse(value);
      if (parsedCh != null && parsedCh >= 1 && parsedCh <= 233) {
        channel = parsedCh;
      }
    } else if (key == 'Band' ||
        keyLower.contains('band') ||
        (bssid != null && value.toLowerCase().contains('ghz'))) {
      band = value;
    }
  }
  flush();
  return out;
}

/// Applies the active connection from `netsh wlan show interfaces` onto parsed
/// `netsh wlan show networks mode=bssid` rows so the active BSSID/SSID carries `isConnected: true`.
List<WifiNetwork> markConnectedNetshNetworks(List<WifiNetwork> networks, String interfaceOutput) {
  final active = parseWindowsNetshInterface(interfaceOutput);
  if (!active.connected || networks.isEmpty) return networks;
  final activeBssid = Ipv4.normalizeMac(active.bssid);
  final hasBssidMatch =
      activeBssid.isNotEmpty && networks.any((n) => Ipv4.normalizeMac(n.bssid) == activeBssid);

  bool markedFallbackSsid = false;
  return <WifiNetwork>[
    for (final n in networks)
      () {
        final normBssid = Ipv4.normalizeMac(n.bssid);
        bool connected = false;
        if (hasBssidMatch) {
          connected = normBssid == activeBssid;
        } else if (!markedFallbackSsid &&
            active.ssid.isNotEmpty &&
            n.ssid == active.ssid &&
            (active.channel <= 0 || n.channel == null || n.channel == active.channel)) {
          connected = true;
          markedFallbackSsid = true;
        }
        if (connected == n.isConnected) return n;
        return WifiNetwork(
          ssid: n.ssid,
          bssid: n.bssid,
          channel: n.channel,
          frequencyMhz: n.frequencyMhz,
          band: n.band,
          channelWidthMhz: n.channelWidthMhz,
          rssiDbm: n.rssiDbm,
          noiseDbm: n.noiseDbm,
          rssiEstimated: n.rssiEstimated,
          security: n.security,
          isConnected: connected,
        );
      }(),
  ];
}

/// Parses `netsh wlan show interfaces` on Windows (English and localized) to extract
/// the currently connected SSID, BSSID, channel, link speed (Mbps), and signal RSSI (dBm).
({
  String ssid,
  String bssid,
  int rssiDbm,
  int linkSpeedMbps,
  int frequencyMhz,
  int channel,
  bool connected,
}) parseWindowsNetshInterface(String output) {
  String ssid = '';
  String bssid = '';
  int? signalPct;
  int? rssiDirect;
  int linkSpeed = 0;
  int channel = 0;
  String band = '';

  final kv = RegExp(r'^\s*([^:]+?)\s*:\s?(.*)$');
  final macValRe = RegExp(r'^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$');
  final pctValRe = RegExp(r'^(\d{1,3})\s*%$');
  final dbmValRe = RegExp(r'^(-?\d{2,3})\s*dBm$', caseSensitive: false);
  bool inAdapterBlock = false;

  for (final raw in const LineSplitter().convert(output)) {
    final m = kv.firstMatch(raw);
    if (m == null) continue;
    final key = m.group(1)!.trim();
    final keyLower = key.toLowerCase();
    final value = m.group(2)!.trim();
    if (value.isEmpty) continue;

    // Multi-adapter Windows hosts list each adapter starting with Name/Nom/Nombre/Nome.
    // Stop once we already captured a connected Wi-Fi adapter so a second idle adapter
    // cannot overwrite its telemetry.
    if (keyLower == 'name' || keyLower == 'nom' || keyLower == 'nombre' || keyLower == 'nome') {
      if (inAdapterBlock && (ssid.isNotEmpty || bssid.isNotEmpty)) {
        break;
      }
      inAdapterBlock = true;
      continue;
    }

    if (key.toUpperCase() == 'SSID') {
      ssid = BridgeProtocol.sanitizeText(value, maxLength: 64);
    } else if (key.toUpperCase().contains('BSSID') && macValRe.hasMatch(value)) {
      bssid = Ipv4.normalizeMac(value);
    } else if (keyLower == 'rssi' || dbmValRe.hasMatch(value)) {
      final dm = dbmValRe.firstMatch(value);
      rssiDirect = int.tryParse(dm != null ? dm.group(1)! : value);
    } else if (keyLower.contains('signal') ||
        keyLower.contains('se\u00f1al') ||
        keyLower.contains('segnale') ||
        pctValRe.hasMatch(value)) {
      signalPct = int.tryParse(value.replaceAll('%', '').trim());
    } else if (keyLower == 'channel' ||
        keyLower.contains('kanal') ||
        keyLower.contains('canal') ||
        keyLower.contains('canale')) {
      channel = int.tryParse(value) ?? channel;
    } else if (keyLower.contains('band') && value.toLowerCase().contains('ghz')) {
      band = value;
    } else if (keyLower.contains('receive rate') ||
        keyLower.contains('transmit rate') ||
        keyLower.contains('empfangsrate') ||
        keyLower.contains('\u00fcbertragungsrate') ||
        keyLower.contains('vitesse') ||
        keyLower.contains('velocidad') ||
        keyLower.contains('velocit\u00e0') ||
        keyLower.contains('velocita') ||
        keyLower.contains('taxa')) {
      // Handle both dot-decimal ("866.7") and European comma-decimal ("866,7").
      final numMatch = RegExp(r'([0-9]+(?:[.,][0-9]+)?)').firstMatch(value);
      final rate = numMatch == null
          ? null
          : double.tryParse(numMatch.group(1)!.replaceAll(',', '.'));
      if (rate != null && rate > 0 && linkSpeed == 0) {
        linkSpeed = rate.round();
      }
    }
  }

  final rssi = (rssiDirect != null && rssiDirect < 0 && rssiDirect >= -127)
      ? rssiDirect
      : (signalPct != null ? qualityPercentToDbm(signalPct) : 0);
  final freq = channel > 0 ? (channelToFrequencyMhz(channel, band: band) ?? 0) : 0;
  return (
    ssid: ssid,
    bssid: bssid,
    rssiDbm: rssi,
    linkSpeedMbps: linkSpeed,
    frequencyMhz: freq,
    channel: channel,
    connected: ssid.isNotEmpty || bssid.isNotEmpty || rssi < 0,
  );
}

/// Parses Linux `iw dev <iface> link` output for live 1 Hz Walk-Test RSSI, SSID, BSSID,
/// frequency (MHz), and TX/RX bitrate (Mbps).
({
  String ssid,
  String bssid,
  int rssiDbm,
  int linkSpeedMbps,
  int frequencyMhz,
  bool connected,
}) parseLinuxIwLink(String output) {
  if (output.toLowerCase().contains('not connected')) {
    return (ssid: '', bssid: '', rssiDbm: 0, linkSpeedMbps: 0, frequencyMhz: 0, connected: false);
  }
  String ssid = '';
  String bssid = '';
  int rssiDbm = 0;
  int linkSpeed = 0;
  int freqMhz = 0;

  final bssidRe = RegExp(r'Connected to\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})', caseSensitive: false);
  for (final raw in const LineSplitter().convert(output)) {
    final line = raw.trim();
    final bm = bssidRe.firstMatch(line);
    if (bm != null) {
      bssid = Ipv4.normalizeMac(bm.group(1)!);
      continue;
    }
    if (line.startsWith('SSID:')) {
      ssid = BridgeProtocol.sanitizeText(line.substring(5).trim(), maxLength: 64);
    } else if (line.startsWith('freq:')) {
      final f = double.tryParse(line.substring(5).trim().split(' ').first);
      if (f != null) freqMhz = f.round();
    } else if (line.startsWith('signal:')) {
      final s = double.tryParse(line.substring(7).trim().split(' ').first);
      if (s != null) rssiDbm = s.round();
    } else if (line.startsWith('rx bitrate:') || line.startsWith('tx bitrate:')) {
      final m = RegExp(r'([0-9]+(?:\.[0-9]+)?)\s*MBit/s', caseSensitive: false).firstMatch(line);
      if (m != null) {
        final rate = double.tryParse(m.group(1)!);
        if (rate != null && rate > 0) linkSpeed = rate.round();
      }
    }
  }
  return (
    ssid: ssid,
    bssid: bssid,
    rssiDbm: rssiDbm,
    linkSpeedMbps: linkSpeed,
    frequencyMhz: freqMhz,
    connected: bssid.isNotEmpty || ssid.isNotEmpty || rssiDbm < 0,
  );
}

/// Legacy macOS `airport -s` (removed in macOS 14.4+; feature-detected by the caller):
/// - Classic: `HomeNet aa:bb:cc:dd:ee:ff -52  36,+1   Y  GB WPA2(PSK/AES/AES)`
/// - macOS 13 redacted BSSID: `SKYGMBLB  -18 36 Y -- RSN(PSK/AES/AES)` / `Tapo_Cam  -79 6 Y -- NONE`
List<WifiNetwork> parseAirportScan(String output) {
  final reWithBssid = RegExp(
    r'^\s*(.*?)\s+([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})\s+(-\d+)\s+(\d+)(?:,(\S+))?\s+([YN]|--)\s+(\S+)\s+(.*)$',
  );
  final reWithoutBssid = RegExp(
    r'^\s*(.*?)\s+(-\d+)\s+(\d+)(?:,(\S+))?\s+([YN]|--)\s+(\S+)\s+(.*)$',
  );
  final out = <WifiNetwork>[];
  for (final raw in const LineSplitter().convert(output)) {
    String? rawSsid;
    String rawBssid = '';
    String? rawRssi;
    String? rawCh;
    String? rawSec;
    final mWith = reWithBssid.firstMatch(raw);
    if (mWith != null) {
      rawSsid = mWith.group(1);
      rawBssid = mWith.group(2)!;
      rawRssi = mWith.group(3);
      rawCh = mWith.group(4);
      rawSec = mWith.group(8);
    } else {
      final mNo = reWithoutBssid.firstMatch(raw);
      if (mNo == null) continue;
      rawSsid = mNo.group(1);
      rawRssi = mNo.group(2);
      rawCh = mNo.group(3);
      rawSec = mNo.group(7);
    }
    final ch = int.tryParse(rawCh ?? '');
    if (ch == null) continue;
    final freq = channelToFrequencyMhz(ch);
    final secClean = BridgeProtocol.sanitizeText(rawSec, maxLength: 48);
    final secUpper = secClean.toUpperCase();
    final secNorm = (secUpper.isEmpty || secUpper == 'NONE') ? 'OPEN' : secClean;
    out.add(WifiNetwork(
      ssid: BridgeProtocol.sanitizeText(rawSsid, maxLength: 64),
      bssid: rawBssid.isEmpty ? '' : Ipv4.normalizeMac(rawBssid),
      channel: ch,
      frequencyMhz: freq,
      band: bandForFrequency(freq),
      rssiDbm: int.tryParse(rawRssi ?? ''),
      security: secNorm,
    ));
  }
  return out;
}

/// Returns true when `system_profiler SPAirPortDataType -json` reports at least one
/// active Wi-Fi interface (false on headless/Ethernet-only Macs, Wi-Fi powered off, or sandboxed runs).
bool systemProfilerHasWifiInterface(String jsonText) {
  Object? root;
  try {
    root = jsonDecode(jsonText);
  } catch (_) {
    return false;
  }
  if (root is! Map) return false;
  final sp = root['SPAirPortDataType'];
  if (sp is! List) return false;
  for (final block in sp) {
    if (block is! Map) continue;
    final ifaces = block['spairport_airport_interfaces'];
    if (ifaces is! List || ifaces.isEmpty) continue;
    for (final iface in ifaces) {
      if (iface is! Map) continue;
      final status = (iface['spairport_status_information'] ?? '').toString().toLowerCase();
      if (status != 'spairport_status_off') {
        return true;
      }
    }
  }
  return false;
}

/// macOS `system_profiler SPAirPortDataType -json`.
///
/// Channel strings look like `36 (5GHz, 80MHz)`, `6 (2GHz, 20MHz)` or `37 (6GHz, 160MHz)`.
/// macOS does not expose BSSIDs here (and may redact SSIDs without Location permission),
/// so `bssid` is '' unless a `spairport_network_bssid` field is present.
List<WifiNetwork> parseSystemProfilerWifi(String jsonText) {
  final out = <WifiNetwork>[];
  Object? root;
  try {
    root = jsonDecode(jsonText);
  } catch (_) {
    return out;
  }
  if (root is! Map) return out;
  final sp = root['SPAirPortDataType'];
  if (sp is! List) return out;

  WifiNetwork? parseNet(Map net, bool connected) {
    final ssid = BridgeProtocol.sanitizeText(net['_name'], maxLength: 64);
    final chStr = (net['spairport_network_channel'] ?? '').toString();
    final ch = int.tryParse(RegExp(r'^\s*(\d+)').firstMatch(chStr)?.group(1) ?? '');
    final bandHint = RegExp(r'(\d(?:\.\d)?)\s*GHz', caseSensitive: false).firstMatch(chStr)?.group(1) ?? '';
    final band = normalizeBand(bandHint);
    final width = int.tryParse(RegExp(r'(\d+)\s*MHz', caseSensitive: false).firstMatch(chStr)?.group(1) ?? '');
    final sn = (net['spairport_signal_noise'] ?? '').toString();
    final dbm = RegExp(r'(-?\d+)\s*dBm')
        .allMatches(sn)
        .map((m) => int.tryParse(m.group(1)!))
        .whereType<int>()
        .toList();
    final secRaw = (net['spairport_security_mode'] ?? '').toString();
    final secStripped = secRaw.replaceAll('spairport_security_mode_', '').replaceAll('_', ' ').toUpperCase().trim();
    final sec = (secStripped.isEmpty || secStripped == 'NONE') ? 'OPEN' : secStripped;
    final freq = ch == null ? null : channelToFrequencyMhz(ch, band: band);
    if (ssid.isEmpty && ch == null) return null;
    return WifiNetwork(
      ssid: ssid,
      bssid: Ipv4.normalizeMac((net['spairport_network_bssid'] ?? '').toString()),
      channel: ch,
      frequencyMhz: freq,
      band: band.isNotEmpty ? band : bandForFrequency(freq),
      channelWidthMhz: width,
      rssiDbm: dbm.isNotEmpty && dbm[0] != 0 ? dbm[0] : null,
      noiseDbm: dbm.length > 1 && dbm[1] != 0 ? dbm[1] : null,
      security: BridgeProtocol.sanitizeText(sec, maxLength: 48),
      isConnected: connected,
    );
  }

  for (final block in sp) {
    if (block is! Map) continue;
    final ifaces = block['spairport_airport_interfaces'];
    if (ifaces is! List) continue;
    for (final iface in ifaces) {
      if (iface is! Map) continue;
      final connectedKeys = <String>{};
      final current = iface['spairport_current_network_information'];
      if (current is Map) {
        final n = parseNet(current, true);
        if (n != null) {
          out.add(n);
          connectedKeys.add('${n.ssid}|${n.channel ?? ''}|${n.band}|${n.bssid}');
        }
      }
      final others = iface['spairport_airport_other_local_wireless_networks'];
      if (others is List) {
        for (final o in others) {
          if (o is! Map) continue;
          final n = parseNet(o, false);
          if (n == null) continue;
          final exactKey = '${n.ssid}|${n.channel ?? ''}|${n.band}|${n.bssid}';
          final isDuplicateConnected = connectedKeys.contains(exactKey) ||
              (n.bssid.isEmpty &&
                  out.any((existing) =>
                      existing.isConnected &&
                      existing.ssid == n.ssid &&
                      existing.channel == n.channel &&
                      existing.band == n.band));
          if (!isDuplicateConnected) {
            out.add(n);
          }
        }
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// 802.11 Airspace Client Station (STA) header parser (`tcpdump -I -n -e -tt`)
// ---------------------------------------------------------------------------

/// One wireless client station (STA) observed in cleartext 802.11 Layer-2 MAC headers.
class AirspaceClientStation {
  final String staMac;          // Normalised AA:BB:CC:DD:EE:FF
  final String associatedBssid; // AP BSSID this client is communicating with, or '' if probe-only
  final int? rssiDbm;           // Measured client Radiotap signal strength (null when only From-DS was seen)
  final int? frequencyMhz;      // Channel frequency in MHz (e.g. 2412, 5180)
  final String band;            // '2.4 GHz' | '5 GHz' | '6 GHz' | ''
  final String lastFrameType;   // 'QoS Data' | 'Data' | 'Null (Power-Save)' | 'Probe Request' | 'EAPOL / Auth'
  final String probedSsid;      // Non-empty when observed in a directed Probe Request
  final int frameCount;
  final String vendor;

  const AirspaceClientStation({
    required this.staMac,
    this.associatedBssid = '',
    this.rssiDbm,
    this.frequencyMhz,
    this.band = '',
    this.lastFrameType = '',
    this.probedSsid = '',
    this.frameCount = 1,
    this.vendor = '',
  });

  bool get isLocallyAdministered => Ipv4.isLocallyAdministeredMac(staMac);
  String get stationMac => staMac;
  String get frameType => lastFrameType;

  Map<String, dynamic> toJson() => {
        'staMac': staMac,
        'stationMac': staMac,
        'associatedBssid': associatedBssid,
        if (rssiDbm != null) 'rssiDbm': rssiDbm,
        if (frequencyMhz != null) 'frequencyMhz': frequencyMhz,
        if (band.isNotEmpty) 'band': band,
        if (lastFrameType.isNotEmpty) 'lastFrameType': lastFrameType,
        if (probedSsid.isNotEmpty) 'probedSsid': probedSsid,
        'frameCount': frameCount,
        if (vendor.isNotEmpty) 'vendor': vendor,
        'isLocallyAdministered': isLocallyAdministered,
      };

  static int? _safeInt(Object? raw) {
    if (raw is int) return raw;
    if (raw is num && raw.isFinite) return raw.toInt();
    if (raw is String) return int.tryParse(raw.trim());
    return null;
  }

  static AirspaceClientStation? fromJson(Map<dynamic, dynamic> json) {
    final sta = Ipv4.normalizeMac((json['staMac'] ?? json['stationMac'] ?? '').toString());
    if (sta.isEmpty || Ipv4.isMulticastMac(sta) || sta == '00:00:00:00:00:00') return null;
    final bssidRaw = (json['associatedBssid'] ?? '').toString();
    final bssid = bssidRaw.isEmpty ? '' : Ipv4.normalizeMac(bssidRaw);
    final rssi = _safeInt(json['rssiDbm']);
    final freq = _safeInt(json['frequencyMhz']);
    final bandRaw = (json['band'] ?? '').toString().trim();
    return AirspaceClientStation(
      staMac: sta,
      associatedBssid: bssid,
      rssiDbm: (rssi != null && rssi < 0 && rssi >= -127) ? rssi : null,
      frequencyMhz: (freq != null && freq > 0) ? freq : null,
      band: bandRaw.isNotEmpty ? bandRaw : bandForFrequency(freq),
      lastFrameType: BridgeProtocol.sanitizeText(json['lastFrameType'], maxLength: 48),
      probedSsid: BridgeProtocol.sanitizeText(json['probedSsid'], maxLength: 64),
      frameCount: (_safeInt(json['frameCount']) ?? 1).clamp(1, 1000000),
      vendor: BridgeProtocol.sanitizeText(json['vendor'], maxLength: 96),
    );
  }
}

/// Pure parser for `tcpdump -I -n -e -tt` 802.11 monitor-mode lines.
///
/// Extracts associated and probing client stations (`STA`s) from cleartext 802.11 MAC headers:
/// - Rejects `Beacon` and `Probe Response` management frames (transmitted by APs).
/// - Rejects broadcast, multicast (`01:00:5E:*`, `33:33:*`, `FF:FF:FF:FF:FF:FF`), and all-zero MACs.
/// - Never attributes an AP's `From DS` transmit signal (`SA == BSSID`) to the receiving client's [rssiDbm];
///   `rssiDbm` is recorded ONLY on frames where the client station itself is the transmitter (`SA == staMac` or `TA == staMac`).
List<AirspaceClientStation> parseTcpdump80211Stations(
  String output, {
  Set<String> knownApBssids = const {},
  String Function(String mac)? vendorLookup,
}) {
  final bssidRe = RegExp(r'\bBSSID:([0-9A-Fa-f]{1,2}(?::[0-9A-Fa-f]{1,2}){5})\b');
  final saRe = RegExp(r'\bSA:([0-9A-Fa-f]{1,2}(?::[0-9A-Fa-f]{1,2}){5})\b');
  final daRe = RegExp(r'\bDA:([0-9A-Fa-f]{1,2}(?::[0-9A-Fa-f]{1,2}){5})\b');
  final taRe = RegExp(r'\bTA:([0-9A-Fa-f]{1,2}(?::[0-9A-Fa-f]{1,2}){5})\b');
  final rssiRe = RegExp(r'(-?\d+)\s*dBm\s+signal\b', caseSensitive: false);
  final freqRe = RegExp(r'\b(\d{4})\s*MHz\b', caseSensitive: false);
  final probeSsidRe = RegExp(r'Probe Request\s*\(([^)]*)\)', caseSensitive: false);

  final apBssids = <String>{
    for (final b in knownApBssids)
      if (Ipv4.normalizeMac(b).isNotEmpty) Ipv4.normalizeMac(b),
  };

  final lines = const LineSplitter().convert(output);
  final observedBssidCounts = <String, int>{};
  for (final raw in lines) {
    final lower = raw.toLowerCase();
    if (lower.contains('bad-fcs') || lower.contains('[|802.11]')) continue;
    final bm = bssidRe.firstMatch(raw);
    if (bm != null) {
      final normB = Ipv4.normalizeMac(bm.group(1)!);
      if (normB.isNotEmpty && !Ipv4.isMulticastMac(normB) && normB != '00:00:00:00:00:00') {
        observedBssidCounts[normB] = (observedBssidCounts[normB] ?? 0) + 1;
      }
    }
  }

  // An AP BSSID is trusted if it came from the verified Wi-Fi scan (`knownApBssids`), or if it
  // was observed in multiple clean frames (or when `knownApBssids` is empty in standalone tests).
  for (final entry in observedBssidCounts.entries) {
    if (knownApBssids.isEmpty || entry.value >= 2) {
      apBssids.add(entry.key);
    }
  }

  /// True when [candidate] looks like a single-frame RF bit-flip of a known AP BSSID
  /// (e.g. `84:9B:CF:10:AA:39` corrupted from `8C:9A:8F:AA:00:01` due to an air collision).
  bool isBitFlippedGhostBssid(String candidate) {
    if (candidate.isEmpty) return false;
    if (apBssids.contains(candidate)) return false;
    return (observedBssidCounts[candidate] ?? 0) < 2 && knownApBssids.isNotEmpty;
  }

  bool isValidStaCandidate(String mac) {
    if (mac.isEmpty || mac == '00:00:00:00:00:00') return false;
    if (Ipv4.isMulticastMac(mac)) return false;
    if (apBssids.contains(mac)) return false;
    if (observedBssidCounts.containsKey(mac)) return false;
    return true;
  }

  String classifyFrame(String line) {
    final lower = line.toLowerCase();
    if (lower.contains('null function') || lower.contains('qos null') || lower.contains('power-save') || lower.contains('ps-poll')) {
      return 'Null (Power-Save)';
    }
    if (lower.contains('probe request')) return 'Probe Request';
    if (lower.contains('eapol') || lower.contains('auth') || lower.contains('assoc request') || lower.contains('reassoc')) {
      return 'EAPOL / Auth';
    }
    if (lower.contains('qos data')) return 'QoS Data';
    if (lower.contains('data')) return 'Data';
    return '';
  }

  final bySta = <String, ({
    String bssid,
    int? rssiDbm,
    int? freqMhz,
    String frameType,
    String probedSsid,
    int count,
  })>{};

  for (final raw in lines) {
    final line = raw.trim();
    if (line.isEmpty) continue;
    final lower = line.toLowerCase();
    // Skip AP management broadcasts and corrupted FCS / truncated frames.
    if (lower.contains('beacon (') ||
        lower.contains('probe response') ||
        lower.contains('bad-fcs') ||
        lower.contains('[|802.11]')) {
      continue;
    }

    final frameType = classifyFrame(line);
    // Ignore control / unclassified frames (CTS, Ack, BlockAck, corrupted headers) that carry no station data/probe.
    if (frameType.isEmpty) continue;

    final bssid = Ipv4.normalizeMac(bssidRe.firstMatch(line)?.group(1) ?? '');
    if (bssid.isNotEmpty && !Ipv4.isMulticastMac(bssid) && isBitFlippedGhostBssid(bssid)) {
      // Frame header has a corrupted BSSID from an RF collision; skip so we don't invent phantom MACs.
      continue;
    }
    final sa = Ipv4.normalizeMac(saRe.firstMatch(line)?.group(1) ?? '');
    final da = Ipv4.normalizeMac(daRe.firstMatch(line)?.group(1) ?? '');
    final ta = Ipv4.normalizeMac(taRe.firstMatch(line)?.group(1) ?? '');
    final rssiRaw = int.tryParse(rssiRe.firstMatch(line)?.group(1) ?? '');
    final rssi = (rssiRaw != null && rssiRaw < 0 && rssiRaw >= -127) ? rssiRaw : null;
    final freq = int.tryParse(freqRe.firstMatch(line)?.group(1) ?? '');
    final probeSsid = BridgeProtocol.sanitizeText(probeSsidRe.firstMatch(line)?.group(1) ?? '', maxLength: 64);

    String staMac = '';
    String assocBssid = '';
    bool clientTransmitted = false;

    if (isValidStaCandidate(sa)) {
      staMac = sa;
      clientTransmitted = true;
      if (bssid.isNotEmpty && !Ipv4.isMulticastMac(bssid) && bssid != sa) {
        assocBssid = bssid;
      } else if (apBssids.contains(da)) {
        assocBssid = da;
      }
    } else if (isValidStaCandidate(ta)) {
      staMac = ta;
      clientTransmitted = true;
      if (bssid.isNotEmpty && !Ipv4.isMulticastMac(bssid) && bssid != ta) {
        assocBssid = bssid;
      }
    } else if (isValidStaCandidate(da) && (apBssids.contains(bssid) || apBssids.contains(sa))) {
      // Downlink From-DS frame from AP to Client: records association, but NOT AP's TX signal as client RSSI.
      staMac = da;
      assocBssid = (bssid.isNotEmpty && !Ipv4.isMulticastMac(bssid))
          ? bssid
          : (apBssids.contains(sa) ? sa : '');
      clientTransmitted = false;
    }

    if (staMac.isEmpty) continue;
    // Only Probe Requests may legitimately have no associated BSSID; Data frames without a BSSID are corrupted headers.
    if (assocBssid.isEmpty && frameType != 'Probe Request' && (bySta[staMac]?.bssid ?? '').isEmpty) {
      continue;
    }

    final prev = bySta[staMac];
    final effBssid = assocBssid.isNotEmpty ? assocBssid : (prev?.bssid ?? '');
    final effRssi = clientTransmitted && rssi != null ? rssi : prev?.rssiDbm;
    final effFreq = freq ?? prev?.freqMhz;
    final effProbe = probeSsid.isNotEmpty ? probeSsid : (prev?.probedSsid ?? '');
    final effFrame = (prev == null || frameType != '802.11 Frame') ? frameType : prev.frameType;

    bySta[staMac] = (
      bssid: effBssid,
      rssiDbm: effRssi,
      freqMhz: effFreq,
      frameType: effFrame,
      probedSsid: effProbe,
      count: (prev?.count ?? 0) + 1,
    );
  }

  final out = <AirspaceClientStation>[];
  for (final e in bySta.entries) {
    final v = e.value;
    final vendor = vendorLookup == null ? '' : BridgeProtocol.sanitizeText(vendorLookup(e.key), maxLength: 96);
    out.add(AirspaceClientStation(
      staMac: e.key,
      associatedBssid: v.bssid,
      rssiDbm: v.rssiDbm,
      frequencyMhz: v.freqMhz,
      band: bandForFrequency(v.freqMhz),
      lastFrameType: v.frameType,
      probedSsid: v.probedSsid,
      frameCount: v.count,
      vendor: vendor,
    ));
  }

  out.sort((a, b) {
    final ra = a.rssiDbm ?? -999;
    final rb = b.rssiDbm ?? -999;
    final cmp = rb.compareTo(ra);
    return cmp != 0 ? cmp : a.staMac.compareTo(b.staMac);
  });
  return out;
}

// ---------------------------------------------------------------------------
// IPv6 neighbor & SLAAC dual-stack parsers (ndp -an / ip -6 neigh / netsh)
// ---------------------------------------------------------------------------

/// One IPv6 neighbor cache entry mapped to a validated Ethernet MAC address.
class Ipv6NeighborEntry {
  final String ip; // normalized canonical lower-case IPv6 without zone index
  final String mac; // normalized AA:BB:CC:DD:EE:FF
  final String interface;

  const Ipv6NeighborEntry({required this.ip, required this.mac, this.interface = ''});

  bool get isLinkLocal => ip.startsWith('fe80:');
  bool get isUniqueLocal => ip.startsWith('fc') || ip.startsWith('fd');

  Map<String, dynamic> toJson() => {
        'ip': ip,
        'mac': mac,
        if (interface.isNotEmpty) 'interface': interface,
        'scope': isLinkLocal ? 'link-local' : (isUniqueLocal ? 'ula' : 'global'),
      };

  @override
  String toString() => 'Ipv6NeighborEntry($ip, $mac, $interface)';
}

String _formatCanonicalIpv6(List<int> bytes) {
  final words = List<int>.generate(8, (i) => (bytes[i * 2] << 8) | bytes[i * 2 + 1]);
  int bestStart = -1;
  int bestLen = 0;
  int curStart = -1;
  int curLen = 0;
  for (int i = 0; i < 8; i++) {
    if (words[i] == 0) {
      if (curStart == -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) bestStart = -1;
  final sb = StringBuffer();
  int i = 0;
  while (i < 8) {
    if (i == bestStart) {
      sb.write('::');
      i += bestLen;
      continue;
    }
    if (i > 0 && !(bestStart != -1 && i == bestStart + bestLen)) {
      sb.write(':');
    }
    sb.write(words[i].toRadixString(16));
    i++;
  }
  return sb.toString();
}

/// Normalizes an IPv6 address string to canonical RFC 5952 form (stripping any
/// `%zone` interface suffix), rejecting loopback (`::1`), unspecified (`::`),
/// multicast (`ff00::/8`), and redundant IPv4-mapped (`::ffff:0:0/96`) addresses.
String normalizeIpv6(String raw) {
  var s = raw.trim();
  if (s.isEmpty) return '';
  final pct = s.indexOf('%');
  if (pct != -1) s = s.substring(0, pct).trim();
  if (!s.contains(':')) return '';
  final parsed = InternetAddress.tryParse(s);
  if (parsed == null || parsed.type != InternetAddressType.IPv6) return '';
  final bytes = parsed.rawAddress;
  if (bytes.length != 16) return '';
  if (bytes.every((b) => b == 0)) return ''; // :: unspecified
  if (bytes.take(15).every((b) => b == 0) && bytes[15] == 1) return ''; // ::1 loopback
  if (bytes[0] == 0xff) return ''; // ff00::/8 multicast
  final isIpv4Mapped =
      bytes.take(10).every((b) => b == 0) && bytes[10] == 0xff && bytes[11] == 0xff;
  if (isIpv4Mapped) return '';
  return BridgeProtocol.sanitizeText(_formatCanonicalIpv6(bytes), maxLength: 64);
}

/// True when an IPv6 address and MAC pair represent a unicast neighbor host.
bool isReportableIpv6Neighbor(String ip, String mac) {
  if (normalizeIpv6(ip).isEmpty) return false;
  final m = Ipv4.normalizeMac(mac);
  if (m.isEmpty || m == '00:00:00:00:00:00') return false;
  if (Ipv4.isMulticastMac(m)) return false;
  return true;
}

Ipv6NeighborEntry? _ipv6Entry(String rawIp, String mac, String iface) {
  final ip = normalizeIpv6(rawIp);
  if (ip.isEmpty) return null;
  final m = Ipv4.normalizeMac(mac);
  if (m.isEmpty || m == '00:00:00:00:00:00' || Ipv4.isMulticastMac(m)) return null;
  var effIface = iface.trim();
  if (effIface.isEmpty) {
    final pct = rawIp.indexOf('%');
    if (pct != -1) effIface = rawIp.substring(pct + 1).trim();
  }
  return Ipv6NeighborEntry(
    ip: ip,
    mac: m,
    interface: BridgeProtocol.sanitizeText(effIface, maxLength: 32),
  );
}

List<Ipv6NeighborEntry> _dedupeIpv6(Iterable<Ipv6NeighborEntry> entries) {
  final byKey = <String, Ipv6NeighborEntry>{};
  for (final e in entries) {
    byKey.putIfAbsent('${e.mac}|${e.ip}', () => e);
  }
  return byKey.values.toList();
}

/// macOS / BSD `ndp -an`:
/// `fe80::c2a3:6eff:fed1:b579%en1       c0:a3:6e:d1:b5:79    en1 20s       R  R`
/// Skips header rows, `(incomplete)` entries, and Apple P2P/loopback virtual interfaces
/// (`awdl*`, `llw*`, `utun*`, `lo0`). Pass [excludePermanent] = true on live macOS scans
/// to drop the host's own local `permanent` interface addresses.
List<Ipv6NeighborEntry> parseMacosNdp(String output, {bool excludePermanent = false}) {
  final out = <Ipv6NeighborEntry>[];
  for (final raw in const LineSplitter().convert(output)) {
    final line = raw.trim();
    if (line.isEmpty || line.contains('(incomplete)')) continue;
    final cols = line.split(RegExp(r'\s+'));
    if (cols.length < 3 || cols[0].toLowerCase() == 'neighbor') continue;
    final ifaceLower = cols[2].toLowerCase();
    if (ifaceLower.startsWith('awdl') ||
        ifaceLower.startsWith('llw') ||
        ifaceLower.startsWith('utun') ||
        ifaceLower == 'lo0') {
      continue;
    }
    if (excludePermanent && cols.length >= 4 && cols[3].toLowerCase() == 'permanent') {
      continue;
    }
    final e = _ipv6Entry(cols[0], cols[1], cols[2]);
    if (e != null) out.add(e);
  }
  return _dedupeIpv6(out);
}

/// Linux `ip -6 neigh show`:
/// `fe80::1 dev wlan0 lladdr aa:bb:cc:dd:ee:01 router REACHABLE`
/// Skips `FAILED`, `INCOMPLETE`, and multicast entries.
List<Ipv6NeighborEntry> parseLinuxIp6Neigh(String output) {
  final re = RegExp(r'^(\S+)\s+dev\s+(\S+)\s+lladdr\s+(\S+)');
  final out = <Ipv6NeighborEntry>[];
  for (final raw in const LineSplitter().convert(output)) {
    final line = raw.trim();
    if (line.isEmpty || line.endsWith('FAILED') || line.endsWith('INCOMPLETE')) continue;
    final m = re.firstMatch(line);
    if (m == null) continue;
    final e = _ipv6Entry(m.group(1)!, m.group(3)!, m.group(2)!);
    if (e != null) out.add(e);
  }
  return _dedupeIpv6(out);
}

/// Windows `netsh interface ipv6 show neighbors`:
/// ```
/// Interface 12: Wi-Fi
///
/// Internet Address                              Physical Address   Type
/// --------------------------------------------  -----------------  -----------
/// fe80::1                                       8c-9a-8f-12-cf-b7  Stale (Router)
/// ```
List<Ipv6NeighborEntry> parseWindowsIpv6Neighbors(String output) {
  final ifaceRe = RegExp(r'^\s*[^:\r\n]+\s+\d+:\s*(.+)$', caseSensitive: false);
  final rowRe = RegExp(r'^\s*(\S+)\s+([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})\s+(\S+)');
  var iface = '';
  final out = <Ipv6NeighborEntry>[];
  for (final raw in const LineSplitter().convert(output)) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) continue;
    final im = ifaceRe.firstMatch(trimmed);
    if (im != null) {
      iface = im.group(1)!.trim();
      continue;
    }
    final m = rowRe.firstMatch(raw);
    if (m == null) continue;
    final state = m.group(3)!.toLowerCase();
    if (state == 'incomplete' || state == 'unreachable') continue;
    final e = _ipv6Entry(m.group(1)!, m.group(2)!, iface);
    if (e != null) out.add(e);
  }
  return _dedupeIpv6(out);
}

/// Groups validated IPv6 addresses by normalized upper-case MAC, ordering routable
/// Global / ULA addresses ahead of `fe80:` link-local addresses.
Map<String, List<String>> groupIpv6ByMac(
  Iterable<Ipv6NeighborEntry> entries, {
  int maxPerMac = 4,
}) {
  final grouped = <String, Set<String>>{};
  for (final e in entries) {
    final mac = Ipv4.normalizeMac(e.mac);
    final ip = normalizeIpv6(e.ip);
    if (mac.isEmpty || ip.isEmpty) continue;
    grouped.putIfAbsent(mac, () => <String>{}).add(ip);
  }
  final result = <String, List<String>>{};
  for (final kv in grouped.entries) {
    final sorted = kv.value.toList()
      ..sort((a, b) {
        final aLl = a.startsWith('fe80:') ? 1 : 0;
        final bLl = b.startsWith('fe80:') ? 1 : 0;
        if (aLl != bLl) return aLl.compareTo(bLl);
        return a.compareTo(b);
      });
    result[kv.key] = sorted.length > maxPerMac ? sorted.sublist(0, maxPerMac) : sorted;
  }
  return result;
}
