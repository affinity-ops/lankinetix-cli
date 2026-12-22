/// Pure-Dart IPv4 helpers shared by the LanKinetix app and the desktop bridge.
///
/// No Flutter imports: this file is imported by `bin/lankinetix_desktop_bridge.dart`.
library;

class Ipv4 {
  Ipv4._();

  static final RegExp _dotted = RegExp(r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$');

  /// Parses a dotted-quad IPv4 string into its 4 octets, or returns null when invalid.
  static List<int>? parse(String raw) {
    final m = _dotted.firstMatch(raw.trim());
    if (m == null) return null;
    final octets = <int>[];
    for (int i = 1; i <= 4; i++) {
      final g = m.group(i)!;
      // Reject leading zeros like "010" (ambiguous octal notation).
      if (g.length > 1 && g.startsWith('0')) return null;
      final v = int.parse(g);
      if (v > 255) return null;
      octets.add(v);
    }
    return octets;
  }

  static bool isValid(String raw) => parse(raw) != null;

  /// RFC 1918 private ranges (10/8, 172.16/12, 192.168/16).
  static bool isRfc1918(String raw) {
    final o = parse(raw);
    if (o == null) return false;
    if (o[0] == 10) return true;
    if (o[0] == 172 && o[1] >= 16 && o[1] <= 31) return true;
    if (o[0] == 192 && o[1] == 168) return true;
    return false;
  }

  /// RFC 3927 link-local 169.254/16.
  static bool isLinkLocal(String raw) {
    final o = parse(raw);
    return o != null && o[0] == 169 && o[1] == 254;
  }

  /// RFC 6598 Carrier-Grade NAT shared address space (`100.64.0.0/10`, i.e. `100.64.0.0`–`100.127.255.255`).
  static bool isCgnat(String raw) {
    final o = parse(raw);
    return o != null && o[0] == 100 && o[1] >= 64 && o[1] <= 127;
  }

  static bool isLoopback(String raw) {
    final o = parse(raw);
    return o != null && o[0] == 127;
  }

  /// True for addresses that are on-LAN by definition (RFC 1918, link-local, loopback).
  /// Intentionally excludes RFC 6598 CGNAT (`100.64/10`) so Strict LAN-Only Mode keeps
  /// carrier NAT hops isolated from direct LAN endpoints.
  static bool isLanAddress(String raw) => isRfc1918(raw) || isLinkLocal(raw) || isLoopback(raw);

  /// True for unicast globally-routable public IPv4 addresses (excluding LAN, CGNAT, `0/8`, and multicast/reserved `>= 224/4`).
  static bool isPublicRoutable(String raw) {
    final o = parse(raw);
    if (o == null) return false;
    if (o[0] == 0 || o[0] >= 224) return false;
    if (isLanAddress(raw) || isCgnat(raw)) return false;
    return true;
  }

  /// Returns the `a.b.c` /24 prefix for a valid IPv4, or '' when invalid.
  static String slash24Prefix(String raw) {
    final o = parse(raw);
    if (o == null) return '';
    return '${o[0]}.${o[1]}.${o[2]}';
  }

  static bool sameSlash24(String a, String b) {
    final pa = slash24Prefix(a);
    return pa.isNotEmpty && pa == slash24Prefix(b);
  }

  /// Converts a valid dotted-quad IPv4 string to an unsigned 32-bit integer, or `null` when invalid.
  static int? toInt(String raw) {
    final o = parse(raw);
    if (o == null) return null;
    return ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) & 0xFFFFFFFF;
  }

  /// Formats an unsigned 32-bit integer into a dotted-quad IPv4 string.
  static String fromInt(int value) {
    final u = value & 0xFFFFFFFF;
    return '${(u >> 24) & 0xFF}.${(u >> 16) & 0xFF}.${(u >> 8) & 0xFF}.${u & 0xFF}';
  }

  /// Numeric 32-bit comparison for sorting IPv4 addresses across multi-`/24` supernets (`/23`, `/22`).
  static int compare(String a, String b) {
    final ia = toInt(a);
    final ib = toInt(b);
    if (ia != null && ib != null) return ia.compareTo(ib);
    return a.compareTo(b);
  }

  /// Parses an IPv4 CIDR string (`a.b.c.d/p`, `0 <= p <= 32`) into an [Ipv4Cidr], or `null` if invalid.
  static Ipv4Cidr? parseCidr(String raw) {
    final trimmed = raw.trim();
    final slash = trimmed.indexOf('/');
    if (slash <= 0 || slash == trimmed.length - 1) return null;
    final ipInt = toInt(trimmed.substring(0, slash));
    final prefix = int.tryParse(trimmed.substring(slash + 1));
    if (ipInt == null || prefix == null || prefix < 0 || prefix > 32) return null;
    return Ipv4Cidr.fromHostInt(ipInt, prefix);
  }

  /// Builds the canonical [Ipv4Cidr] containing [hostIp] at [prefixLength] (`0..32`), or `null` if invalid.
  static Ipv4Cidr? cidrForHost(String hostIp, int prefixLength) {
    if (prefixLength < 0 || prefixLength > 32) return null;
    final ipInt = toInt(hostIp);
    if (ipInt == null) return null;
    return Ipv4Cidr.fromHostInt(ipInt, prefixLength);
  }

  static final RegExp _ciscoDotMacPattern =
      RegExp(r'^[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}$');
  static final RegExp _bareHexMacPattern = RegExp(r'^[0-9A-Fa-f]{12}$');

  /// Normalises a MAC address to upper-case colon form (`AA:BB:CC:DD:EE:FF`), or '' if invalid.
  ///
  /// Strictly accepts only standard colon (`aa:bb:cc:dd:ee:ff`), hyphen (`aa-bb-cc-dd-ee-ff`),
  /// Cisco dot (`aabb.ccdd.eeff`), or bare 12-hex (`aabbccddeeff`) forms — explicitly rejecting
  /// 12-digit IPv4 addresses (e.g. `192.168.100.123`), mixed-separator strings, and trailing junk.
  static String normalizeMac(String raw) {
    final token = raw.trim();
    if (token.isEmpty || RegExp(r'\s').hasMatch(token)) return '';
    String hex;
    final hasColon = token.contains(':');
    final hasHyphen = token.contains('-');
    final hasDot = token.contains('.');
    if (hasColon && !hasHyphen && !hasDot) {
      final parts = token.split(':');
      if (parts.length != 6 || parts.any((p) => p.isEmpty || p.length > 2)) return '';
      hex = parts.map((p) => p.padLeft(2, '0')).join();
    } else if (hasHyphen && !hasColon && !hasDot) {
      final parts = token.split('-');
      if (parts.length != 6 || parts.any((p) => p.isEmpty || p.length > 2)) return '';
      hex = parts.map((p) => p.padLeft(2, '0')).join();
    } else if (hasDot && !hasColon && !hasHyphen) {
      if (!_ciscoDotMacPattern.hasMatch(token)) return '';
      hex = token.replaceAll('.', '');
    } else if (!hasColon && !hasHyphen && !hasDot) {
      if (!_bareHexMacPattern.hasMatch(token)) return '';
      hex = token;
    } else {
      return '';
    }
    if (!_bareHexMacPattern.hasMatch(hex)) return '';
    hex = hex.toUpperCase();
    final out = StringBuffer();
    for (int i = 0; i < 12; i += 2) {
      if (i > 0) out.write(':');
      out.write(hex.substring(i, i + 2));
    }
    return out.toString();
  }

  static bool isValidMac(String raw) => normalizeMac(raw).isNotEmpty;

  /// True when the Locally Administered bit (0x02) of the first octet is set.
  static bool isLocallyAdministeredMac(String raw) {
    final n = normalizeMac(raw);
    if (n.isEmpty) return false;
    return (int.parse(n.substring(0, 2), radix: 16) & 0x02) != 0;
  }

  /// True when [mac] is a locally-administered L2 proxy MAC: LAA bit set AND another MAC in
  /// [allMacs] shares its first 3 octets (a proxy group). Randomised client MACs are LAA too
  /// but have unique prefixes, so they are not treated as proxied.
  static bool isProxyGroupMac(String mac, Iterable<String> allMacs) {
    final n = normalizeMac(mac);
    if (n.isEmpty || !isLocallyAdministeredMac(n)) return false;
    final prefix = n.substring(0, 8);
    return allMacs.any((m) {
      final o = normalizeMac(m);
      return o.isNotEmpty && o != n && o.startsWith(prefix);
    });
  }

  /// True when [proxyMac] (LAA) and [universalMac] (IEEE) share the lower 3 bytes — the
  /// signature of an L2 proxy rewriting a client's OUI.
  static bool isProxyOf(String proxyMac, String universalMac) {
    final p = normalizeMac(proxyMac), u = normalizeMac(universalMac);
    return p.isNotEmpty && u.isNotEmpty && isLocallyAdministeredMac(p) && !isLocallyAdministeredMac(u) &&
        p.substring(8) == u.substring(8);
  }

  /// True when the multicast/group bit (0x01) of the first octet is set.
  static bool isMulticastMac(String raw) {
    final n = normalizeMac(raw);
    if (n.isEmpty) return false;
    return (int.parse(n.substring(0, 2), radix: 16) & 0x01) != 0;
  }

  /// Clears the Locally Administered bit (0x02) and multicast bit (0x01) of the first octet,
  /// returning the underlying IEEE universal MAC (`8E:9A:8F:AA:00:02` -> `8C:9A:8F:AA:00:02`).
  static String clearLocallyAdministeredBit(String raw) {
    final n = normalizeMac(raw);
    if (n.isEmpty) return '';
    final first = int.parse(n.substring(0, 2), radix: 16) & ~0x03;
    return '${first.toRadixString(16).padLeft(2, '0').toUpperCase()}${n.substring(2)}';
  }

  /// True when [candidateBssid] is a locally-administered Virtual AP (Guest WLAN) derived from
  /// the physical radio [hardwareMac]. Matches when clearing the LAA bit (0x02) on octet 0 yields
  /// the same first 5 octets (`AA:BB:CC:DD:EE`).
  static bool isVirtualGuestBssidOf(String candidateBssid, String hardwareMac) {
    final c = normalizeMac(candidateBssid);
    final h = normalizeMac(hardwareMac);
    if (c.isEmpty || h.isEmpty || c == h) return false;
    if (!isLocallyAdministeredMac(c) || isMulticastMac(c)) return false;
    final cUnmasked = clearLocallyAdministeredBit(c);
    final hUnmasked = clearLocallyAdministeredBit(h);
    return cUnmasked.substring(0, 14) == hUnmasked.substring(0, 14);
  }

  /// Returns candidate adjacent RFC 1918 `/24` guest subnet prefixes (`a.b.c`) for [primarySlash24].
  static List<String> candidateGuestSlash24Prefixes(String primarySlash24) {
    final o = parse('$primarySlash24.1');
    if (o == null || !isRfc1918('$primarySlash24.1')) return const [];
    final a = o[0], b = o[1], c = o[2];
    if (a == 192 && b == 168) {
      if (c == 0) return const ['192.168.1', '192.168.2'];
      if (c == 1) return const ['192.168.2', '192.168.0'];
      return <String>['192.168.1', '192.168.0'];
    }
    if (a == 10 || (a == 172 && b >= 16 && b <= 31)) {
      if (c == 0) return <String>['$a.$b.1'];
      if (c == 255) return <String>['$a.$b.0', '$a.$b.254'];
      return <String>['$a.$b.0', '$a.$b.${c + 1}'];
    }
    return const [];
  }

  /// Derives a deterministic 6-octet BSSID when macOS Location Services redacts `CWNetwork.bssid`
  /// or `spairport_network_bssid` on real OS-scanned networks.
  ///
  /// Only the actively connected radio reuses [gatewayMac]; non-connected redacted radios always
  /// hash `(ssid, band, channel)` into the synthetic `02:57:46:` LAA range so tri-band channels
  /// never collide and unverified redacted radios cannot spoof verified LAN gateway OUIs.
  static String redactedWifiBssid({
    required String ssid,
    required int channel,
    required String band,
    String gatewayMac = '',
    String connectedSsid = '',
    bool isConnected = false,
  }) {
    final gw = normalizeMac(gatewayMac);
    if (isConnected &&
        gw.isNotEmpty &&
        gw != '00:00:00:00:00:00' &&
        gw != 'FF:FF:FF:FF:FF:FF') {
      return gw;
    }
    var h = 0x811c9dc5;
    final key = '${ssid.trim()}|$channel|${band.trim().toLowerCase()}|${isConnected ? 1 : 0}';
    for (final unit in key.codeUnits) {
      h ^= unit & 0xFF;
      h = (h * 0x01000193) & 0xFFFFFFFF;
    }
    final b3 = ((h >> 16) & 0xFF).toRadixString(16).padLeft(2, '0').toUpperCase();
    final b4 = ((h >> 8) & 0xFF).toRadixString(16).padLeft(2, '0').toUpperCase();
    final b5 = (h & 0xFF).toRadixString(16).padLeft(2, '0').toUpperCase();
    return '02:57:46:$b3:$b4:$b5';
  }
}

/// Pure-Dart immutable IPv4 CIDR subnet representation supporting `/24`, `/23`, and `/22` supernet math.
class Ipv4Cidr {
  /// Hard safety cap for active host sweeping (`/22` = 1,022 usable hosts) to prevent IDS/IPS flooding.
  static const int maxSafeSweepPrefixLength = 22;
  static const int maxSafeSweepHosts = 1022;

  final int networkInt;
  final int broadcastInt;
  final int prefixLength;

  const Ipv4Cidr._({
    required this.networkInt,
    required this.broadcastInt,
    required this.prefixLength,
  });

  factory Ipv4Cidr.fromHostInt(int hostInt, int prefixLength) {
    final p = prefixLength.clamp(0, 32);
    final mask = p == 0 ? 0 : ((0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF);
    final wildcard = (~mask) & 0xFFFFFFFF;
    final net = (hostInt & mask) & 0xFFFFFFFF;
    final bcast = (net | wildcard) & 0xFFFFFFFF;
    return Ipv4Cidr._(networkInt: net, broadcastInt: bcast, prefixLength: p);
  }

  String get networkAddress => Ipv4.fromInt(networkInt);
  String get broadcastAddress => Ipv4.fromInt(broadcastInt);
  String get cidr => '$networkAddress/$prefixLength';

  /// Total usable unicast host addresses inside this CIDR (`254` for `/24`, `510` for `/23`, `1022` for `/22`).
  int get hostCount {
    if (prefixLength == 32) return 1;
    if (prefixLength == 31) return 2;
    final total = 1 << (32 - prefixLength);
    return total > 2 ? total - 2 : 0;
  }

  bool containsIp(String ip) {
    final v = Ipv4.toInt(ip);
    if (v == null) return false;
    return v >= networkInt && v <= broadcastInt;
  }

  /// Enumerates usable host IPv4 strings in ascending order, capped at [maxHosts] (default `1022`).
  List<String> enumerateHosts({int maxHosts = maxSafeSweepHosts}) {
    if (maxHosts <= 0) return const <String>[];
    if (prefixLength == 32) return <String>[networkAddress];
    if (prefixLength == 31) {
      return maxHosts >= 2 ? <String>[networkAddress, broadcastAddress] : <String>[networkAddress];
    }
    final first = networkInt + 1;
    final last = broadcastInt - 1;
    if (last < first) return const <String>[];
    final count = (last - first + 1).clamp(0, maxHosts);
    return List<String>.generate(count, (i) => Ipv4.fromInt(first + i), growable: false);
  }

  /// Returns all constituent `a.b.c` `/24` prefixes spanned by this CIDR (e.g. 2 for `/23`, 4 for `/22`).
  List<String> slash24Prefixes({int maxSlash24s = 4}) {
    if (prefixLength >= 24) {
      return <String>[Ipv4.slash24Prefix(networkAddress)];
    }
    final startBlock = networkInt >> 8;
    final endBlock = broadcastInt >> 8;
    final count = (endBlock - startBlock + 1).clamp(1, maxSlash24s);
    return List<String>.generate(count, (i) {
      final b = startBlock + i;
      return '${(b >> 16) & 0xFF}.${(b >> 8) & 0xFF}.${b & 0xFF}';
    }, growable: false);
  }

  @override
  String toString() => cidr;

  @override
  bool operator ==(Object other) =>
      other is Ipv4Cidr &&
      other.networkInt == networkInt &&
      other.broadcastInt == broadcastInt &&
      other.prefixLength == prefixLength;

  @override
  int get hashCode => Object.hash(networkInt, broadcastInt, prefixLength);
}
