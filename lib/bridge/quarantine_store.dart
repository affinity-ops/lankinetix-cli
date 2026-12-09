/// LanKinetix Desktop Bridge: the shared Quarantine List.
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
///
/// HONESTY NOTE: the bridge NEVER sends packets to quarantined hosts (no ARP spoofing,
/// no deauth, no firewall changes). The list is an authenticated, persisted record that
/// the operator enforces on their router/firewall and that is shared across paired devices.
library;

import 'dart:convert';
import 'dart:io';

import '../shared/bridge_protocol.dart';
import '../shared/ipv4.dart';
import 'bridge_credentials.dart';

class QuarantineEntry {
  final String ip;
  final String mac;
  final String displayName;
  final String reason;
  final DateTime addedAt;
  final DateTime? expiresAt;

  const QuarantineEntry({
    required this.ip,
    this.mac = '',
    this.displayName = '',
    this.reason = '',
    required this.addedAt,
    this.expiresAt,
  });

  bool isExpired(DateTime now) => expiresAt != null && !expiresAt!.isAfter(now);

  Map<String, dynamic> toJson() => {
        'ip': ip,
        'mac': mac,
        'displayName': displayName,
        'reason': reason,
        'addedAt': addedAt.toUtc().toIso8601String(),
        'expiresAt': expiresAt?.toUtc().toIso8601String(),
      };

  /// Strictly re-validates persisted entries (the file is local but treated as untrusted).
  static QuarantineEntry? fromJson(Object? j) {
    if (j is! Map) return null;
    final ip = (j['ip'] ?? '').toString();
    if (!Ipv4.isLanAddress(ip) || Ipv4.isLoopback(ip)) return null;
    final macRaw = (j['mac'] ?? '').toString();
    final added = DateTime.tryParse((j['addedAt'] ?? '').toString());
    if (added == null) return null;
    final expRaw = j['expiresAt'];
    DateTime? exp;
    if (expRaw != null && expRaw.toString().trim().isNotEmpty) {
      exp = DateTime.tryParse(expRaw.toString().trim());
      if (exp == null) return null; // Reject corrupt expiry instead of converting to permanent ban
    }
    return QuarantineEntry(
      ip: ip,
      mac: macRaw.isEmpty ? '' : Ipv4.normalizeMac(macRaw),
      displayName: BridgeProtocol.sanitizeText(j['displayName'], maxLength: 64),
      reason: BridgeProtocol.sanitizeText(j['reason'], maxLength: 128),
      addedAt: added.toUtc(),
      expiresAt: exp?.toUtc(),
    );
  }
}

enum QuarantineAddResult { added, updated, full, expiresInPast }

/// In-memory list (keyed by IP) persisted atomically to `quarantine.json` (0600).
class QuarantineStore {
  static const int defaultMaxEntries = 512;

  final File file;
  final int maxEntries;
  final DateTime Function() _now;
  final Map<String, QuarantineEntry> _entries = {};

  QuarantineStore(this.file, {this.maxEntries = defaultMaxEntries, DateTime Function()? clock})
      : _now = clock ?? (() => DateTime.now().toUtc());

  int get count {
    _prune();
    return _entries.length;
  }

  /// Loads persisted entries; a corrupt/symlinked/oversize file is ignored (start empty).
  Future<void> load() async {
    _entries.clear();
    try {
      await refuseSymlinkPathAndAncestors(file.path, 'quarantine file');
      if (!await file.exists()) return;
      final len = await file.length();
      if (len <= 0 || len > 1024 * 1024) return;
      final decoded = jsonDecode(await file.readAsString());
      final list = decoded is Map ? decoded['entries'] : null;
      if (list is! List) return;
      for (final raw in list.take(maxEntries)) {
        final e = QuarantineEntry.fromJson(raw);
        if (e != null) _entries[e.ip] = e;
      }
      _prune();
    } catch (_) {
      _entries.clear();
    }
  }

  /// Drops expired entries. Returns true if anything was removed.
  bool _prune() {
    final now = _now();
    final before = _entries.length;
    _entries.removeWhere((_, e) => e.isExpired(now));
    return _entries.length != before;
  }

  /// Current (unexpired) entries sorted by IP, persisting if expiry removed anything.
  Future<List<QuarantineEntry>> list() async {
    if (_prune()) await _persist();
    return _sorted();
  }

  List<QuarantineEntry> _sorted() {
    final l = _entries.values.toList();
    int key(String ip) {
      final o = Ipv4.parse(ip)!;
      return (o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3];
    }

    l.sort((a, b) => key(a.ip).compareTo(key(b.ip)));
    return l;
  }

  Future<QuarantineAddResult> add(QuarantineRequest r) async {
    final now = _now();
    if (r.expiresAt != null && !r.expiresAt!.isAfter(now)) return QuarantineAddResult.expiresInPast;
    _prune();
    final existing = _entries[r.ip];
    if (existing == null && _entries.length >= maxEntries) return QuarantineAddResult.full;
    _entries[r.ip] = QuarantineEntry(
      ip: r.ip,
      mac: r.mac,
      displayName: r.displayName,
      reason: r.reason,
      addedAt: existing?.addedAt ?? now,
      expiresAt: r.expiresAt,
    );
    try {
      await _persist();
    } catch (_) {
      if (existing == null) {
        _entries.remove(r.ip);
      } else {
        _entries[r.ip] = existing;
      }
      rethrow;
    }
    return existing == null ? QuarantineAddResult.added : QuarantineAddResult.updated;
  }

  /// Removes the entry for [ip]. Returns true if one existed.
  /// Avoids writing to disk when nothing was removed or expired, and rolls back
  /// both removed and pruned entries if persistence fails.
  Future<bool> remove(String ip) async {
    final previous = _entries.remove(ip);
    final removed = previous != null;
    final now = _now();
    final expired = <String, QuarantineEntry>{};
    _entries.removeWhere((k, e) {
      if (e.isExpired(now)) {
        expired[k] = e;
        return true;
      }
      return false;
    });
    if (!removed && expired.isEmpty) {
      return false;
    }
    try {
      await _persist();
    } catch (_) {
      if (previous != null) {
        _entries[ip] = previous;
      }
      _entries.addAll(expired);
      rethrow;
    }
    return removed;
  }

  /// Serialises writes so an older snapshot can never be renamed over a newer one.
  Future<void> _writeChain = Future<void>.value();

  Future<void> _persist() {
    final next = _writeChain.catchError((Object _) {}).then((_) => _writeNow());
    _writeChain = next;
    return next;
  }

  Future<void> _writeNow() async {
    final body = jsonEncode({
      'schema': 'lankinetix.quarantine.v1',
      'note': 'Record only: the LanKinetix bridge never sends packets to these hosts. Enforce on your router/firewall.',
      'entries': _sorted().map((e) => e.toJson()).toList(),
    });
    await writeSecretFileAtomic(file, utf8.encode(body));
  }
}
