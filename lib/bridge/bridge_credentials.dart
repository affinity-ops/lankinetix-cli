/// LanKinetix Desktop Bridge: config directory, pairing secret and TLS certificate.
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
///
/// - Config dir: `$XDG_CONFIG_HOME/lankinetix` or `~/.config/lankinetix` (POSIX, mode 0700),
///   `%APPDATA%\LanKinetix` (Windows, protected by the user-profile ACL).
/// - Secret files (`bridge_token`, `key.pem`, `pairing_uri.txt`, `quarantine.json`) are
///   created EMPTY, restricted to 0600, and only then written, followed by an atomic rename.
///   If permissions cannot be restricted on POSIX we fail loudly instead of writing a secret.
/// - The TLS certificate is self-signed via `openssl` (EC P-256, RSA-2048 fallback). Clients pin
///   SHA-256 over the certificate DER, so the SAN does not need to match later IP changes.
library;

import 'dart:convert';
import 'dart:io';

import '../shared/bridge_protocol.dart';
import 'system_probes.dart';

/// Raised when a secret cannot be stored safely. The CLI exits non-zero on this.
class BridgeSecurityException implements Exception {
  final String message;
  BridgeSecurityException(this.message);
  @override
  String toString() => message;
}

class BridgeFiles {
  BridgeFiles._();
  static const String token = 'bridge_token';
  static const String cert = 'cert.pem';
  static const String key = 'key.pem';
  static const String pairingUri = 'pairing_uri.txt';
  static const String quarantine = 'quarantine.json';
  static const String siteSurvey = 'site_survey.json';
  static const String legacyToken = '.lankinetix_bridge_token';
}

/// Resolves the platform config directory (or [override] for tests / custom installs).
Directory resolveConfigDir({String? override, Map<String, String>? environment}) {
  if (override != null && override.trim().isNotEmpty) return Directory(override.trim());
  final env = environment ?? Platform.environment;
  if (Platform.isWindows) {
    final appData = env['APPDATA'] ?? '${env['USERPROFILE'] ?? '.'}\\AppData\\Roaming';
    return Directory('$appData\\LanKinetix');
  }
  final xdg = env['XDG_CONFIG_HOME'];
  if (xdg != null && xdg.startsWith('/')) return Directory('$xdg/lankinetix');
  return Directory('${env['HOME'] ?? '.'}/.config/lankinetix');
}

String _stripTrailingSeparators(String path) {
  var p = path;
  while (p.length > 1 && (p.endsWith('/') || p.endsWith('\\'))) {
    p = p.substring(0, p.length - 1);
  }
  return p;
}

Future<void> _chmod(String mode, String path) async {
  if (Platform.isWindows) return;
  final clean = _stripTrailingSeparators(path);
  ProcessResult r;
  try {
    r = await Process.run('chmod', ['--', mode, clean]);
  } catch (e) {
    throw BridgeSecurityException('Cannot restrict permissions on $clean (chmod unavailable).');
  }
  if (r.exitCode != 0) {
    throw BridgeSecurityException('Cannot restrict permissions on $clean to $mode.');
  }
}

/// Refuses symbolic links at [path] AND every ancestor directory leading to it.
///
/// On macOS, OS-managed top-level root aliases (`/var` -> `/private/var`,
/// `/tmp` -> `/private/tmp`, `/etc` -> `/private/etc`) are skipped so
/// `Directory.systemTemp` (`/var/folders/...`) and `/tmp/...` work safely while
/// any user-created symlinked ancestor (e.g. `/tmp/lk_sym_parent/sub`) is refused.
Future<void> refuseSymlinkPathAndAncestors(String path, String label) async {
  final clean = _stripTrailingSeparators(path.trim());
  if (clean.isEmpty) return;

  final isWindows = Platform.isWindows;
  final sep = Platform.pathSeparator;
  final String abs;
  if (isWindows) {
    abs = RegExp(r'^[A-Za-z]:[/\\]|^\\\\').hasMatch(clean)
        ? clean
        : _stripTrailingSeparators('${Directory.current.path}$sep$clean');
  } else {
    abs = clean.startsWith('/')
        ? clean
        : _stripTrailingSeparators('${Directory.current.path}$sep$clean');
  }

  final normalized = isWindows ? abs.replaceAll('/', '\\') : abs.replaceAll('\\', '/');
  final parts = normalized.split(sep).where((p) => p.isNotEmpty).toList();
  if (parts.isEmpty) return;

  String prefix;
  int startIdx;
  if (isWindows) {
    if (normalized.startsWith(r'\\')) {
      if (parts.length < 2) return;
      prefix = '\\\\${parts[0]}\\${parts[1]}';
      startIdx = 2;
    } else {
      prefix = '${parts[0]}\\';
      startIdx = 1;
    }
  } else {
    prefix = '';
    startIdx = 0;
  }

  const macOsSystemRootAliases = <String>{'/var', '/tmp', '/etc'};

  for (int i = startIdx; i < parts.length; i++) {
    final segment = parts[i];
    prefix = isWindows
        ? (prefix.endsWith('\\') ? '$prefix$segment' : '$prefix\\$segment')
        : '$prefix/$segment';
    if (Platform.isMacOS && macOsSystemRootAliases.contains(prefix)) {
      continue;
    }
    if (await FileSystemEntity.isLink(prefix) || Link(prefix).existsSync()) {
      final isLeaf = i == parts.length - 1;
      throw BridgeSecurityException(
        isLeaf
            ? 'Refusing symlinked $label: $prefix'
            : 'Refusing symlinked $label ancestor: $prefix (target: $clean)',
      );
    }
  }
}

/// Refuses symbolic links at [path] and all ancestor directories so a local attacker
/// cannot redirect reads/writes.
Future<void> _refuseSymlink(String path, {required String kind}) =>
    refuseSymlinkPathAndAncestors(path, kind);

/// Creates [dir] (recursively) and restricts it to 0700 on POSIX.
Future<void> ensurePrivateDir(Directory dir) async {
  await _refuseSymlink(dir.path, kind: 'config directory');
  await dir.create(recursive: true);
  await _refuseSymlink(dir.path, kind: 'config directory');
  await _chmod('700', dir.path);
}

/// Atomically writes a secret: create empty temp → chmod 600 → write → flush → rename.
Future<void> writeSecretFileAtomic(File target, List<int> bytes) async {
  await _refuseSymlink(target.path, kind: 'secret file');
  final tmp = File('${target.path}.tmp-${BridgeProtocol.generateSecureHex(6)}');
  try {
    await tmp.create(exclusive: true);
    await _chmod('600', tmp.path); // BEFORE any secret byte is written
    final raf = await tmp.open(mode: FileMode.writeOnly);
    try {
      await raf.writeFrom(bytes);
      await raf.flush();
    } finally {
      await raf.close();
    }
    await _refuseSymlink(target.path, kind: 'secret file');
    await tmp.rename(target.path);
  } catch (e) {
    try {
      if (await tmp.exists()) await tmp.delete();
    } catch (_) {}
    rethrow;
  }
}

/// Re-applies 0600 to an existing secret file (defence against a manually loosened mode).
Future<void> restrictExistingSecret(File f) async {
  await _refuseSymlink(f.path, kind: 'secret file');
  await _chmod('600', f.path);
}

/// Loads (or creates) the 128-bit pairing secret.
///
/// One-time migration: a legacy `./.lankinetix_bridge_token` in [legacyDir] (default CWD) is
/// imported into the config dir and then deleted. [log] receives non-secret notices.
Future<String> loadOrCreateToken(
  Directory configDir, {
  bool rotate = false,
  Directory? legacyDir,
  void Function(String)? log,
}) async {
  final file = File('${configDir.path}${Platform.pathSeparator}${BridgeFiles.token}');
  final legacy = File('${(legacyDir ?? Directory.current).path}${Platform.pathSeparator}${BridgeFiles.legacyToken}');

  await _refuseSymlink(file.path, kind: 'pairing secret file');

  if (!rotate && !await file.exists()) {
    await _refuseSymlink(legacy.path, kind: 'legacy token file');
    if (await legacy.exists()) {
      final t = BridgeProtocol.normalizeToken(await legacy.readAsString());
      if (BridgeProtocol.isValidToken(t)) {
        await writeSecretFileAtomic(file, utf8.encode(t));
        log?.call('Migrated legacy pairing secret from ${legacy.path} into ${configDir.path}.');
        try {
          await legacy.delete();
          log?.call('Deleted legacy token file ${legacy.path}.');
        } catch (_) {}
      }
    }
  }

  if (!rotate && await file.exists()) {
    await _refuseSymlink(file.path, kind: 'pairing secret file');
    final t = BridgeProtocol.normalizeToken(await file.readAsString());
    if (BridgeProtocol.isValidToken(t)) {
      await restrictExistingSecret(file);
      return t;
    }
    log?.call('Stored pairing secret was malformed; generating a new one.');
  }
  final token = BridgeProtocol.generateToken();
  await writeSecretFileAtomic(file, utf8.encode(token));
  if (rotate) log?.call('Pairing secret rotated. Previously paired devices must re-pair.');
  return token;
}

/// Loaded TLS material: PEM strings plus the SHA-256(DER) pin advertised to clients.
class BridgeCertificate {
  final String certPem;
  final String keyPem;
  final String pin;
  const BridgeCertificate({required this.certPem, required this.keyPem, required this.pin});

  SecurityContext toSecurityContext() => SecurityContext()
    ..useCertificateChainBytes(utf8.encode(certPem))
    ..usePrivateKeyBytes(utf8.encode(keyPem));
}

/// SHA-256 (upper-case hex) over the DER of the FIRST certificate in [pem], or '' if none.
String certificatePinFromPem(String pem) {
  final m = RegExp(r'-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----').firstMatch(pem);
  if (m == null) return '';
  try {
    final der = base64.decode(m.group(1)!.replaceAll(RegExp(r'\s'), ''));
    return BridgeProtocol.sha256HexOfBytes(der);
  } catch (_) {
    return '';
  }
}

/// True when an `openssl` binary is runnable.
Future<bool> opensslAvailable() async => (await runTool('openssl', ['version'], timeout: const Duration(seconds: 5))) != null;

/// Loads `cert.pem`/`key.pem` from [configDir], generating them with openssl when missing,
/// invalid, or when [rotate] is set. Returns null when no usable certificate can be produced.
Future<BridgeCertificate?> loadOrCreateCertificate(
  Directory configDir, {
  required String sanIp,
  bool rotate = false,
  void Function(String)? log,
}) async {
  final sep = Platform.pathSeparator;
  final certFile = File('${configDir.path}$sep${BridgeFiles.cert}');
  final keyFile = File('${configDir.path}$sep${BridgeFiles.key}');
  await _refuseSymlink(certFile.path, kind: 'TLS certificate file');
  await _refuseSymlink(keyFile.path, kind: 'TLS private key file');

  if (!rotate && await certFile.exists() && await keyFile.exists()) {
    final loaded = await _tryLoad(certFile, keyFile);
    if (loaded != null) {
      await restrictExistingSecret(keyFile);
      return loaded;
    }
    log?.call('Existing TLS certificate is unusable; regenerating.');
  }

  if (!await opensslAvailable()) {
    log?.call('openssl not found on PATH; cannot generate a TLS certificate.');
    return null;
  }

  final suffix = BridgeProtocol.generateSecureHex(6);
  final tmpCert = File('${certFile.path}.tmp-$suffix');
  final tmpKey = File('${keyFile.path}.tmp-$suffix');
  final san = sanIp.isNotEmpty ? 'subjectAltName=IP:$sanIp' : '';
  // Try EC P-256 then RSA-2048, each with and without -addext (older LibreSSL lacks -addext).
  final keyArgs = <List<String>>[
    ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1'],
    ['-newkey', 'rsa:2048'],
  ];
  try {
    for (final withSan in [if (san.isNotEmpty) true, false]) {
      for (final k in keyArgs) {
        // Pre-create the key file as 0600 so openssl writes into an already-private file.
        if (await tmpKey.exists()) await tmpKey.delete();
        await tmpKey.create(exclusive: true);
        await _chmod('600', tmpKey.path);
        final args = <String>[
          'req', '-x509', ...k, '-nodes', '-days', '825',
          '-subj', '/CN=LanKinetix Bridge',
          if (withSan) ...['-addext', san],
          '-keyout', tmpKey.path, '-out', tmpCert.path,
        ];
        final ok = await runTool('openssl', args, timeout: const Duration(seconds: 30)) != null;
        if (!ok) continue;
        final loaded = await _tryLoad(tmpCert, tmpKey);
        if (loaded == null) continue;
        await refuseSymlinkPathAndAncestors(keyFile.path, 'TLS private key file');
        await refuseSymlinkPathAndAncestors(certFile.path, 'TLS certificate file');
        await tmpKey.rename(keyFile.path);
        await tmpCert.rename(certFile.path);
        log?.call('Generated self-signed TLS certificate (${k[1].startsWith('ec') ? 'EC P-256' : 'RSA-2048'}'
            '${withSan ? ', SAN IP:$sanIp' : ', no SAN'}).');
        return loaded;
      }
    }
    log?.call('openssl could not generate a usable certificate.');
    return null;
  } finally {
    for (final f in [tmpCert, tmpKey]) {
      try {
        if (await f.exists()) await f.delete();
      } catch (_) {}
    }
  }
}

Future<BridgeCertificate?> _tryLoad(File certFile, File keyFile) async {
  try {
    final certPem = await certFile.readAsString();
    // Some OpenSSL builds emit an "EC PARAMETERS" block before the key; BoringSSL ignores
    // only the key block we hand it, so strip anything that is not the private key.
    final keyPemRaw = await keyFile.readAsString();
    final km = RegExp(r'-----BEGIN ([A-Z ]*)PRIVATE KEY-----[\s\S]+?-----END \1PRIVATE KEY-----').firstMatch(keyPemRaw);
    if (km == null) return null;
    final keyPem = '${km.group(0)!}\n';
    final pin = certificatePinFromPem(certPem);
    if (!BridgeProtocol.isValidCertPin(pin)) return null;
    final c = BridgeCertificate(certPem: certPem, keyPem: keyPem, pin: pin);
    c.toSecurityContext(); // throws TlsException if the pair is unusable
    return c;
  } catch (_) {
    return null;
  }
}
