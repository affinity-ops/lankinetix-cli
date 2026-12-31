import 'dart:convert';
import 'dart:io';

import 'package:lankinetix_cli/cli/mcp_server.dart';
import 'package:lankinetix_cli/cli/standalone_cli.dart';
import 'package:lankinetix_cli/web/web_dashboard_assets.dart';
import 'package:lankinetix_cli/web/web_dashboard_server.dart';
import 'package:test/test.dart';

class _FakeWebLanBackend implements McpLanBackend {
  List<Map<String, dynamic>> hosts;
  int scanCalls = 0;

  _FakeWebLanBackend(this.hosts);

  @override
  Future<Map<String, dynamic>> scanSubnet() async {
    scanCalls++;
    return <String, dynamic>{
      'readOnly': true,
      'subnetCidr': '192.168.50.0/24',
      'gatewayIp': '192.168.50.1',
      'gatewayMac': '00:11:22:33:44:55',
      'clientIsolationDetected': false,
      'arpSweepSucceeded': true,
      'arpSweepWarning': null,
      'enrichmentTimedOut': false,
      'scannedAt': DateTime.utc(2026, 12, 30, 10, 0, scanCalls).toIso8601String(),
      'scanDurationMs': 42,
      'discoveryMethods': <String>['Kernel L2 ARP', 'Safe TCP/ICMP Probe'],
      'hostCount': hosts.length,
      'ipv6NeighborCount': 2,
      'hosts': hosts,
    };
  }

  @override
  Future<Map<String, dynamic>> lookupOui(String mac) async => <String, dynamic>{
        'mac': mac,
        'prefix': '000393',
        'isLocallyAdministered': false,
        'vendor': 'Apple, Inc.',
        'ouiDatabaseSize': 40399,
      };

  @override
  Future<Map<String, dynamic>> scanWifi() async => const <String, dynamic>{'supported': false};

  @override
  Future<Map<String, dynamic>> diffBaseline() async => const <String, dynamic>{};

  @override
  Future<Map<String, dynamic>> getSiteSurvey() async => const <String, dynamic>{};

  @override
  Future<Map<String, dynamic>> listSafeModeHosts() async => const <String, dynamic>{};

  @override
  Future<Map<String, dynamic>> exportAuditSummary({String? venue}) async => const <String, dynamic>{};
}

class _HttpResp {
  final int status;
  final HttpHeaders headers;
  final String body;
  final List<Cookie> cookies;

  _HttpResp(this.status, this.headers, this.body, this.cookies);

  Map<String, dynamic> get json => jsonDecode(body) as Map<String, dynamic>;
}

Future<_HttpResp> _sendReq(
  HttpClient client,
  String method,
  Uri uri, {
  Map<String, String>? headers,
  List<Cookie>? cookies,
  String? body,
}) async {
  final req = await client.openUrl(method, uri);
  req.followRedirects = false;
  headers?.forEach((k, v) => req.headers.set(k, v));
  if (cookies != null && cookies.isNotEmpty) {
    req.cookies.addAll(cookies);
  }
  if (body != null) {
    req.write(body);
  }
  final res = await req.close();
  final text = await utf8.decoder.bind(res).join();
  return _HttpResp(res.statusCode, res.headers, text, res.cookies);
}

void main() {
  group('CLI arg parsing for `web` command', () {
    test('routes `web` with --bind, --port, --interval, --with-bridge to standalone web', () {
      final parsed = parseCliArgs(
        <String>['web', '--bind', '0.0.0.0', '--port', '8788', '--interval', '120', '--with-bridge'],
        env: const <String, String>{},
      );
      expect(parsed.error, isNull);
      expect(parsed.routeToBridge, isFalse);
      expect(parsed.command, equals('web'));
      expect(parsed.webBind, equals('0.0.0.0'));
      expect(parsed.wolPort, equals(8788));
      expect(parsed.webIntervalSeconds, equals(120));
      expect(parsed.webWithBridge, isTrue);
      expect(parsed.webNoAuth, isFalse);
    });

    test('rejects --interval outside 0..86400 and rejects web flags on `scan`', () {
      final badInterval = parseCliArgs(<String>['web', '--interval', '99999'], env: const <String, String>{});
      expect(badInterval.error, contains('--interval'));

      final misplaced = parseCliArgs(<String>['scan', '--no-auth'], env: const <String, String>{});
      expect(misplaced.error, contains('only supported with `web`'));
    });

    test('keeps `--bind` without `web` routed to bridge for backwards compatibility', () {
      final bridgeArgs = parseCliArgs(<String>['--bind', '127.0.0.1'], env: const <String, String>{});
      expect(bridgeArgs.routeToBridge, isTrue);
    });

    test('validates web bind addresses against loopback/LAN bounds', () {
      expect(isAllowedWebBindAddress('127.0.0.1'), isTrue);
      expect(isAllowedWebBindAddress('0.0.0.0'), isTrue);
      expect(isAllowedWebBindAddress('192.168.1.25'), isTrue);
      expect(isAllowedWebBindAddress('10.0.0.5'), isTrue);
      expect(isAllowedWebBindAddress('8.8.8.8'), isFalse);
      expect(isAllowedWebBindAddress('100.64.0.1'), isFalse);
    });
  });

  group('Static web assets XSS & CSP hygiene', () {
    test('frontend JS contains zero unsafe DOM sinks or blocking browser dialogs', () {
      expect(webDashboardJs, isNot(contains('innerHTML')));
      expect(webDashboardJs, isNot(contains('outerHTML')));
      expect(webDashboardJs, isNot(contains('insertAdjacentHTML')));
      expect(webDashboardJs, isNot(contains('document.write')));
      expect(webDashboardJs, isNot(contains('eval(')));
      expect(webDashboardJs, isNot(contains('alert(')));
      expect(webDashboardJs, isNot(contains('confirm(')));
      expect(webDashboardJs, isNot(contains('prompt(')));
      expect(webDashboardHtml, isNot(contains('style=')));
      expect(webDashboardHtml, isNot(contains('onclick=')));
    });
  });

  group('LanKinetixWebDashboardServer security, Safe-Mode & diff timeline', () {
    late Directory tempDir;
    late _FakeWebLanBackend backend;
    late LanKinetixWebDashboardServer server;
    late HttpClient client;

    setUp(() async {
      tempDir = await Directory.systemTemp.createTemp('lk_web_test_');
      backend = _FakeWebLanBackend(<Map<String, dynamic>>[
        <String, dynamic>{
          'ip': '192.168.50.1',
          'mac': '00:11:22:33:44:55',
          'isGateway': true,
          'vendor': 'Ubiquiti Inc.',
          'hostname': 'udm-se.lan',
          'latencyMs': 1.4,
          'openPorts': <int>[443],
        },
        <String, dynamic>{
          'ip': '192.168.50.14',
          'mac': '00:11:62:AA:BB:CC',
          'vendor': 'Star Micronics Co., Ltd.',
          'hostname': '<script>alert(1)</script>-TSP143',
          'latencyMs': 0.0,
          'openPorts': <int>[],
        },
        <String, dynamic>{
          'ip': '192.168.50.20',
          'mac': '00:03:93:11:22:33',
          'vendor': 'Apple, Inc.',
          'hostname': 'studio-mac.lan',
          'latencyMs': 2.1,
          'openPorts': <int>[631],
          'ipv6Addresses': <String>['fe80::1'],
        },
      ]);
      server = LanKinetixWebDashboardServer(
        config: WebDashboardConfig(
          bindAddress: InternetAddress.loopbackIPv4,
          port: 0,
          configDir: tempDir,
          scanInterval: Duration.zero,
          passwordSecret: 'correct-horse-battery-staple',
          requireAuth: true,
          runInitialScan: false,
          maxLoginAttemptsPerMinute: 5,
          bridgePairing: const WebBridgePairingInfo(
            endpoint: 'https://192.168.50.20:8787',
            pairingUri: 'lankinetix://bridge?ip=192.168.50.20&port=8787&token=abc&fp=deadbeef',
            certFingerprintShort: 'deadbeef…',
          ),
        ),
        backend: backend,
      );
      await server.start();
      client = HttpClient();
    });

    tearDown(() async {
      client.close(force: true);
      await server.stop();
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    });

    Uri url(String path) => Uri.parse('http://127.0.0.1:${server.port}$path');

    test('serves strict CSP, anti-clickjacking headers, and rejects disallowed HTTP methods', () async {
      final home = await _sendReq(client, 'GET', url('/'));
      expect(home.status, equals(200));
      expect(home.headers.value('content-security-policy'), equals(LanKinetixWebDashboardServer.strictCsp));
      expect(home.headers.value('x-content-type-options'), equals('nosniff'));
      expect(home.headers.value('x-frame-options'), equals('DENY'));
      expect(home.headers.value('referrer-policy'), equals('no-referrer'));
      expect(home.headers.value('cache-control'), equals('no-store'));

      final disallowed = await _sendReq(client, 'DELETE', url('/api/web/state'));
      expect(disallowed.status, equals(405));

      for (final asset in const <List<String>>[
        <String>['/logo.png', 'image/png'],
        <String>['/hero-bg.jpg', 'image/jpeg'],
        <String>['/page-bg.jpg', 'image/jpeg'],
      ]) {
        final req = await client.getUrl(url(asset[0]));
        final res = await req.close();
        final bytes = await res.fold<List<int>>(<int>[], (a, b) => a..addAll(b));
        expect(res.statusCode, equals(200));
        expect(res.headers.contentType?.mimeType, equals(asset[1]));
        expect(bytes.length, greaterThan(1000));
      }
    });

    test('enforces authentication, CSRF on login/actions, Origin checks, Safe-Mode, diff timeline & logout', () async {
      // 1. Unauthenticated state is rejected
      final unauth = await _sendReq(client, 'GET', url('/api/web/state'));
      expect(unauth.status, equals(401));

      // 2. Bootstrap pre-login CSRF cookie
      final authBoot = await _sendReq(client, 'GET', url('/api/web/auth'));
      expect(authBoot.status, equals(200));
      expect(authBoot.json['authenticated'], isFalse);
      final preCsrf = authBoot.json['csrfToken'] as String;
      expect(preCsrf, isNotEmpty);

      // 3. Login without CSRF header fails (403)
      final noCsrfLogin = await _sendReq(
        client,
        'POST',
        url('/api/web/login'),
        cookies: authBoot.cookies,
        headers: const <String, String>{'content-type': 'application/json'},
        body: jsonEncode(<String, String>{'secret': 'correct-horse-battery-staple'}),
      );
      expect(noCsrfLogin.status, equals(403));

      // 4. Cross-origin login fails (403)
      final crossOrigin = await _sendReq(
        client,
        'POST',
        url('/api/web/login'),
        cookies: authBoot.cookies,
        headers: <String, String>{
          'content-type': 'application/json',
          'x-csrf-token': preCsrf,
          'origin': 'https://evil.example',
        },
        body: jsonEncode(<String, String>{'secret': 'correct-horse-battery-staple'}),
      );
      expect(crossOrigin.status, equals(403));

      // 5. Wrong password fails (401)
      final badPass = await _sendReq(
        client,
        'POST',
        url('/api/web/login'),
        cookies: authBoot.cookies,
        headers: <String, String>{
          'content-type': 'application/json',
          'x-csrf-token': preCsrf,
        },
        body: jsonEncode(<String, String>{'secret': 'wrong-password'}),
      );
      expect(badPass.status, equals(401));

      // 6. Valid login succeeds and issues HttpOnly SameSite=Strict session cookie + fresh CSRF
      final okLogin = await _sendReq(
        client,
        'POST',
        url('/api/web/login'),
        cookies: authBoot.cookies,
        headers: <String, String>{
          'content-type': 'application/json',
          'x-csrf-token': preCsrf,
        },
        body: jsonEncode(<String, String>{'secret': 'correct-horse-battery-staple'}),
      );
      expect(okLogin.status, equals(200));
      final sessionCsrf = okLogin.json['csrfToken'] as String;
      expect(sessionCsrf, isNot(equals(preCsrf)));
      final setCookieRaw = okLogin.headers[HttpHeaders.setCookieHeader]?.join('\n') ?? '';
      expect(setCookieRaw, contains('HttpOnly'));
      expect(setCookieRaw, contains('SameSite=Strict'));
      final sessionCookies = okLogin.cookies.where((c) => c.value.isNotEmpty).toList();

      // 7. POST /api/web/scan without CSRF fails; with valid CSRF succeeds
      final scanNoCsrf = await _sendReq(client, 'POST', url('/api/web/scan'), cookies: sessionCookies);
      expect(scanNoCsrf.status, equals(403));

      final scan1 = await _sendReq(
        client,
        'POST',
        url('/api/web/scan'),
        cookies: sessionCookies,
        headers: <String, String>{'x-csrf-token': sessionCsrf},
      );
      expect(scan1.status, equals(200));
      expect(scan1.json['hostCount'], equals(3));
      expect(scan1.json['safeModeCount'], equals(1)); // Star Micronics protected; Apple CUPS TCP/631 NOT flagged
      expect(scan1.json['bridge']['enabled'], isTrue);
      expect((scan1.json['bridge']['qr']['rows'] as List).length, greaterThanOrEqualTo(21));

      // 8. Second scan with 1 joined host + 1 IP shift records diff events & persists web_events.jsonl
      backend.hosts = <Map<String, dynamic>>[
        backend.hosts[0],
        <String, dynamic>{...backend.hosts[1], 'ip': '192.168.50.99'}, // IP drift for Star printer
        backend.hosts[2],
        <String, dynamic>{
          'ip': '192.168.50.45',
          'mac': 'AA:BB:CC:DD:EE:FF',
          'vendor': 'Raspberry Pi Trading Ltd',
          'hostname': 'pi-bridge.lan',
          'latencyMs': 0.9,
          'openPorts': <int>[22],
        },
      ];
      final scan2 = await _sendReq(
        client,
        'POST',
        url('/api/web/scan'),
        cookies: sessionCookies,
        headers: <String, String>{'x-csrf-token': sessionCsrf},
      );
      expect(scan2.status, equals(200));
      final events = (scan2.json['events'] as List).cast<Map<String, dynamic>>();
      expect(events.any((e) => e['kind'] == 'joined' && e['ip'] == '192.168.50.45'), isTrue);
      expect(events.any((e) => e['kind'] == 'ip_changed' && e['previousIp'] == '192.168.50.14'), isTrue);
      expect(await File('${tempDir.path}/web_events.jsonl').exists(), isTrue);

      // 9. Async scan endpoint returns 202 Accepted with live scanProgress metadata
      final asyncScan = await _sendReq(
        client,
        'POST',
        url('/api/web/scan?async=1'),
        cookies: sessionCookies,
        headers: <String, String>{'x-csrf-token': sessionCsrf},
      );
      expect(asyncScan.status, equals(202));
      expect(asyncScan.json['scanProgress'], isA<Map<String, dynamic>>());

      // 10. Clear events history works
      final cleared = await _sendReq(
        client,
        'POST',
        url('/api/web/events/clear'),
        cookies: sessionCookies,
        headers: <String, String>{'x-csrf-token': sessionCsrf},
      );
      expect(cleared.status, equals(200));
      expect((cleared.json['events'] as List), isEmpty);

      // 10. Logout immediately invalidates the server-side session
      final logout = await _sendReq(
        client,
        'POST',
        url('/api/web/logout'),
        cookies: sessionCookies,
        headers: <String, String>{'x-csrf-token': sessionCsrf},
      );
      expect(logout.status, equals(200));

      final afterLogout = await _sendReq(client, 'GET', url('/api/web/state'), cookies: sessionCookies);
      expect(afterLogout.status, equals(401));
    });

    test('rate limits repeated failed login attempts (429)', () async {
      final boot = await _sendReq(client, 'GET', url('/api/web/auth'));
      final csrf = boot.json['csrfToken'] as String;
      for (int i = 0; i < 5; i++) {
        final r = await _sendReq(
          client,
          'POST',
          url('/api/web/login'),
          cookies: boot.cookies,
          headers: <String, String>{'content-type': 'application/json', 'x-csrf-token': csrf},
          body: jsonEncode(<String, String>{'secret': 'bad-$i'}),
        );
        expect(r.status, equals(401));
      }
      final limited = await _sendReq(
        client,
        'POST',
        url('/api/web/login'),
        cookies: boot.cookies,
        headers: <String, String>{'content-type': 'application/json', 'x-csrf-token': csrf},
        body: jsonEncode(<String, String>{'secret': 'bad-4'}),
      );
      expect(limited.status, equals(429));
    });

    test('rejects URL query credentials, non-JSON login, and env-managed password mutation', () async {
      final querySecret = await _sendReq(client, 'POST', url('/api/web/login?secret=abc'));
      expect(querySecret.status, equals(400));

      final boot = await _sendReq(client, 'GET', url('/api/web/auth'));
      final csrf = boot.json['csrfToken'] as String;
      final wrongCt = await _sendReq(
        client,
        'POST',
        url('/api/web/login'),
        cookies: boot.cookies,
        headers: <String, String>{'content-type': 'text/plain', 'x-csrf-token': csrf},
        body: '{"secret":"correct-horse-battery-staple"}',
      );
      expect(wrongCt.status, equals(415));

      final login = await _sendReq(
        client,
        'POST',
        url('/api/web/login'),
        cookies: boot.cookies,
        headers: <String, String>{'content-type': 'application/json', 'x-csrf-token': csrf},
        body: jsonEncode(<String, String>{'secret': 'correct-horse-battery-staple'}),
      );
      expect(login.status, equals(200));
      final sessionCookies = login.cookies.where((c) => c.value.isNotEmpty).toList();
      final sessionCsrf = login.json['csrfToken'] as String;

      // Because `passwordSecret` was passed (simulating LANKINETIX_WEB_PASS), in-app mutation returns 409.
      final envConflict = await _sendReq(
        client,
        'POST',
        url('/api/web/password'),
        cookies: sessionCookies,
        headers: <String, String>{'content-type': 'application/json', 'x-csrf-token': sessionCsrf},
        body: jsonEncode(<String, String>{'newPassword': 'brand-new-long-password-123'}),
      );
      expect(envConflict.status, equals(409));
    });

    test('startup token sign-in can set persistent salted PBKDF2 password surviving restart & rotating sessions', () async {
      final dir = await Directory.systemTemp.createTemp('lk_web_pass_');
      final srv1 = LanKinetixWebDashboardServer(
        config: WebDashboardConfig(
          bindAddress: InternetAddress.loopbackIPv4,
          port: 0,
          configDir: dir,
          scanInterval: Duration.zero,
          requireAuth: true,
          runInitialScan: false,
        ),
        backend: backend,
      );
      await srv1.start();
      final startupToken = srv1.generatedStartupToken;
      expect(startupToken, isNotNull);
      expect(startupToken!.length, equals(24));

      final base1 = Uri.parse('http://127.0.0.1:${srv1.port}');
      final boot1 = await _sendReq(client, 'GET', base1.resolve('/api/web/auth'));
      final csrf1 = boot1.json['csrfToken'] as String;
      final login1 = await _sendReq(
        client,
        'POST',
        base1.resolve('/api/web/login'),
        cookies: boot1.cookies,
        headers: <String, String>{'content-type': 'application/json', 'x-csrf-token': csrf1},
        body: jsonEncode(<String, String>{'secret': startupToken}),
      );
      expect(login1.status, equals(200));
      final cookies1 = login1.cookies.where((c) => c.value.isNotEmpty).toList();
      final sessCsrf1 = login1.json['csrfToken'] as String;

      // Rejects short password (<12 chars)
      final tooShort = await _sendReq(
        client,
        'POST',
        base1.resolve('/api/web/password'),
        cookies: cookies1,
        headers: <String, String>{'content-type': 'application/json', 'x-csrf-token': sessCsrf1},
        body: jsonEncode(<String, String>{'newPassword': 'short123'}),
      );
      expect(tooShort.status, equals(400));

      // Sets strong persistent password & rotates session
      const chosenPassword = 'My-Ultra-Secure-Homelab-Password-2026!';
      final setOk = await _sendReq(
        client,
        'POST',
        base1.resolve('/api/web/password'),
        cookies: cookies1,
        headers: <String, String>{'content-type': 'application/json', 'x-csrf-token': sessCsrf1},
        body: jsonEncode(<String, String>{'newPassword': chosenPassword}),
      );
      expect(setOk.status, equals(200));
      expect(setOk.json['authMeta']['usingStartupToken'], isFalse);
      expect(setOk.json['authMeta']['hasPersistedPassword'], isTrue);

      // Old session cookie is immediately invalidated
      final staleCheck = await _sendReq(client, 'GET', base1.resolve('/api/web/state'), cookies: cookies1);
      expect(staleCheck.status, equals(401));

      // Verify web_auth.json never stores plaintext password
      final authFile = File('${dir.path}/web_auth.json');
      expect(await authFile.exists(), isTrue);
      final rawAuth = await authFile.readAsString();
      expect(rawAuth, isNot(contains(chosenPassword)));
      expect(rawAuth, contains('pbkdf2-hmac-sha256'));
      await srv1.stop();

      // Restart fresh server on same configDir — loads persisted password, no startup token!
      final srv2 = LanKinetixWebDashboardServer(
        config: WebDashboardConfig(
          bindAddress: InternetAddress.loopbackIPv4,
          port: 0,
          configDir: dir,
          scanInterval: Duration.zero,
          requireAuth: true,
          runInitialScan: false,
        ),
        backend: backend,
      );
      await srv2.start();
      expect(srv2.generatedStartupToken, isNull);
      expect(srv2.hasPersistedPassword, isTrue);

      final base2 = Uri.parse('http://127.0.0.1:${srv2.port}');
      final boot2 = await _sendReq(client, 'GET', base2.resolve('/api/web/auth'));
      final csrf2 = boot2.json['csrfToken'] as String;
      final login2 = await _sendReq(
        client,
        'POST',
        base2.resolve('/api/web/login'),
        cookies: boot2.cookies,
        headers: <String, String>{'content-type': 'application/json', 'x-csrf-token': csrf2},
        body: jsonEncode(<String, String>{'secret': chosenPassword}),
      );
      expect(login2.status, equals(200));

      await srv2.stop();
      await dir.delete(recursive: true);
    });

    test('optional siteName defaults to empty and sanitizes user-supplied runtime labels', () async {
      final dir = await Directory.systemTemp.createTemp('lk_web_site_name_');
      addTearDown(() async {
        if (await dir.exists()) await dir.delete(recursive: true);
      });

      expect(sanitizeWebSiteName(null), isEmpty);
      expect(sanitizeWebSiteName('   '), isEmpty);
      expect(
        sanitizeWebSiteName('  Main <script>Office\n\tVLAN 10  '),
        equals('Main script Office VLAN 10'),
      );
      expect(sanitizeWebSiteName('A' * 80).length, equals(48));

      final parsedOk = parseCliArgs(const <String>['web', '--site-name', 'Main Office — LAN']);
      expect(parsedOk.error, isNull);
      expect(parsedOk.webSiteName, equals('Main Office — LAN'));

      final parsedBad = parseCliArgs(const <String>['scan', '--site-name', 'Office']);
      expect(parsedBad.error, contains('--site-name'));

      final srv = LanKinetixWebDashboardServer(
        config: WebDashboardConfig(
          bindAddress: InternetAddress.loopbackIPv4,
          port: 0,
          configDir: dir,
          scanInterval: Duration.zero,
          requireAuth: false,
          runInitialScan: false,
          siteName: 'North Wing — VLAN 20',
        ),
        backend: backend,
      );
      await srv.start();
      final client = HttpClient();
      addTearDown(() async {
        await srv.stop();
        client.close(force: true);
      });

      final base = Uri.parse('http://127.0.0.1:${srv.port}');
      final authResp = await _sendReq(client, 'GET', base.resolve('/api/web/auth'));
      expect(authResp.status, equals(200));
      expect(authResp.json['siteName'], equals('North Wing — VLAN 20'));

      final stateResp = await _sendReq(
        client,
        'GET',
        base.resolve('/api/web/state'),
        cookies: authResp.cookies,
      );
      expect(stateResp.status, equals(200));
      expect(stateResp.json['siteName'], equals('North Wing — VLAN 20'));
    });
  });
}
