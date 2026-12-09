import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lankinetix_cli/bridge/bridge_cli.dart';
import 'package:lankinetix_cli/bridge/bridge_credentials.dart';
import 'package:lankinetix_cli/bridge/bridge_server.dart';
import 'package:lankinetix_cli/bridge/platform_parsers.dart';
import 'package:lankinetix_cli/bridge/system_probes.dart';
import 'package:lankinetix_cli/cli/mcp_server.dart';
import 'package:lankinetix_cli/cli/standalone_cli.dart';
import 'package:lankinetix_cli/bridge/site_survey_store.dart';
import 'package:lankinetix_cli/shared/bridge_protocol.dart';
import 'package:lankinetix_cli/shared/commercial_audit_report.dart';
import 'package:lankinetix_cli/shared/floorplan_heatmap.dart';
import 'package:lankinetix_cli/shared/safe_mode_catalog.dart';
import 'package:test/test.dart';

class _TestArpReader implements ArpReader {
  @override
  Future<List<ArpEntry>> read() async => const [];
}

class _TestGwResolver implements GatewayResolver {
  @override
  Future<GatewayInfo> resolve() async => const GatewayInfo(ip: '192.168.1.1', interface: 'en0');
}

class _TestWifiScanner implements WifiScanner {
  @override
  Future<WifiScanResult> scan() async => WifiScanResult(supported: false, source: 'test');
}

void main() {
  group('parseCliArgs', () {
    test('parses global flags, NO_COLOR env, and command-specific flags', () {
      final p1 = parseCliArgs(
        ['--no-color', 'export', '--venue', 'Main Lobby', '--out', './out', '--current-only', '--json'],
      );
      expect(p1.error, isNull);
      expect(p1.routeToBridge, isFalse);
      expect(p1.command, 'export');
      expect(p1.venue, 'Main Lobby');
      expect(p1.outDir, './out');
      expect(p1.currentOnly, isTrue);
      expect(p1.json, isTrue);
      expect(p1.noColor, isTrue);

      final p2 = parseCliArgs(['scan'], env: {'NO_COLOR': '1'});
      expect(p2.error, isNull);
      expect(p2.command, 'scan');
      expect(p2.noColor, isTrue);

      final p3 = parseCliArgs(['diff', '--no-save', '--config-dir=/tmp/lk-cfg']);
      expect(p3.error, isNull);
      expect(p3.command, 'diff');
      expect(p3.noSave, isTrue);
      expect(p3.configDir, '/tmp/lk-cfg');

      final p4 = parseCliArgs(['wol', 'AA:BB:CC:DD:EE:FF', '--broadcast', '192.168.1.255', '--port', '7']);
      expect(p4.error, isNull);
      expect(p4.command, 'wol');
      expect(p4.positionals, ['AA:BB:CC:DD:EE:FF']);
      expect(p4.wolBroadcast, '192.168.1.255');
      expect(p4.wolPort, 7);

      final p5 = parseCliArgs(['wifi', '--config-dir', 'scan']);
      expect(p5.error, isNull);
      expect(p5.routeToBridge, isFalse);
      expect(p5.command, 'wifi');
      expect(p5.configDir, 'scan');
    });

    test('rejects invalid flags and cross-command option misuse', () {
      expect(parseCliArgs(['scan', '--bogus']).error, isNotNull);
      expect(parseCliArgs(['scan', '--no-save']).error, isNotNull);
      expect(parseCliArgs(['scan', '--venue', 'Office']).error, isNotNull);
      expect(parseCliArgs(['scan', '--port', '9']).error, isNotNull);
      expect(parseCliArgs(['wol', 'AA:BB:CC:DD:EE:FF', '--port', '70000']).error, isNotNull);
      expect(parseCliArgs(['--json']).error, isNotNull);
    });

    test('routes bridge keywords and direct bridge flags cleanly to runBridgeCli', () {
      final b1 = parseCliArgs(['bridge', '--port', '8788']);
      expect(b1.routeToBridge, isTrue);
      expect(b1.bridgeArgs, ['--port', '8788']);

      final b2 = parseCliArgs(['--bridge', '--rotate-token']);
      expect(b2.routeToBridge, isTrue);
      expect(b2.bridgeArgs, ['--rotate-token']);

      final b3 = parseCliArgs(['--port', '8788', '--bind', '127.0.0.1']);
      expect(b3.routeToBridge, isTrue);
      expect(b3.bridgeArgs, ['--port', '8788', '--bind', '127.0.0.1']);

      final interactiveCustomDir = parseCliArgs(['--config-dir', '/tmp/lk-interactive']);
      expect(interactiveCustomDir.routeToBridge, isFalse);
      expect(interactiveCustomDir.command, isEmpty);
      expect(interactiveCustomDir.configDir, '/tmp/lk-interactive');
      expect(interactiveCustomDir.error, isNull);

      final b4 = parseCliArgs(['bridge', '--config-dir', '/tmp/lk-bridge-only']);
      expect(b4.routeToBridge, isTrue);
      expect(b4.bridgeArgs, ['--config-dir', '/tmp/lk-bridge-only']);

      final b5 = parseCliArgs(['--bind', '127.0.0.1', '--config-dir', '/tmp/lk-bridge-only']);
      expect(b5.routeToBridge, isTrue);
      expect(b5.bridgeArgs, ['--bind', '127.0.0.1', '--config-dir', '/tmp/lk-bridge-only']);
    });
  });

  group('oui command', () {
    test('resolves real Apple IEEE OUI from bundled compressed DB in clean JSON', () async {
      final out = StringBuffer();
      final err = StringBuffer();
      final code = await runStandaloneCli(
        ['oui', '00:03:93:11:22:33', '02:11:22:33:44:55', '--json'],
        out: out,
        err: err,
      );
      expect(code, 0, reason: 'stderr: $err');
      expect(out.toString(), isNot(contains('\x1B[')));

      final decoded = jsonDecode(out.toString()) as Map<String, dynamic>;
      expect(decoded['databasePrefixes'] as int, greaterThan(40000));
      final results = (decoded['results'] as List).cast<Map<String, dynamic>>();
      expect(results, hasLength(2));

      expect(results[0]['mac'], '00:03:93:11:22:33');
      expect((results[0]['vendor'] as String).toLowerCase(), contains('apple'));
      expect(results[0]['isLocallyAdministered'], isFalse);

      expect(results[1]['mac'], '02:11:22:33:44:55');
      expect(results[1]['isLocallyAdministered'], isTrue);
      expect(results[1]['universalMac'], '00:11:22:33:44:55');
    });

    test('rejects missing or invalid MAC addresses with exit code 2', () async {
      final err1 = StringBuffer();
      expect(await runStandaloneCli(['oui'], out: StringBuffer(), err: err1), 2);

      final err2 = StringBuffer();
      expect(await runStandaloneCli(['oui', 'not-a-mac'], out: StringBuffer(), err: err2), 2);
    });
  });

  group('Wake-on-LAN helpers & validation', () {
    test('buildWakeOnLanMagicPacket constructs 102-byte magic frame and rejects unsafe MACs', () {
      final pkt = buildWakeOnLanMagicPacket('aa-bb-cc-dd-ee-ff');
      expect(pkt, isNotNull);
      expect(pkt!.length, 102);
      expect(pkt.sublist(0, 6), [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
      for (int rep = 0; rep < 16; rep++) {
        expect(pkt.sublist(6 + rep * 6, 12 + rep * 6), [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
      }

      expect(buildWakeOnLanMagicPacket('00:00:00:00:00:00'), isNull);
      expect(buildWakeOnLanMagicPacket('FF:FF:FF:FF:FF:FF'), isNull);
      expect(buildWakeOnLanMagicPacket('01:00:5E:00:00:FB'), isNull);
      expect(buildWakeOnLanMagicPacket('invalid'), isNull);
    });

    test('isAllowedWolBroadcastTarget restricts targets to LAN/broadcast only', () {
      expect(isAllowedWolBroadcastTarget('255.255.255.255'), isTrue);
      expect(isAllowedWolBroadcastTarget('192.168.1.255'), isTrue);
      expect(isAllowedWolBroadcastTarget('10.0.0.255'), isTrue);
      expect(isAllowedWolBroadcastTarget('172.16.255.255'), isTrue);
      expect(isAllowedWolBroadcastTarget('169.254.255.255'), isTrue);

      expect(isAllowedWolBroadcastTarget('8.8.8.8'), isFalse);
      expect(isAllowedWolBroadcastTarget('1.1.1.1'), isFalse);
      expect(isAllowedWolBroadcastTarget('127.0.0.1'), isFalse);
      expect(isAllowedWolBroadcastTarget('0.0.0.0'), isFalse);
    });

    test('wol CLI rejects bad MACs, public WAN broadcast targets, and bad ports with code 2', () async {
      expect(
        await runStandaloneCli(['wol', 'invalid-mac'], out: StringBuffer(), err: StringBuffer()),
        2,
      );
      expect(
        await runStandaloneCli(
          ['wol', 'AA:BB:CC:DD:EE:FF', '--broadcast', '8.8.8.8'],
          out: StringBuffer(),
          err: StringBuffer(),
        ),
        2,
      );
      expect(
        await runStandaloneCli(
          ['wol', 'AA:BB:CC:DD:EE:FF', '--port', '0'],
          out: StringBuffer(),
          err: StringBuffer(),
        ),
        2,
      );
      expect(
        await runStandaloneCli(
          ['wol', 'AA:BB:CC:DD:EE:FF', '--port', '70000'],
          out: StringBuffer(),
          err: StringBuffer(),
        ),
        2,
      );
    });
  });

  group('computeLanHostDiff', () {
    test('detects added, removed, ipChanged, and unchanged hosts by normalized MAC', () {
      final previous = <Map<String, dynamic>>[
        {'ip': '192.168.1.1', 'mac': 'AA:BB:CC:00:00:01', 'hostname': 'gateway'},
        {'ip': '192.168.1.10', 'mac': 'AA:BB:CC:00:00:10', 'hostname': 'printer'},
        {'ip': '192.168.1.20', 'mac': 'AA:BB:CC:00:00:20', 'hostname': 'laptop'},
      ];
      final current = <Map<String, dynamic>>[
        {'ip': '192.168.1.1', 'mac': 'aa-bb-cc-00-00-01', 'hostname': 'gateway'},
        {'ip': '192.168.1.44', 'mac': 'AA:BB:CC:00:00:20', 'hostname': 'laptop'},
        {'ip': '192.168.1.55', 'mac': 'AA:BB:CC:00:00:55', 'hostname': 'nas'},
      ];

      final diff = computeLanHostDiff(previous, current);
      expect(diff.unchangedCount, 1);
      expect(diff.added.map((h) => h['ip']), ['192.168.1.55']);
      expect(diff.removed.map((h) => h['ip']), ['192.168.1.10']);
      expect(diff.ipChanged, hasLength(1));
      expect(diff.ipChanged.first.mac, 'AA:BB:CC:00:00:20');
      expect(diff.ipChanged.first.previousIp, '192.168.1.20');
      expect(diff.ipChanged.first.currentIp, '192.168.1.44');
    });
  });

  group('profile command & symlink safety', () {
    test('profile list and profile clear inspect and remove isolated site_profile.json', () async {
      final tmpDir = await Directory.systemTemp.createTemp('lk_profile_test_');
      addTearDown(() => tmpDir.delete(recursive: true));

      final profileFile = File('${tmpDir.path}/site_profile.json');
      await profileFile.writeAsString(jsonEncode({
        'schema': 'lankinetix.site_profile.v3',
        'subnets': [
          {
            'subnetCidr': '192.168.10.0/24',
            'gatewayIp': '192.168.10.1',
            'gatewayMac': 'AA:BB:CC:DD:EE:01',
            'clientIsolationDetected': false,
            'scannedAt': '2026-11-21T10:00:00Z',
            'hosts': [
              {'ip': '192.168.10.1', 'mac': 'AA:BB:CC:DD:EE:01'},
            ],
          },
        ],
      }));

      final listOut = StringBuffer();
      expect(
        await runStandaloneCli(
          ['profile', 'list', '--config-dir', tmpDir.path, '--json'],
          out: listOut,
          err: StringBuffer(),
        ),
        0,
      );
      final listJson = jsonDecode(listOut.toString()) as Map<String, dynamic>;
      expect(listJson['exists'], isTrue);
      expect(listJson['subnetCount'], 1);
      expect((listJson['subnets'] as List).first['subnetCidr'], '192.168.10.0/24');

      final clearOut = StringBuffer();
      expect(
        await runStandaloneCli(
          ['profile', 'clear', '--config-dir', tmpDir.path, '--json'],
          out: clearOut,
          err: StringBuffer(),
        ),
        0,
      );
      final clearJson = jsonDecode(clearOut.toString()) as Map<String, dynamic>;
      expect(clearJson['cleared'], isTrue);
      expect(clearJson['existed'], isTrue);
      expect(await profileFile.exists(), isFalse);

      final listAfter = StringBuffer();
      expect(
        await runStandaloneCli(
          ['profile', '--config-dir', tmpDir.path, '--json'],
          out: listAfter,
          err: StringBuffer(),
        ),
        0,
      );
      final afterJson = jsonDecode(listAfter.toString()) as Map<String, dynamic>;
      expect(afterJson['exists'], isFalse);
      expect(afterJson['subnetCount'], 0);
      expect(afterJson['subnets'], isEmpty);
    });

    test('refuses symlinked site_profile.json on list and clear without deleting target', () async {
      final tmpDir = await Directory.systemTemp.createTemp('lk_profile_symlink_');
      addTearDown(() => tmpDir.delete(recursive: true));

      final victim = File('${tmpDir.path}/victim.json');
      await victim.writeAsString('{"subnets": []}');
      final link = Link('${tmpDir.path}/site_profile.json');
      await link.create(victim.path);

      final err1 = StringBuffer();
      expect(
        await runStandaloneCli(
          ['profile', 'list', '--config-dir', tmpDir.path],
          out: StringBuffer(),
          err: err1,
        ),
        1,
      );
      expect(err1.toString(), contains('Refusing symlinked'));

      final err2 = StringBuffer();
      expect(
        await runStandaloneCli(
          ['profile', 'clear', '--config-dir', tmpDir.path],
          out: StringBuffer(),
          err: err2,
        ),
        1,
      );
      expect(await victim.exists(), isTrue);
    });
  });

  group('export & report safety', () {
    test('resolveSafeExportDirectory creates nested dirs and refuses symlinks', () async {
      final tmpDir = await Directory.systemTemp.createTemp('lk_export_dir_');
      addTearDown(() => tmpDir.delete(recursive: true));

      final nested = '${tmpDir.path}/sub/reports';
      final resolved = await resolveSafeExportDirectory(nested);
      expect(await resolved.exists(), isTrue);

      final symPath = '${tmpDir.path}/sym_out';
      await Link(symPath).create(resolved.path);
      await expectLater(
        resolveSafeExportDirectory(symPath),
        throwsA(isA<BridgeSecurityException>()),
      );
    });

    test('sanitizes venue title, escapes HTML, preserves CSP hash, and excludes white-label branding', () {
      final safeVenue = sanitizeVenueTitle('Client <script>alert(1)</script>\n\rLobby');
      expect(safeVenue, isNot(contains('\n')));
      expect(safeVenue, isNot(contains('\r')));

      final html = CommercialAuditReportBuilder.renderHtmlReport(
        venueTitle: safeVenue,
        platformLabel: 'LanKinetix Standalone CLI v3.2.3',
        subnets: [
          SubnetAuditSnapshot(
            subnetCidr: '192.168.1.0/24',
            gatewayIp: '192.168.1.1',
            scannedAt: DateTime.utc(2026, 11, 21),
            hosts: const [
              {'ip': '192.168.1.1', 'mac': 'AA:BB:CC:DD:EE:01', 'vendor': 'TP-Link'},
            ],
          ),
        ],
      );

      expect(html, isNot(contains('<script>alert(1)</script>')));
      expect(html, contains('&lt;script&gt;alert(1)'));
      expect(
        html,
        contains("script-src 'sha256-9RceoiyiqChVyRw7K+yG0Zi9oXj9mf47gv8Tw7S+Cko='"),
      );
      expect(html, contains('ASAI // AFFINITY SMART AI • LANKINETIX COMMERCIAL AUDIT'));
    });

    test('counts HP Inc. + TCP/631 printer in Safe-Mode KPI while excluding Apple CUPS TCP/631 & HP laptops', () {
      final html = CommercialAuditReportBuilder.renderHtmlReport(
        venueTitle: 'The Victoria',
        platformLabel: 'LanKinetix Standalone CLI v3.2.3',
        subnets: [
          SubnetAuditSnapshot(
            subnetCidr: '192.168.0.0/24',
            ssid: 'The Victoria',
            gatewayIp: '192.168.0.1',
            scannedAt: DateTime.utc(2026, 11, 22),
            hosts: const [
              {
                'ip': '192.168.0.60',
                'mac': '00:68:EB:6F:40:3A',
                'vendor': 'HP Inc.',
                'hostname': 'HP0068EB6F403A',
                'displayName': 'HP6F403A (HP Inc.)',
                'openPorts': [80, 443, 631],
                'latencyMs': 2.0,
              },
              {
                'ip': '192.168.0.174',
                'mac': '88:63:DF:CA:DC:E9',
                'vendor': 'Apple, Inc.',
                'displayName': 'Apple, Inc. (192.168.0.174)',
                'openPorts': [631],
                'latencyMs': 2.0,
              },
              {
                'ip': '192.168.0.99',
                'mac': '10:20:30:40:50:60',
                'vendor': 'HP Inc.',
                'hostname': 'DESKTOP-HP01',
                'displayName': 'DESKTOP-HP01',
                'openPorts': [80, 443],
                'latencyMs': 3.0,
              },
            ],
          ),
        ],
      );

      expect(
        html,
        contains('<div class="kpi-value">1</div>\n        <div class="kpi-label">Safe-Mode Printers &amp; POS</div>'),
      );
      expect(html, contains('HP0068EB6F403A • HP6F403A (HP Inc.) <span class="badge">SAFE LOCK</span>'));
      expect(html, isNot(contains('Apple, Inc. (192.168.0.174) <span class="badge">SAFE LOCK</span>')));
      expect(html, isNot(contains('DESKTOP-HP01 <span class="badge">SAFE LOCK</span>')));
      expect(html, contains('<svg class="topo-svg"'));
      expect(html, contains('break-before: avoid;'));
      expect(html, contains('<div class="table-scroll">'));
    });

    test('labels Desktop Bridge Tier-1 nodes accurately and keeps client MacBooks in Tier-2', () {
      final html = CommercialAuditReportBuilder.renderHtmlReport(
        venueTitle: 'The Victoria',
        platformLabel: 'LanKinetix Standalone CLI v3.2.3',
        subnets: [
          SubnetAuditSnapshot(
            subnetCidr: '192.168.0.0/24',
            ssid: 'The Victoria',
            gatewayIp: '192.168.0.1',
            scannedAt: DateTime.utc(2026, 11, 22),
            hosts: const [
              {'ip': '192.168.0.1', 'mac': '8C:9A:8F:12:CF:B7', 'vendor': 'Sagemcom'},
              {
                'ip': '192.168.0.229',
                'mac': 'A8:BE:27:CB:5D:DC',
                'vendor': 'Apple, Inc.',
                'hostname': 'Patricks-iMac-2',
                'category': 'desktopBridge',
                'isBridgeHost': true,
                'openPorts': [8787],
              },
              {
                'ip': '192.168.1.44',
                'mac': 'DC:A6:32:11:22:44',
                'vendor': 'Apple, Inc.',
                'hostname': 'MacBookPro.cable.virginm.net',
                'category': 'desktopBridge',
              },
              {
                'ip': '192.168.0.18',
                'mac': '60:84:4E:0C:89:9A',
                'vendor': 'TP-Link',
                'hostname': 'RE550',
                'category': 'meshOrExtender',
                'l2ClientCount': 1,
              },
            ],
          ),
        ],
      );

      expect(html, contains('192.168.0.229 • Desktop Bridge'));
      expect(html, contains('192.168.0.18 • Extender &#47; Mesh'));
      expect(html, contains('192.168.1.44 • Apple, Inc.'));
      expect(html, isNot(contains('192.168.1.44 • Desktop Bridge')));
      expect(html, isNot(contains('192.168.1.44 • Extender')));
      expect(
        RegExp(
          r'<rect class="topo-node-host"[^>]*/>\s*<text class="topo-title"[^>]*>[^<]*MacBookPro[^<]*</text>\s*<text class="topo-sub"[^>]*>192\.168\.1\.44 • Apple, Inc\.</text>',
        ).hasMatch(html),
        isTrue,
      );
    });

    test('renders 3-tier evidence classification, MAC provenance, topology confidence note & scope disclaimer', () {
      final snap = SubnetAuditSnapshot(
        subnetCidr: '192.168.0.0/24',
        ssid: 'The Victoria',
        gatewayIp: '192.168.0.1',
        scannedAt: DateTime.utc(2026, 11, 23, 9, 15, 30),
        scanDurationMs: 2450,
        discoveryMethods: const ['Kernel L2 ARP', 'Safe TCP/ICMP Probe', 'Gateway DNS PTR'],
        hosts: const [
          {
            'ip': '192.168.0.1',
            'mac': '8C:9A:8F:12:CF:B7',
            'macSource': 'ARP_kernel',
            'discoveryMethod': 'Active Probe + L2 ARP',
            'isGateway': true,
            'vendor': 'Sagemcom',
            'latencyMs': 2.0,
          },
          {
            'ip': '192.168.0.100',
            'mac': '60:84:4E:0C:89:9A',
            'macSource': 'ARP_kernel',
            'vendor': 'TP-Link Systems Inc.',
            'latencyMs': 0,
            'openPorts': <int>[],
          },
          {
            'ip': '192.168.0.44',
            'mac': '',
            'macSource': 'Unresolved_Standalone',
            'vendor': 'Unresolved',
            'hostname': 'MacBookPro.cable.virginm.net',
            'latencyMs': 0,
            'openPorts': <int>[],
          },
          {
            'ip': '192.168.0.48',
            'mac': '02:00:5E:00:53:48',
            'realHardwareMac': '00:00:5E:00:53:48',
            'macSource': 'ARP_bridge',
            'vendor': 'Ingenico Group',
            'latencyMs': 6.4,
            'parentNodeIp': '192.168.0.18',
          },
          {
            'ip': '192.168.0.18',
            'mac': '58:04:4F:00:11:22',
            'macSource': 'ARP_kernel',
            'vendor': 'TP-Link',
            'category': 'meshOrExtender',
            'l2ClientCount': 1,
            'latencyMs': 3.5,
          },
        ],
      );

      final roundTripped = SubnetAuditSnapshot.fromJson(snap.toJson());
      expect(roundTripped.scanDurationMs, equals(2450));
      expect(roundTripped.discoveryMethods, equals(const ['Kernel L2 ARP', 'Safe TCP/ICMP Probe', 'Gateway DNS PTR']));

      final summary = CommercialAuditReportBuilder.summarizeAudit([roundTripped]);
      expect(summary['hostCount'], equals(5));
      expect(summary['verifiedHostCount'], equals(4));
      expect(summary['l2IdentifiedCount'], equals(4));
      expect(summary['activelyResponsiveCount'], equals(3));
      expect(summary['passiveObservationCount'], equals(1));

      final html = CommercialAuditReportBuilder.renderHtmlReport(
        venueTitle: 'Evidence Provenance Test',
        platformLabel: 'LanKinetix Standalone CLI v3.2.3',
        subnets: [roundTripped],
      );

      expect(html, contains('2D Discovered &amp; Inferred Network Topology'));
      expect(html, contains('Topology Confidence Note:'));
      expect(html, contains('Observed L2 Parent Link (Proxy-MAC / Extender)'));
      expect(html, contains('Inferred L3 Gateway Link'));
      expect(html, contains('Isolated Guest Subnets / SSIDs'));
      expect(html, contains('No L2 MAC Observed'));
      expect(html, contains('Passive &#47; DNS Observed'));
      expect(html, contains('Gateway DNS PTR &#47; Hostname'));
      expect(html, contains('Kernel ARP'));
      expect(html, contains('Extender Proxy LAA'));
      expect(html, contains('2.5 s'));
      expect(html, contains('Audit Scope &amp; Hardware Safe-Mode Note:'));
      expect(html, isNot(contains('Passive Multicast')));
    });
  });

  group('help, version, bridge help & no-color flags', () {
    test('--help, --version, and --bridge --help exit 0 and --no-color omits ANSI', () async {
      final helpOut = StringBuffer();
      expect(
        await runStandaloneCli(['--help', '--no-color'], out: helpOut, err: StringBuffer()),
        0,
      );
      expect(helpOut.toString(), contains('profile [list|clear]'));
      expect(helpOut.toString(), isNot(contains('\x1B[')));

      final verOut = StringBuffer();
      expect(
        await runStandaloneCli(['--version'], out: verOut, err: StringBuffer()),
        0,
      );
      expect(verOut.toString(), contains('3.2.7'));

      final bridgeHelpOut = StringBuffer();
      expect(
        await runStandaloneCli(['--bridge', '--help'], out: bridgeHelpOut, err: StringBuffer()),
        0,
      );
      expect(bridgeHelpOut.toString(), contains('LanKinetix Desktop Bridge'));
    });
  });

  group('CLI BridgeServer /api/survey handoff', () {
    test('rejects unauthenticated access (401) and persists signed POST/GET /api/survey on 127.0.0.1:0', () async {
      final tmp = await Directory.systemTemp.createTemp('lankinetix_cli_survey_');
      await ensurePrivateDir(tmp);
      final token = await loadOrCreateToken(tmp);
      final server = BridgeServer(
        config: BridgeConfig(
          token: token,
          configDir: tmp,
          bindAddress: InternetAddress.loopbackIPv4,
          httpPort: 0,
          udpPort: null,
          advertisedIp: '192.168.1.25',
          hostname: 'cli-bridge',
          platformName: 'macos',
        ),
        arpReader: _TestArpReader(),
        gateway: _TestGwResolver(),
        wifiScanner: _TestWifiScanner(),
        log: (_) {},
      );
      await server.start();
      final client = HttpClient();
      try {
        Uri urlFor(String p) => Uri(scheme: 'http', host: '127.0.0.1', port: server.httpPort, path: p);

        final unauthReq = await client.getUrl(urlFor(BridgeProtocol.pathSurvey));
        final unauthResp = await unauthReq.close();
        expect(unauthResp.statusCode, HttpStatus.unauthorized);
        await unauthResp.drain<void>();

        final payload = utf8.encode(jsonEncode({
          'schema': BridgeProtocol.siteProjectSchema,
          'projectName': 'CLI Bridge Test',
          'sourcePlatform': 'android',
          'zoneSurveyWaypoints': [
            {'zoneName': 'Hallway', 'ssid': 'Office5G', 'rssiDbm': -58},
          ],
        }));
        final postReq = await client.postUrl(urlFor(BridgeProtocol.pathSurvey));
        BridgeProtocol.signRequest(
          token: token,
          method: 'POST',
          path: BridgeProtocol.pathSurvey,
          bodyBytes: payload,
        ).forEach(postReq.headers.set);
        postReq.contentLength = payload.length;
        postReq.add(payload);
        final postResp = await postReq.close();
        expect(postResp.statusCode, HttpStatus.ok);
        final postJson = jsonDecode(await utf8.decoder.bind(postResp).join()) as Map<String, dynamic>;
        expect(postJson['ok'], isTrue);
        expect(postJson['waypointCount'], equals(1));

        final getReq = await client.getUrl(urlFor(BridgeProtocol.pathSurvey));
        BridgeProtocol.signRequest(
          token: token,
          method: 'GET',
          path: BridgeProtocol.pathSurvey,
        ).forEach(getReq.headers.set);
        final getResp = await getReq.close();
        expect(getResp.statusCode, HttpStatus.ok);
        final getJson = jsonDecode(await utf8.decoder.bind(getResp).join()) as Map<String, dynamic>;
        expect(getJson['hasSurvey'], isTrue);
        expect((getJson['project'] as Map)['projectName'], equals('CLI Bridge Test'));
      } finally {
        client.close(force: true);
        await server.stop();
        try {
          await tmp.delete(recursive: true);
        } catch (_) {}
      }
    });
  });

  group('IPv6 neighbor parsing & Local Read-Only MCP Server (lankinetix mcp)', () {
    test('parseCliArgs handles mcp subcommand cleanly and rejects extraneous positional args', () {
      final ok = parseCliArgs(['mcp', '--config-dir', '/tmp/lk_mcp']);
      expect(ok.error, isNull);
      expect(ok.command, equals('mcp'));
      expect(ok.configDir, equals('/tmp/lk_mcp'));

      final bad = parseCliArgs(['mcp', 'unexpected']);
      expect(bad.error, isNotNull);
    });

    test('CLI parses macOS/Linux/Windows IPv6 neighbors and groups global before link-local', () {
      final mac = parseMacosNdp('2001:db8::50 a8:be:27:cb:5d:dc en0 10s S\nfe80::50%en0 a8:be:27:cb:5d:dc en0 permanent R\n');
      final lin = parseLinuxIp6Neigh('fe80::1 dev eth0 lladdr 8c:9a:8f:12:cf:b7 REACHABLE\nfe80::bad dev eth0 FAILED\n');
      final win = parseWindowsIpv6Neighbors('Interface 4: Ethernet\nfd00::99  00-68-eb-6f-40-3a  Reachable\n');
      final grouped = groupIpv6ByMac([...mac, ...lin, ...win]);
      expect(grouped['A8:BE:27:CB:5D:DC'], equals(const ['2001:db8::50', 'fe80::50']));
      expect(grouped['8C:9A:8F:12:CF:B7'], equals(const ['fe80::1']));
      expect(grouped['00:68:EB:6F:40:3A'], equals(const ['fd00::99']));
    });

    test('LanKinetixMcpServer serves all 7 read-only tools over JSON-RPC 2.0 without secret leaks or disk writes', () async {
      final tmp = await Directory.systemTemp.createTemp('lankinetix_mcp_test_');
      try {
        await ensurePrivateDir(tmp);
        final secretFile = File('${tmp.path}${Platform.pathSeparator}bridge_token.json');
        await secretFile.writeAsString('{"token":"SUPER_SECRET_SHOULD_NEVER_LEAK"}\n');

        final profileFile = File('${tmp.path}${Platform.pathSeparator}site_profile.json');
        final baselineJson = jsonEncode({
          'schema': 'lankinetix.site_profile.v3',
          'subnets': [
            {
              'subnetCidr': '10.250.250.0/24',
              'ssid': 'Clinic-LAN',
              'gatewayIp': '10.250.250.1',
              'hosts': [
                {
                  'ip': '10.250.250.1',
                  'mac': '8C:9A:8F:12:CF:B7',
                  'vendor': 'Ubiquiti Inc.',
                  'ipv6Addresses': ['fe80::1'],
                },
                {
                  'ip': '10.250.250.60',
                  'mac': '00:68:EB:6F:40:3A',
                  'vendor': 'HP Inc.',
                  'hostname': 'HP0068EB6F403A',
                  'openPorts': [631],
                },
                {
                  'ip': '10.250.250.174',
                  'mac': '88:63:DF:CA:DC:E9',
                  'vendor': 'Apple, Inc.',
                  'displayName': 'MacBook-Air',
                  'openPorts': [631],
                },
              ],
            },
          ],
        });
        await profileFile.writeAsString(baselineJson);

        final surveyFile = File('${tmp.path}${Platform.pathSeparator}${BridgeFiles.siteSurvey}');
        await surveyFile.writeAsString(jsonEncode({
          'schema': BridgeProtocol.siteProjectSchema,
          'projectName': 'Meridian MCP Venue',
          'sourcePlatform': 'macos',
          'exportedAt': '2026-11-23T10:00:00.000Z',
          'zoneSurveyWaypoints': [
            {'zoneName': 'Reception', 'ssid': 'Clinic-LAN', 'rssiDbm': -54},
            {'zoneName': 'Back Store', 'ssid': 'Clinic-LAN', 'rssiDbm': -81},
          ],
        }));

        final backend = DefaultCliMcpBackend(
          configDirOverride: tmp.path,
          interfaceDetector: () async => const LanInterface('10.250.250.5', 'en0'),
          gatewayResolver: _TestMcpGwResolver('10.250.250.1'),
          arpReader: _TestMcpArpReader(const [
            ArpEntry(ip: '10.250.250.1', mac: '8C:9A:8F:12:CF:B7', interface: 'en0'),
            ArpEntry(ip: '10.250.250.229', mac: 'A8:BE:27:CB:5D:DC', interface: 'en0'),
          ]),
          ipv6Reader: _TestMcpIpv6Reader(const [
            Ipv6NeighborEntry(ip: '2001:db8:250::229', mac: 'A8:BE:27:CB:5D:DC', interface: 'en0'),
            Ipv6NeighborEntry(ip: 'fe80::1', mac: '8C:9A:8F:12:CF:B7', interface: 'en0'),
          ]),
          wifiScanner: _TestMcpWifiScanner(
            WifiScanResult(
              supported: true,
              source: 'test_wifi',
              networks: const [
                WifiNetwork(
                  ssid: 'Clinic-LAN',
                  bssid: '00:03:93:11:22:33',
                  channel: 36,
                  frequencyMhz: 5180,
                  band: '5 GHz',
                  rssiDbm: -52,
                  security: 'WPA3',
                  isConnected: true,
                ),
                WifiNetwork(
                  ssid: 'Clinic-Guest',
                  bssid: '02:03:93:11:22:33',
                  channel: 36,
                  frequencyMhz: 5180,
                  band: '5 GHz',
                  rssiDbm: -53,
                  security: 'OPEN',
                  isConnected: false,
                ),
              ],
            ),
          ),
          enrichHosts: false,
        );

        final server = LanKinetixMcpServer(backend: backend);
        final outBuf = StringBuffer();
        await server.serveLines(
          Stream.fromIterable([
            jsonEncode({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {}}),
            jsonEncode({'jsonrpc': '2.0', 'method': 'notifications/initialized'}),
            jsonEncode({'jsonrpc': '2.0', 'id': 2, 'method': 'ping'}),
            jsonEncode({'jsonrpc': '2.0', 'id': 3, 'method': 'tools/list'}),
            jsonEncode({
              'jsonrpc': '2.0',
              'id': 4,
              'method': 'tools/call',
              'params': {'name': 'lookup_oui', 'arguments': {'mac': '00:03:93:11:22:33'}},
            }),
            jsonEncode({
              'jsonrpc': '2.0',
              'id': 5,
              'method': 'tools/call',
              'params': {'name': 'scan_subnet', 'arguments': {}},
            }),
            jsonEncode({
              'jsonrpc': '2.0',
              'id': 55,
              'method': 'tools/call',
              'params': {'name': 'scan_wifi', 'arguments': {}},
            }),
            jsonEncode({
              'jsonrpc': '2.0',
              'id': 6,
              'method': 'tools/call',
              'params': {'name': 'diff_baseline', 'arguments': {}},
            }),
            jsonEncode({
              'jsonrpc': '2.0',
              'id': 7,
              'method': 'tools/call',
              'params': {'name': 'get_site_survey', 'arguments': {}},
            }),
            jsonEncode({
              'jsonrpc': '2.0',
              'id': 8,
              'method': 'tools/call',
              'params': {'name': 'list_safe_mode_hosts', 'arguments': {}},
            }),
            jsonEncode({
              'jsonrpc': '2.0',
              'id': 9,
              'method': 'tools/call',
              'params': {'name': 'export_audit_summary', 'arguments': {'venue': 'MCP Audit Check'}},
            }),
            jsonEncode({'jsonrpc': '2.0', 'id': 10, 'method': 'nonexistent/method'}),
            jsonEncode({
              'jsonrpc': '2.0',
              'id': 11,
              'method': 'tools/call',
              'params': {'name': 'lookup_oui', 'arguments': {'mac': 'bad-mac'}},
            }),
            '{"jsonrpc":"2.0","id":12,"method":"ping","pad":"${'x' * (LanKinetixMcpServer.maxLineBytes + 32)}"}',
          ]),
          outBuf,
        );

        final rawText = outBuf.toString();
        expect(rawText, isNot(contains('SUPER_SECRET_SHOULD_NEVER_LEAK')));

        final responses = const LineSplitter()
            .convert(rawText)
            .where((l) => l.trim().isNotEmpty)
            .map((l) => jsonDecode(l) as Map<String, dynamic>)
            .toList();
        // notifications/initialized emits no response -> 13 responses total.
        expect(responses.length, equals(13));

        Map<String, dynamic> byId(int id) => responses.firstWhere((r) => r['id'] == id);
        Map<String, dynamic> toolPayload(int id) =>
            ((byId(id)['result'] as Map)['structuredContent']) as Map<String, dynamic>;

        expect(((byId(1)['result'] as Map)['serverInfo'] as Map)['name'], equals('lankinetix-local-mcp'));
        expect(byId(2)['result'], equals(isEmpty));

        final tools = ((byId(3)['result'] as Map)['tools'] as List).cast<Map>();
        expect(tools.map((t) => t['name']).toList(), equals([
          'lookup_oui',
          'scan_subnet',
          'scan_wifi',
          'diff_baseline',
          'list_safe_mode_hosts',
          'get_site_survey',
          'export_audit_summary',
        ]));

        final ouiRes = toolPayload(4);
        expect(ouiRes['vendor'], contains('Apple'));
        expect(ouiRes['isLocallyAdministered'], isFalse);

        final scanRes = toolPayload(5);
        expect(scanRes['readOnly'], isTrue);
        expect(scanRes['ipv6NeighborCount'], equals(2));
        final scanHosts = (scanRes['hosts'] as List).cast<Map>();
        final imacRow = scanHosts.firstWhere((h) => h['ip'] == '10.250.250.229');
        expect(imacRow['ipv6Addresses'], equals(const ['2001:db8:250::229']));

        final wifiRes = toolPayload(55);
        expect(wifiRes['readOnly'], isTrue);
        expect(wifiRes['supported'], isTrue);
        expect(wifiRes['networkCount'], equals(2));
        expect(wifiRes['openNetworkCount'], equals(1));
        expect(wifiRes['virtualGuestCount'], equals(1));
        final wifiNets = (wifiRes['networks'] as List).cast<Map>();
        expect(wifiNets.first['vendor'], contains('Apple'));
        expect(wifiNets.last['isVirtualGuestLaa'], isTrue);

        // Verify every tool's outputSchema required keys match actual structuredContent 1-for-1.
        final payloadByTool = <String, Map<String, dynamic>>{
          'lookup_oui': ouiRes,
          'scan_subnet': scanRes,
          'scan_wifi': wifiRes,
          'diff_baseline': toolPayload(6),
          'get_site_survey': toolPayload(7),
          'list_safe_mode_hosts': toolPayload(8),
          'export_audit_summary': toolPayload(9),
        };
        for (final tool in tools) {
          final name = tool['name'] as String;
          final inSchema = tool['inputSchema'] as Map;
          expect(inSchema['additionalProperties'], isFalse, reason: '$name inputSchema');
          final outSchema = tool['outputSchema'] as Map;
          final requiredKeys = (outSchema['required'] as List).cast<String>();
          final actual = payloadByTool[name]!;
          for (final key in requiredKeys) {
            expect(actual.containsKey(key), isTrue, reason: '$name missing outputSchema key `$key`');
          }
        }

        final diffRes = toolPayload(6);
        expect(diffRes['baselineExisted'], isTrue);
        expect(diffRes['addedCount'], equals(1)); // .229 added
        expect(diffRes['removedCount'], equals(2)); // .60 & .174 removed vs baseline
        expect(await profileFile.readAsString(), equals(baselineJson)); // read-only: baseline unchanged!

        final surveyRes = toolPayload(7);
        expect(surveyRes['hasSyncedSurvey'], isTrue);
        expect(surveyRes['projectName'], equals('Meridian MCP Venue'));
        expect((surveyRes['walkTestWaypoints'] as List).length, equals(2));

        final safeRes = toolPayload(8);
        expect(safeRes['safeModeHostCount'], equals(1)); // HP TCP/631 only; Apple CUPS TCP/631 excluded
        expect(((safeRes['hosts'] as List).first as Map)['ip'], equals('10.250.250.60'));

        final auditRes = toolPayload(9);
        expect(auditRes['venueTitle'], equals('MCP Audit Check'));
        expect(auditRes['safeModeHostCount'], equals(1));
        expect(auditRes['dualStackIpv6HostCount'], equals(1));
        expect(auditRes['walkTestZoneCount'], equals(2));
        expect(auditRes['walkTestPassCount'], equals(1));
        expect(await tmp.list().length, equals(3)); // no extra files created on disk

        expect((byId(10)['error'] as Map)['code'], equals(-32601));
        expect((byId(11)['error'] as Map)['code'], equals(-32602));
        final oversizeResp = responses.last;
        expect((oversizeResp['error'] as Map)['code'], equals(-32600));
      } finally {
        try {
          await tmp.delete(recursive: true);
        } catch (_) {}
      }
    });

    test('BridgeServer enforces signed, bounded LAN throughput endpoints on 127.0.0.1:0', () async {
      final tmp = await Directory.systemTemp.createTemp('lankinetix_cli_tput_test_');
      HttpClient? client;
      BridgeServer? server;
      try {
        await ensurePrivateDir(tmp);
        final token = await loadOrCreateToken(tmp);
        final cert = await loadOrCreateCertificate(tmp, sanIp: '127.0.0.1');
        server = BridgeServer(
          config: BridgeConfig(
            token: token,
            configDir: tmp,
            bindAddress: InternetAddress.loopbackIPv4,
            httpPort: 0,
            udpPort: 0,
            advertisedIp: '127.0.0.1',
            hostname: 'cli-tput-host',
            platformName: 'macos',
            certificate: cert,
            httpRequestsPerWindow: 200,
          ),
          arpReader: _TestArpReader(),
          gateway: _TestGwResolver(),
          wifiScanner: _TestWifiScanner(),
          log: (_) {},
        );
        await server.start();

        client = HttpClient();
        if (cert != null) {
          final pin = cert.pin;
          client.badCertificateCallback = (c, _, __) => BridgeProtocol.certMatchesPin(c.der, pin);
        }
        final scheme = cert != null ? 'https' : 'http';

        Future<({int status, List<int> bytes})> req(
          String method,
          String path, {
          Map<String, String>? query,
          List<int> body = const [],
          Map<String, String>? extraHeaders,
        }) async {
          final uri = Uri(
            scheme: scheme,
            host: '127.0.0.1',
            port: server!.httpPort,
            path: path,
            queryParameters: query,
          );
          final r = await client!.openUrl(method, uri);
          BridgeProtocol.signRequest(token: token, method: method, path: path, bodyBytes: body)
              .forEach(r.headers.set);
          extraHeaders?.forEach(r.headers.set);
          if (method == 'POST') {
            r.headers.contentType = ContentType.binary;
            r.contentLength = body.length;
            if (body.isNotEmpty) r.add(body);
          }
          final resp = await r.close();
          final buf = BytesBuilder(copy: false);
          await for (final c in resp) {
            buf.add(c);
          }
          return (status: resp.statusCode, bytes: buf.takeBytes());
        }

        final csrf = await req('GET', BridgeProtocol.pathThroughputDown,
            extraHeaders: {'origin': 'https://untrusted.example'});
        expect(csrf.status, equals(HttpStatus.forbidden));

        final huge = await req('GET', BridgeProtocol.pathThroughputDown,
            query: {'bytes': '${BridgeProtocol.maxThroughputDownloadBytes + 1}'});
        expect(huge.status, equals(HttpStatus.requestEntityTooLarge));

        final dl = await req('GET', BridgeProtocol.pathThroughputDown, query: {'bytes': '131072'});
        expect(dl.status, equals(HttpStatus.ok));
        expect(dl.bytes.length, equals(131072));

        final ul = await req('POST', BridgeProtocol.pathThroughputUp, body: Uint8List(32768));
        expect(ul.status, equals(HttpStatus.ok));
        expect((jsonDecode(utf8.decode(ul.bytes)) as Map)['receivedBytes'], equals(32768));
      } finally {
        client?.close(force: true);
        await server?.stop();
        try {
          await tmp.delete(recursive: true);
        } catch (_) {}
      }
    });

    test('FloorplanHeatmapEngine & SiteSurveyProjectSnapshot sanitize floorplan and generate strict-CSP contours', () {
      final snap = SiteSurveyProjectSnapshot.parse({
        'schema': BridgeProtocol.siteProjectSchema,
        'projectName': 'CLI Floorplan Test',
        'floorplan': {
          'title': 'Ground Floor',
          'templateId': 'hospitality_pub',
          'imageDataUri': 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=', // must be stripped!
          'pins': [
            {'id': 'p1', 'kind': 'proposed_ap', 'label': '+AP Bar', 'xNorm': 0.8, 'yNorm': 0.7, 'channel': 132},
          ],
        },
        'zoneSurveyWaypoints': [
          {'zoneName': 'Bar', 'ssid': 'PubWiFi', 'rssiDbm': -48, 'xNorm': 0.2, 'yNorm': 0.3},
          {'zoneName': 'Cellar', 'ssid': 'PubWiFi', 'rssiDbm': -84, 'xNorm': 0.55, 'yNorm': 0.3},
        ],
      });
      expect(snap, isNotNull);
      expect(snap!.floorplan, isNotNull);
      expect(snap.floorplan!['imageDataUri'], isNull);

      final fp = FloorplanSurveyData.fromJson(snap.floorplan)!;
      final wps = FloorplanHeatmapEngine.waypointsFromReportMaps(snap.zoneSurveyWaypoints);
      final grid = FloorplanHeatmapEngine.computeGrid(waypoints: wps);
      expect(
        FloorplanHeatmapEngine.extractIsoContours(
          grid: grid,
          thresholdDbm: FloorplanHeatmapEngine.passThresholdDbm,
        ),
        isNotEmpty,
      );
      final html = CommercialAuditReportBuilder.renderHtmlReport(
        venueTitle: 'Pub CLI Audit',
        platformLabel: 'LanKinetix Standalone CLI v3.2.3',
        subnets: const [],
        walkTestWaypoints: snap.zoneSurveyWaypoints,
        floorplan: fp,
      );
      expect(html, contains('<svg class="fp-svg"'));
      expect(html, contains("script-src 'sha256-9RceoiyiqChVyRw7K+yG0Zi9oXj9mf47gv8Tw7S+Cko='"));
    });

    test('multi-KB raster data URIs validate cleanly in FloorplanSurveyData and CommercialReportBranding', () {
      final largeFloorplanUri = 'data:image/jpeg;base64,/9j/4AAQ${'A' * 59990}==';
      final nearCeilingFloorplanUri = 'data:image/webp;base64,UklGRgAAAABXRUJQ${'B' * 152982}==';
      final largeLogoUri = 'data:image/png;base64,iVBORw0KGgoA${'C' * 119986}==';

      expect(FloorplanSurveyData.isSafeRasterFloorplanDataUri(largeFloorplanUri), isTrue);
      expect(FloorplanSurveyData.isSafeRasterFloorplanDataUri(nearCeilingFloorplanUri), isTrue);
      expect(
        FloorplanSurveyData.isSafeRasterFloorplanDataUri(
          'data:image/jpeg;base64,${'A' * (FloorplanSurveyData.maxRasterDataUriLength + 1)}',
        ),
        isFalse,
      );
      expect(FloorplanSurveyData.isSafeRasterFloorplanDataUri('data:image/gif;base64,AAAAAAAAAAAAAAAA'), isFalse);

      expect(CommercialReportBranding.isSafeRasterLogoDataUri(largeLogoUri), isTrue);
      expect(
        CommercialReportBranding.isSafeRasterLogoDataUri(
          'data:image/png;base64,${'C' * (CommercialReportBranding.maxRasterLogoPayloadLength + 1)}',
        ),
        isFalse,
      );
      expect(CommercialReportBranding.isSafeRasterLogoDataUri('data:image/png;base64,AAAAAAAAAAAAAAAA<svg>'), isFalse);
    });
  });

  group('CLI v3.2.3 stability regressions', () {
    test('renderLanScanHostTable handles omitted realHardwareMac and mixed numeric latency cleanly', () {
      final out = StringBuffer();
      final rows = <Map<String, dynamic>>[
        <String, dynamic>{
          'ip': '192.168.1.1',
          'mac': '8C:9A:8F:12:CF:B7',
          'vendor': 'Sagemcom',
          'hostname': 'router.lan',
          'upnpFriendlyName': 'Hub',
          'upnpModelName': 'F5394',
          'linkType': 'Gateway',
          'latencyMs': 2,
          'ipv6Addresses': ['fe80::1'],
        },
        <String, dynamic>{
          'ip': '192.168.1.44',
          'mac': '00:03:93:11:22:33',
          'vendor': '',
          'hostname': null,
          'upnpFriendlyName': '',
          'upnpModelName': '',
          'linkType': '',
          'latencyMs': null,
        },
      ];

      renderLanScanHostTable(rows, gatewayIp: '192.168.1.1', out: out, ansi: false);
      final text = out.toString();
      expect(text, contains('192.168.1.1'));
      expect(text, contains('8C:9A:8F:12:CF:B7'));
      expect(text, contains('IPv6:fe80::1'));
      expect(text, contains('2.0ms'));
      expect(text, contains('192.168.1.44'));
      expect(text, contains('Unknown OUI'));
      expect(text, isNot(contains('RealMAC:')));
    });

    test('loadSiteProfileSnapshotsSafely warns and preserves corrupt profile without overwriting', () async {
      final tmp = await Directory.systemTemp.createTemp('lankinetix_cli_corrupt_prof_');
      try {
        await ensurePrivateDir(tmp);
        final profileFile = File('${tmp.path}${Platform.pathSeparator}site_profile.json');
        const corruptRaw = '{not valid json';
        await profileFile.writeAsString(corruptRaw);

        final errBuf = StringBuffer();
        final outcome = await loadSiteProfileSnapshotsSafely(profileFile, err: errBuf);
        expect(outcome.failed, isTrue);
        expect(outcome.snapshots, isEmpty);
        expect(errBuf.toString(), contains('Warning: Could not parse'));

        final saveErr = StringBuffer();
        final saved = await saveSiteProfileSnapshotsSafely(
          tmp,
          const <SubnetAuditSnapshot>[],
          err: saveErr,
          skipDueToCorruptLoad: outcome.failed,
        );
        expect(saved, isFalse);
        expect(saveErr.toString(), contains('Skipping site_profile.json save'));
        expect(await profileFile.readAsString(), corruptRaw);

        final symPath = '${tmp.path}${Platform.pathSeparator}sym_profile.json';
        await Link(symPath).create(profileFile.path);
        await expectLater(
          loadSiteProfileSnapshotsSafely(File(symPath), err: StringBuffer()),
          throwsA(isA<BridgeSecurityException>()),
        );
      } finally {
        await tmp.delete(recursive: true);
      }
    });

    test('saveSiteProfileSnapshotsSafely logs I/O warning instead of swallowing when target dir is a regular file', () async {
      final tmp = await Directory.systemTemp.createTemp('lankinetix_cli_save_warn_');
      try {
        final regularFile = File('${tmp.path}${Platform.pathSeparator}blocked_dir');
        await regularFile.writeAsString('not-a-directory');

        final errBuf = StringBuffer();
        final saved = await saveSiteProfileSnapshotsSafely(
          Directory(regularFile.path),
          const <SubnetAuditSnapshot>[],
          err: errBuf,
        );
        expect(saved, isFalse);
        expect(errBuf.toString(), contains('Warning: Failed to save site_profile.json'));
      } finally {
        await tmp.delete(recursive: true);
      }
    });
  });

  group('CLI v3.2.3 concurrency, SafeModeCatalog & bridge_cli regressions', () {
    test('BridgeHostEnricher.enrichHostsBounded strictly bounds active probe sockets', () async {
      int activeSockets = 0;
      int peakSockets = 0;
      int totalProbes = 0;

      final enricher = BridgeHostEnricher(
        maxConcurrentHosts: 4,
        maxConcurrentSockets: 10,
        tcpProbeOverride: (ip, port, timeout) async {
          activeSockets++;
          if (activeSockets > peakSockets) peakSockets = activeSockets;
          totalProbes++;
          await Future<void>.delayed(const Duration(milliseconds: 2));
          activeSockets--;
          return port == 22;
        },
      );

      final hosts = [
        for (int i = 1; i <= 20; i++)
          ArpEntry(ip: '192.168.50.$i', mac: '00:11:22:33:44:${i.toRadixString(16).padLeft(2, '0')}'),
      ];
      final arpMap = {for (final h in hosts) h.ip: h.mac};

      final enriched = await enricher.enrichHostsBounded(hosts, arpMap);
      expect(totalProbes, 20 * BridgeHostEnricher.safeProbePorts.length);
      expect(peakSockets, greaterThan(1));
      expect(peakSockets, lessThanOrEqualTo(10));
      expect(enriched.length, 20);
      expect(enriched['192.168.50.1']!.openPorts, const [22]);
    });

    test('formatBridgeGuestHostLine renders guestVlanHosts schema and runBridgeCli honors NO_COLOR / --no-color', () async {
      final line = formatBridgeGuestHostLine(const {
        'ip': '192.168.2.15',
        'mac': 'AA:BB:CC:DD:EE:FF',
        'name': 'Guest-iPad',
        'linkType': 'Guest 5 GHz',
        'vendor': 'Apple, Inc.',
      });
      expect(line, contains('192.168.2.15'));
      expect(line, contains('AA:BB:CC:DD:EE:FF'));
      expect(line, contains('Guest-iPad'));
      expect(line, contains('[Apple, Inc.]'));
      expect(line, contains('(Guest 5 GHz)'));
      expect(line, isNot(contains('[]')));

      final envOut = StringBuffer();
      expect(
        await runStandaloneCli(['--bridge', '--help'], out: envOut, err: StringBuffer(), environment: const {'NO_COLOR': '1'}),
        0,
      );
      expect(envOut.toString(), isNot(contains('\x1B[')));
      expect(envOut.toString(), contains('--no-color'));

      final flagOut = StringBuffer();
      expect(
        await runBridgeCli(['--help', '--no-color'], out: flagOut, err: StringBuffer(), environment: const {}),
        0,
      );
      expect(flagOut.toString(), isNot(contains('\x1B[')));
    });

    test('SafeModeCatalog unifies bridge sensitive labels and audit reports while guarding Apple CUPS', () {
      for (final vendor in const ['Pantum', 'Toshiba TEC', 'Worldline']) {
        expect(BridgeHostEnricher.isSensitivePrinterOrPosLabel(vendor), isTrue);
        expect(
          CommercialAuditReportBuilder.isSafeModePrinterOrPosHost({'ip': '192.168.1.90', 'vendor': vendor}),
          isTrue,
        );
      }
      expect(SafeModeCatalog.dedicatedSafeModeVendors, containsAll(SafeModeCatalog.printerVendorKeywords));
      expect(
        CommercialAuditReportBuilder.isSafeModePrinterOrPosHost({
          'ip': '192.168.1.25',
          'vendor': 'Apple, Inc.',
          'openPorts': const [631],
        }),
        isFalse,
      );
    });
  });
}

class _TestMcpArpReader implements ArpReader {
  final List<ArpEntry> entries;
  _TestMcpArpReader(this.entries);

  @override
  Future<List<ArpEntry>> read() async => entries;
}

class _TestMcpIpv6Reader implements Ipv6NeighborReader {
  final List<Ipv6NeighborEntry> entries;
  _TestMcpIpv6Reader(this.entries);

  @override
  Future<List<Ipv6NeighborEntry>> read() async => entries;
}

class _TestMcpGwResolver implements GatewayResolver {
  final String ip;
  _TestMcpGwResolver(this.ip);

  @override
  Future<GatewayInfo> resolve() async => GatewayInfo(ip: ip, interface: 'en0');
}

class _TestMcpWifiScanner implements WifiScanner {
  final WifiScanResult result;
  _TestMcpWifiScanner(this.result);

  @override
  Future<WifiScanResult> scan() async => result;
}
