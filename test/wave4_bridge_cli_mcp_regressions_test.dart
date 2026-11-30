import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:lankinetix_cli/bridge/bridge_credentials.dart';
import 'package:lankinetix_cli/bridge/bridge_server.dart';
import 'package:lankinetix_cli/bridge/platform_parsers.dart';
import 'package:lankinetix_cli/bridge/quarantine_store.dart';
import 'package:lankinetix_cli/bridge/site_survey_store.dart';
import 'package:lankinetix_cli/bridge/system_probes.dart';
import 'package:lankinetix_cli/cli/mcp_server.dart';
import 'package:lankinetix_cli/cli/standalone_cli.dart';
import 'package:lankinetix_cli/shared/bridge_protocol.dart';
import 'package:test/test.dart';

class _EmptyArpReader implements ArpReader {
  @override
  Future<List<ArpEntry>> read() async => const [];
}

class _EmptyIpv6Reader implements Ipv6NeighborReader {
  @override
  Future<List<Ipv6NeighborEntry>> read() async => const [];
}

class _NoGateway implements GatewayResolver {
  @override
  Future<GatewayInfo> resolve() async => GatewayInfo.none;
}

class _NoWifi implements WifiScanner {
  @override
  Future<WifiScanResult> scan() async => WifiScanResult.unsupported('test');
}

class _NoAirspace implements AirspaceClientScanner {
  @override
  Future<AirspaceScanResult> scan({
    Set<String> knownApBssids = const {},
    String Function(String mac)? vendorLookup,
  }) async =>
      AirspaceScanResult.unsupported('test');
}

void main() {
  group('Wave 4 Bridge CSRF, pre-body auth, stores & probes', () {
    test('BridgeServer rejects duplicate Origin & Sec-Fetch-Site headers fail-closed (403)', () async {
      final tmp = await Directory.systemTemp.createTemp('lk_w4_csrf_');
      addTearDown(() async {
        if (await tmp.exists()) await tmp.delete(recursive: true);
      });
      final token = BridgeProtocol.generateToken();
      final server = BridgeServer(
        config: BridgeConfig(
          token: token,
          configDir: tmp,
          bindAddress: InternetAddress.loopbackIPv4,
          httpPort: 0,
          udpPort: null,
          advertisedIp: '127.0.0.1',
        ),
        arpReader: _EmptyArpReader(),
        ipv6Reader: _EmptyIpv6Reader(),
        gateway: _NoGateway(),
        wifiScanner: _NoWifi(),
        airspaceScanner: _NoAirspace(),
        log: (_) {},
      );
      await server.start();
      addTearDown(() async => server.stop());

      // Raw HTTP socket sending duplicate Origin headers (previously bypassed req.headers.value)
      final sock = await Socket.connect('127.0.0.1', server.httpPort);
      sock.write(
        'GET /api/status HTTP/1.1\r\n'
        'Host: 127.0.0.1:${server.httpPort}\r\n'
        'Origin: https://evil.example\r\n'
        'Origin: https://evil2.example\r\n'
        'Connection: close\r\n\r\n',
      );
      final rawResp = utf8.decode(await sock.fold<List<int>>(<int>[], (a, b) => a..addAll(b)));
      expect(rawResp, contains('403'));
      expect(rawResp, contains('FORBIDDEN_ORIGIN'));

      // Duplicate Sec-Fetch-Site headers must also fail closed
      final sock2 = await Socket.connect('127.0.0.1', server.httpPort);
      sock2.write(
        'GET /api/status HTTP/1.1\r\n'
        'Host: 127.0.0.1:${server.httpPort}\r\n'
        'Sec-Fetch-Site: cross-site\r\n'
        'Sec-Fetch-Site: same-origin\r\n'
        'Connection: close\r\n\r\n',
      );
      final rawResp2 = utf8.decode(await sock2.fold<List<int>>(<int>[], (a, b) => a..addAll(b)));
      expect(rawResp2, contains('403'));
      expect(rawResp2, contains('FORBIDDEN_ORIGIN'));
    });

    test('QuarantineEntry rejects corrupt expiresAt and QuarantineStore refuses symlinked file', () async {
      final corrupt = QuarantineEntry.fromJson({
        'ip': '192.168.1.50',
        'mac': 'AA:BB:CC:DD:EE:FF',
        'addedAt': '2026-11-26T00:00:00Z',
        'expiresAt': 'not-a-valid-date',
      });
      expect(corrupt, isNull);

      final tmp = await Directory.systemTemp.createTemp('lk_w4_qstore_');
      addTearDown(() async {
        if (await tmp.exists()) await tmp.delete(recursive: true);
      });
      final target = File('${tmp.path}/target.json')
        ..writeAsStringSync(jsonEncode({
          'entries': [
            {
              'ip': '192.168.1.50',
              'mac': 'AA:BB:CC:DD:EE:FF',
              'addedAt': '2026-11-26T00:00:00Z',
            }
          ]
        }));
      final link = Link('${tmp.path}/quarantine.json');
      await link.create(target.path);
      final store = QuarantineStore(File(link.path));
      await store.load();
      expect(store.count, equals(0));
    });

    test('SiteSurveyStore.save enforces maxSurveyRequestBodyBytes before mutating memory', () async {
      final tmp = await Directory.systemTemp.createTemp('lk_w4_survey_');
      addTearDown(() async {
        if (await tmp.exists()) await tmp.delete(recursive: true);
      });
      final store = SiteSurveyStore(File('${tmp.path}/site_survey.json'));
      // Build an oversized snapshot exceeding maxSurveyRequestBodyBytes
      final hugeSubnets = List<Map<String, dynamic>>.generate(
        16,
        (i) => {
          'subnetCidr': '192.168.$i.0/24',
          'hosts': List<Map<String, dynamic>>.generate(
            260,
            (j) => {
              'ip': '192.168.$i.${(j % 250) + 1}',
              'hostname': 'host-${'x' * 80}-$j',
              'vendor': 'Vendor ${'y' * 80}',
            },
          ),
        },
      );
      final snap = SiteSurveyProjectSnapshot(
        exportedAt: DateTime.now().toUtc(),
        scannedSubnets: hugeSubnets,
      );
      await expectLater(store.save(snap), throwsFormatException);
      expect(store.hasSnapshot, isFalse);
    });

    test('reconcileLanArchitecture never fabricates realHardwareMac for direct randomized-MAC phone', () {
      const gw = '192.168.1.1';
      final hosts = [
        const ArpEntry(ip: gw, mac: 'C0:A3:6E:00:00:01', interface: 'en0'),
        const ArpEntry(ip: '192.168.1.20', mac: 'B4:62:2E:11:22:33', interface: 'en0'),
        // Direct randomized-MAC phone sharing hostname stem "iphone" with another universal host
        const ArpEntry(ip: '192.168.1.21', mac: '7E:74:E8:44:55:66', interface: 'en0'),
      ];
      final enrichments = <String, BridgeHostEnrichment>{
        '192.168.1.20': const BridgeHostEnrichment(hostname: 'iPhone-1', openPorts: [62078]),
        '192.168.1.21': const BridgeHostEnrichment(hostname: 'iPhone-2', openPorts: [62078]),
      };
      final arch = BridgeHostEnricher.reconcileLanArchitecture(
        hosts: hosts,
        enrichments: enrichments,
        gatewayIp: gw,
        vendorLookup: (_) => '',
      );
      expect(arch['192.168.1.21']!.enrichment.realHardwareMac, isEmpty);
    });
  });

  group('Wave 4 OS Platform Parsers', () {
    test('parseProcNetRoute ignores 0.0.0.0/1 VPN split-route and selects true 00000000 mask', () {
      const procRoute = '''
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
tun0\t00000000\t01000A0A\t0003\t0\t0\t10\t00000080\t0\t0\t0
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
''';
      final gw = parseProcNetRoute(procRoute);
      expect(gw.ip, equals('192.168.1.1'));
      expect(gw.interface, equals('eth0'));
    });

    test('parseLinuxIwScan classifies WEP Privacy capability as WEP and nmcli empty security as OPEN', () {
      const iwSample = '''
BSS aa:bb:cc:dd:ee:01(on wlan0)
\tfreq: 2437
\tsignal: -62.00 dBm
\tcapability: ESS Privacy ShortSlotTime (0x0411)
\tSSID: LegacyWepNet
''';
      final iwNets = parseLinuxIwScan(iwSample);
      expect(iwNets.length, equals(1));
      expect(iwNets.first.security, equals('WEP'));

      const nmcliSample = r' :CafeGuest:AA\:BB\:CC\:DD\:EE\:02:6:2437 MHz:64:';
      final nmcliNets = parseNmcliWifi(nmcliSample);
      expect(nmcliNets.length, equals(1));
      expect(nmcliNets.first.security, equals('OPEN'));
    });

    test('Windows netsh parsers handle localized German multi-BSSID, comma speed, multi-adapter & IPv6', () {
      const deNetshNetworks = '''
SSID 1 : GastNetz
    Netzwerktyp             : Infrastruktur
    Authentifizierung       : Offen
    Verschlüsselung         : Keine
    BSSID 1                 : aa:bb:cc:11:22:01
         Signal             : 82%
         Band               : 5 GHz
         Kanal              : 36
    Basis-Stations-ID 2     : aa:bb:cc:11:22:02
         Signal             : 64%
         Band               : 2,4 GHz
         Kanal              : 11
''';
      final nets = parseNetshWlanNetworks(deNetshNetworks);
      expect(nets.length, equals(2));
      expect(nets[0].security, equals('OPEN'));
      expect(nets[1].bssid, equals('AA:BB:CC:11:22:02'));
      expect(nets[1].channel, equals(11));

      const deInterface = '''
    Name                   : WLAN
    SSID                   : StudioNet
    BSSID                  : aa:bb:cc:11:22:01
    Empfangsrate (MBit/s)  : 866,7
    Signal                 : 90%
    Kanal                  : 36

    Name                   : WLAN 2
    Status                 : getrennt
''';
      final iface = parseWindowsNetshInterface(deInterface);
      expect(iface.ssid, equals('StudioNet'));
      expect(iface.linkSpeedMbps, equals(867));

      const deIpv6 = '''
Schnittstelle 12: WLAN

Internetadresse                               Physische Adresse  Typ
--------------------------------------------  -----------------  -----------
fe80::1                                       8c-9a-8f-12-cf-b7  Veraltet (Router)
''';
      final v6 = parseWindowsIpv6Neighbors(deIpv6);
      expect(v6.length, equals(1));
      expect(v6.first.interface, equals('WLAN'));
      expect(v6.first.ip, equals('fe80::1'));
    });
  });

  group('Wave 4 MCP Server & Standalone CLI', () {
    test('MCP serveBytes handles oversized lines, invalid UTF-8, strict notifications & bad id types', () async {
      final server = LanKinetixMcpServer(backend: DefaultCliMcpBackend(enrichHosts: false));
      final out = StringBuffer();
      final controller = StreamController<List<int>>();

      final done = server.serveBytes(controller.stream, out);
      // 1. Oversized line (> 262144 bytes)
      controller.add(List<int>.filled(LanKinetixMcpServer.maxLineBytes + 32, 0x41));
      controller.add(const [0x0A]);
      // 2. Malformed UTF-8 bytes
      controller.add(const [0xFF, 0xFE, 0xFD, 0x0A]);
      // 3. Notification (no `id`) for `ping` -> MUST produce NO reply
      controller.add(utf8.encode('{"jsonrpc":"2.0","method":"ping"}\n'));
      // 4. Invalid `id` type (array) -> -32600
      controller.add(utf8.encode('{"jsonrpc":"2.0","id":[1],"method":"ping"}\n'));
      // 5. Valid ping -> succeeds cleanly after errors
      controller.add(utf8.encode('{"jsonrpc":"2.0","id":42,"method":"ping"}\n'));
      await controller.close();
      await done;

      final lines = out.toString().trim().split('\n').map((l) => jsonDecode(l) as Map).toList();
      expect(lines.length, equals(4));
      expect((lines[0]['error'] as Map)['code'], equals(-32600));
      expect((lines[1]['error'] as Map)['code'], equals(-32700));
      expect((lines[2]['error'] as Map)['code'], equals(-32600));
      expect(lines[3]['id'], equals(42));
      expect(lines[3]['result'], equals(const <String, dynamic>{}));
    });

    test('MCP DefaultCliMcpBackend fails soft on corrupt site_profile.json', () async {
      final tmp = await Directory.systemTemp.createTemp('lk_w4_mcp_corrupt_');
      addTearDown(() async {
        if (await tmp.exists()) await tmp.delete(recursive: true);
      });
      await File('${tmp.path}/site_profile.json').writeAsString('{broken json');
      final backend = DefaultCliMcpBackend(
        configDirOverride: tmp.path,
        arpReader: _EmptyArpReader(),
        ipv6Reader: _EmptyIpv6Reader(),
        gatewayResolver: _NoGateway(),
        enrichHosts: false,
      );
      final res = await backend.getSiteSurvey();
      expect(res['savedSubnets'], isEmpty);
    });

    test('Standalone CLI preserves --config-dir bridge value, handles duplicate MACs & bad row types', () {
      final parsed = parseCliArgs(['--config-dir', 'bridge', '--port', '8787']);
      expect(parsed.routeToBridge, isTrue);
      expect(parsed.bridgeArgs, equals(['--config-dir', 'bridge', '--port', '8787']));

      // Duplicate MAC hosts in diff are not silently collapsed
      final prev = [
        {'ip': '192.168.1.10', 'mac': '02:0F:B5:00:00:01'},
        {'ip': '192.168.1.11', 'mac': '02:0F:B5:00:00:01'},
      ];
      final curr = [
        {'ip': '192.168.1.10', 'mac': '02:0F:B5:00:00:01'},
        {'ip': '192.168.1.11', 'mac': '02:0F:B5:00:00:01'},
      ];
      final diff = computeLanHostDiff(prev, curr);
      expect(diff.unchangedCount, equals(2));
      expect(diff.hasChanges, isFalse);

      // renderLanScanHostTable tolerates string latencyMs and non-List ipv6Addresses
      final sb = StringBuffer();
      renderLanScanHostTable(
        [
          {
            'ip': '192.168.1.50',
            'mac': 'AA:BB:CC:DD:EE:FF',
            'latencyMs': '12.5',
            'ipv6Addresses': 'not-a-list',
          }
        ],
        gatewayIp: '192.168.1.1',
        out: sb,
      );
      expect(sb.toString(), contains('12.5ms'));
    });

    test('MCP branding surfaces stderr ASCII banner cleanly, exposes titles/annotations/instructions/prompts & keeps stdout pure JSON-RPC', () async {
      final out = StringBuffer();
      final err = StringBuffer();
      final input = Stream<List<int>>.fromIterable(<List<int>>[
        utf8.encode('${jsonEncode({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {}})}\n'),
        utf8.encode('${jsonEncode({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'})}\n'),
        utf8.encode('${jsonEncode({'jsonrpc': '2.0', 'id': 3, 'method': 'prompts/list'})}\n'),
        utf8.encode('${jsonEncode({'jsonrpc': '2.0', 'id': 4, 'method': 'prompts/get', 'params': {'name': 'lan_security_audit', 'arguments': {'venue': 'Harbour Cafe'}}})}\n'),
        utf8.encode('${jsonEncode({'jsonrpc': '2.0', 'id': 5, 'method': 'prompts/get', 'params': {'name': 'unknown_prompt'}})}\n'),
        utf8.encode('${jsonEncode({'jsonrpc': '2.0', 'id': 6, 'method': 'tools/call', 'params': {'name': 'lookup_oui', 'arguments': {'mac': '00:03:93:11:22:33'}}})}\n'),
      ]);

      final exitCode = await runMcpCli(
        inputStream: input,
        outSink: out,
        errSink: err,
        backendOverride: DefaultCliMcpBackend(enrichHosts: false),
        useAnsi: false,
      );
      expect(exitCode, equals(0));

      // 1. ASCII radar banner goes strictly to stderr, NEVER stdout.
      final errText = err.toString();
      expect(errText, contains('ASAI // LOCAL READ-ONLY MCP SERVER'));
      expect(errText, contains('lankinetix.com'));
      expect(errText, contains('SAFE-MODE (8080/8081/9100-9102)'));

      // Every stdout line must be valid JSON-RPC 2.0 (zero banner bytes on stdout).
      final lines = out.toString().trim().split('\n');
      expect(lines.length, equals(6));
      final responses = lines.map((l) => jsonDecode(l) as Map<String, dynamic>).toList();

      // 2. Initialize exposes serverInfo.title, websiteUrl, instructions & prompts capability.
      final initResult = responses[0]['result'] as Map<String, dynamic>;
      final serverInfo = initResult['serverInfo'] as Map<String, dynamic>;
      expect(serverInfo['name'], equals('lankinetix-local-mcp'));
      expect(serverInfo['title'], contains('LanKinetix'));
      expect(serverInfo['websiteUrl'], equals('https://lankinetix.com'));
      expect((initResult['capabilities'] as Map)['prompts'], isNotNull);
      expect(initResult['instructions'] as String, contains('Hardware Safe-Mode'));

      // 3. Every tool carries a branded title + read-only/local MCP annotations + strict input/output schemas.
      final tools = ((responses[1]['result'] as Map)['tools'] as List).cast<Map<String, dynamic>>();
      expect(tools.length, equals(7));
      for (final tool in tools) {
        expect(tool['title'] as String, startsWith('LanKinetix • '));
        expect((tool['description'] as String).length, greaterThan(120));
        final ann = tool['annotations'] as Map<String, dynamic>;
        expect(ann['readOnlyHint'], isTrue);
        expect(ann['destructiveHint'], isFalse);
        expect(ann['openWorldHint'], isFalse);
        final inSchema = tool['inputSchema'] as Map<String, dynamic>;
        expect(inSchema['additionalProperties'], isFalse);
        final outSchema = tool['outputSchema'] as Map<String, dynamic>;
        expect(outSchema['type'], equals('object'));
        expect((outSchema['required'] as List), isNotEmpty);
      }

      // 4. Prompts list & get return 3 branded slash-command workflows and reject unknown names.
      final prompts = ((responses[2]['result'] as Map)['prompts'] as List).cast<Map<String, dynamic>>();
      expect(prompts.map((p) => p['name']).toList(), equals([
        'lan_security_audit',
        'epos_printer_safety_check',
        'wifi_walktest_report',
      ]));
      final promptMsgs = ((responses[3]['result'] as Map)['messages'] as List).cast<Map<String, dynamic>>();
      expect(((promptMsgs.first['content'] as Map)['text'] as String), contains('Harbour Cafe'));
      expect((responses[4]['error'] as Map)['code'], equals(-32602));

      // 5. Tool call includes subtle poweredBy brand provenance in structuredContent & JSON text.
      final callResult = responses[5]['result'] as Map<String, dynamic>;
      final structured = callResult['structuredContent'] as Map<String, dynamic>;
      expect(structured['poweredBy'], equals(LanKinetixMcpServer.poweredByTag));
      expect(structured['mac'], equals('00:03:93:11:22:33'));
    });

    test('MCP scan_wifi fails soft in headless containers and rejects unexpected arguments (-32602)', () async {
      final server = LanKinetixMcpServer(
        backend: DefaultCliMcpBackend(
          arpReader: _EmptyArpReader(),
          ipv6Reader: _EmptyIpv6Reader(),
          gatewayResolver: _NoGateway(),
          wifiScanner: _NoWifi(),
          enrichHosts: false,
        ),
      );
      final wifiResp = await server.handleJsonRpcLine(
        jsonEncode({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': 'scan_wifi', 'arguments': {}}}),
      );
      final wifiData = ((wifiResp!['result'] as Map)['structuredContent']) as Map<String, dynamic>;
      expect(wifiData['supported'], isFalse);
      expect(wifiData['reason'], equals('test'));
      expect(wifiData['networkCount'], equals(0));
      expect(wifiData['networks'], isEmpty);

      final extraArgResp = await server.handleJsonRpcLine(
        jsonEncode({
          'jsonrpc': '2.0',
          'id': 2,
          'method': 'tools/call',
          'params': {'name': 'scan_wifi', 'arguments': {'unexpected': true}},
        }),
      );
      expect((extraArgResp!['error'] as Map)['code'], equals(-32602));

      final extraOuiArgResp = await server.handleJsonRpcLine(
        jsonEncode({
          'jsonrpc': '2.0',
          'id': 3,
          'method': 'tools/call',
          'params': {'name': 'lookup_oui', 'arguments': {'mac': '00:03:93:11:22:33', 'extra': 1}},
        }),
      );
      expect((extraOuiArgResp!['error'] as Map)['code'], equals(-32602));
    });

    test('loadOrCreateToken refuses symlinked token file before reading', () async {
      final tmp = await Directory.systemTemp.createTemp('lk_w4_tok_');
      addTearDown(() async {
        if (await tmp.exists()) await tmp.delete(recursive: true);
      });
      final target = File('${tmp.path}/other')..writeAsStringSync(BridgeProtocol.generateToken());
      await Link('${tmp.path}/${BridgeFiles.token}').create(target.path);
      await expectLater(
        loadOrCreateToken(tmp),
        throwsA(isA<BridgeSecurityException>()),
      );
    });
  });
}
