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
import 'package:lankinetix_cli/shared/commercial_audit_report.dart';
import 'package:lankinetix_cli/shared/ipv4.dart';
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

class _FixedGateway implements GatewayResolver {
  final GatewayInfo info;
  _FixedGateway(this.info);

  @override
  Future<GatewayInfo> resolve() async => info;
}

class _DynamicArpReader implements ArpReader {
  final List<ArpEntry> Function() provider;
  _DynamicArpReader(this.provider);

  @override
  Future<List<ArpEntry>> read() async => provider();
}

class _FixedWifiScanner implements WifiScanner {
  final WifiScanResult result;
  _FixedWifiScanner(this.result);

  @override
  Future<WifiScanResult> scan() async => result;
}

class _RecordingEnricher extends BridgeHostEnricher {
  final List<String> events = <String>[];
  Set<String> lastExcludeIps = const <String>{};
  final ArpWakeResult wakeResult;
  final void Function(String prefix)? onWake;
  final Duration? enrichDelay;

  _RecordingEnricher({
    this.wakeResult = const ArpWakeResult(attempted: true, succeeded: true, packetsSent: 254),
    this.onWake,
    this.enrichDelay,
  });

  @override
  Future<ArpWakeResult> wakeSubnetArpCache(
    String subnetPrefix, {
    Set<String> excludeIps = const {},
  }) async {
    events.add('wake:$subnetPrefix');
    lastExcludeIps = excludeIps;
    onWake?.call(subnetPrefix);
    return wakeResult;
  }

  @override
  Future<void> scrapeGatewayAttachedDevices(String gatewayIp, {int port = 80}) async {
    events.add('scrape:$gatewayIp');
  }

  @override
  Future<Map<String, BridgeHostEnrichment>> enrichHostsBounded(
    List<ArpEntry> entries,
    Map<String, String> allArpByIp, {
    String Function(String mac)? vendorLookup,
    int? maxHosts,
    void Function(ArpEntry entry, BridgeHostEnrichment enriched)? onHostEnriched,
  }) async {
    events.add('enrich:${entries.length}');
    final out = <String, BridgeHostEnrichment>{};
    for (int i = 0; i < entries.length; i++) {
      final e = entries[i];
      if (i == 0) {
        final info = BridgeHostEnrichment(hostname: 'host-${e.ip.split('.').last}', latencyMs: 2);
        out[e.ip] = info;
        onHostEnriched?.call(e, info);
      } else {
        if (enrichDelay != null) {
          await Future<void>.delayed(enrichDelay!);
        }
        final info = BridgeHostEnrichment(hostname: 'host-${e.ip.split('.').last}', latencyMs: 5);
        out[e.ip] = info;
        onHostEnriched?.call(e, info);
      }
    }
    return out;
  }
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

    test('MCP scan_subnet & diff_baseline run wakeSubnetArpCache BEFORE reading ARP cache', () async {
      final tmp = await Directory.systemTemp.createTemp('lk_w4_mcp_wake_');
      addTearDown(() async {
        if (await tmp.exists()) await tmp.delete(recursive: true);
      });
      await File('${tmp.path}/site_profile.json').writeAsString(jsonEncode({
        'subnets': [
          {
            'subnetCidr': '192.168.0.0/24',
            'gatewayIp': '192.168.0.1',
            'scannedAt': '2026-12-08T00:00:00Z',
            'hosts': [
              {'ip': '192.168.0.1', 'mac': 'C0:A3:6E:00:00:01'},
              {'ip': '192.168.0.20', 'mac': 'B8:27:EB:11:22:33'},
              {'ip': '192.168.0.30', 'mac': '00:03:93:44:55:66'},
            ],
          }
        ]
      }));

      bool warmed = false;
      final enricher = _RecordingEnricher(
        onWake: (_) => warmed = true,
      );
      final arpReader = _DynamicArpReader(() {
        enricher.events.add('arp_read');
        if (!warmed) {
          return const [ArpEntry(ip: '192.168.0.1', mac: 'C0:A3:6E:00:00:01', interface: 'en0')];
        }
        return const [
          ArpEntry(ip: '192.168.0.1', mac: 'C0:A3:6E:00:00:01', interface: 'en0'),
          ArpEntry(ip: '192.168.0.20', mac: 'B8:27:EB:11:22:33', interface: 'en0'),
          ArpEntry(ip: '192.168.0.30', mac: '00:03:93:44:55:66', interface: 'en0'),
        ];
      });

      final backend = DefaultCliMcpBackend(
        configDirOverride: tmp.path,
        arpReader: arpReader,
        ipv6Reader: _EmptyIpv6Reader(),
        gatewayResolver: _FixedGateway(const GatewayInfo(ip: '192.168.0.1', interface: 'en0')),
        enricher: enricher,
        interfaceDetector: () async => const LanInterface('192.168.0.10', 'en0'),
        enrichHosts: true,
      );

      final scanRes = await backend.scanSubnet();
      expect(enricher.events.indexOf('wake:192.168.0'), lessThan(enricher.events.indexOf('arp_read')));
      expect(scanRes['hostCount'], equals(3));
      expect(scanRes['arpSweepSucceeded'], isTrue);
      expect(scanRes['arpSweepWarning'], isNull);
      expect(scanRes['enrichmentTimedOut'], isFalse);
      expect(scanRes['clientIsolationDetected'], isFalse);

      final diffRes = await backend.diffBaseline();
      expect(diffRes['baselineExisted'], isTrue);
      expect(diffRes['removedCount'], equals(0));
      expect(diffRes['unchangedCount'], equals(3));
      expect(diffRes['arpSweepSucceeded'], isTrue);
    });

    test('MCP scan_subnet flags blocked ARP warm-up warning and avoids false clientIsolationDetected', () async {
      final enricher = _RecordingEnricher(
        wakeResult: const ArpWakeResult(
          attempted: true,
          succeeded: false,
          permissionDenied: true,
          warning: 'ARP warm-up UDP sweep was blocked (No route to host (errno 65)). Enable Local Network.',
        ),
      );
      final backend = DefaultCliMcpBackend(
        arpReader: _DynamicArpReader(
          () => const [ArpEntry(ip: '192.168.0.1', mac: 'C0:A3:6E:00:00:01', interface: 'en0')],
        ),
        ipv6Reader: _EmptyIpv6Reader(),
        gatewayResolver: _FixedGateway(const GatewayInfo(ip: '192.168.0.1', interface: 'en0')),
        enricher: enricher,
        interfaceDetector: () async => const LanInterface('192.168.0.10', 'en0'),
        enrichHosts: true,
      );

      final scanRes = await backend.scanSubnet();
      expect(scanRes['hostCount'], equals(1));
      expect(scanRes['arpSweepSucceeded'], isFalse);
      expect(scanRes['arpSweepWarning'], contains('Local Network'));
      expect(scanRes['clientIsolationDetected'], isFalse);
    });

    test('MCP scan_subnet preserves partial enrichments and flags enrichmentTimedOut on slow subnets', () async {
      final enricher = _RecordingEnricher(
        enrichDelay: const Duration(milliseconds: 250),
      );
      final backend = DefaultCliMcpBackend(
        arpReader: _DynamicArpReader(
          () => const [
            ArpEntry(ip: '192.168.0.1', mac: 'C0:A3:6E:00:00:01', interface: 'en0'),
            ArpEntry(ip: '192.168.0.20', mac: 'B8:27:EB:11:22:33', interface: 'en0'),
          ],
        ),
        ipv6Reader: _EmptyIpv6Reader(),
        gatewayResolver: _FixedGateway(const GatewayInfo(ip: '192.168.0.1', interface: 'en0')),
        enricher: enricher,
        interfaceDetector: () async => const LanInterface('192.168.0.10', 'en0'),
        enrichHosts: true,
        enrichmentTimeout: const Duration(milliseconds: 60),
      );

      final scanRes = await backend.scanSubnet();
      expect(scanRes['enrichmentTimedOut'], isTrue);
      expect(scanRes['hostCount'], equals(2));
      final hosts = (scanRes['hosts'] as List).cast<Map<String, dynamic>>();
      // Host 1 completed before timeout and preserved its hostname/latency.
      expect(hosts.first['hostname'], equals('host-1'));
      expect(hosts.first['latencyMs'], equals(2));
    });

    test('MCP scan_wifi counts macOS NONE security as OPEN and flags bssidRedacted when OS strips BSSIDs', () async {
      // 1. Parser normalizes macOS spairport_security_mode_none -> OPEN.
      const macProfilerJson = '''
      {
        "SPAirPortDataType": [{
          "spairport_airport_interfaces": [{
            "spairport_current_network_information": {
              "_name": "HomeWiFi",
              "spairport_network_channel": "36 (5GHz, 80MHz)",
              "spairport_signal_noise": "-52 dBm / -91 dBm",
              "spairport_security_mode": "spairport_security_mode_wpa2_personal"
            },
            "spairport_airport_other_local_wireless_networks": [{
              "_name": "Tapo_Cam_0C4C",
              "spairport_network_channel": "6 (2GHz, 20MHz)",
              "spairport_signal_noise": "-68 dBm / -92 dBm",
              "spairport_security_mode": "spairport_security_mode_none"
            }]
          }]
        }]
      }
      ''';
      final parsed = parseSystemProfilerWifi(macProfilerJson);
      expect(parsed.length, equals(2));
      expect(parsed[1].ssid, equals('Tapo_Cam_0C4C'));
      expect(parsed[1].security, equals('OPEN'));

      // 2. MCP scan_wifi also counts raw "NONE" and "OPEN" AND sets bssidRedacted=true when all BSSIDs are empty.
      final backend = DefaultCliMcpBackend(
        arpReader: _EmptyArpReader(),
        ipv6Reader: _EmptyIpv6Reader(),
        gatewayResolver: _NoGateway(),
        wifiScanner: _FixedWifiScanner(
          WifiScanResult(
            supported: true,
            source: 'macos-system_profiler',
            scannedAt: DateTime.utc(2026, 12, 9),
            networks: const [
              WifiNetwork(ssid: 'HomeWiFi', bssid: '', security: 'WPA2 PERSONAL', isConnected: true),
              WifiNetwork(ssid: 'LEDnet003379B2B2', bssid: '', security: 'NONE'),
              WifiNetwork(ssid: 'Tapo_Cam_0C4C', bssid: '', security: 'OPEN'),
            ],
          ),
        ),
        enrichHosts: false,
      );
      final res = await backend.scanWifi();
      expect(res['supported'], isTrue);
      expect(res['networkCount'], equals(3));
      expect(res['openNetworkCount'], equals(2));
      expect(res['bssidRedacted'], isTrue);
      expect(res['bssidRedactionNote'], contains('Location Services'));
      final nets = (res['networks'] as List).cast<Map<String, dynamic>>();
      expect(nets[1]['security'], equals('OPEN'));
      expect(nets[2]['security'], equals('OPEN'));

      // 3. When BSSIDs are present, bssidRedacted is false.
      final unredactedBackend = DefaultCliMcpBackend(
        arpReader: _EmptyArpReader(),
        ipv6Reader: _EmptyIpv6Reader(),
        gatewayResolver: _NoGateway(),
        wifiScanner: _FixedWifiScanner(
          WifiScanResult(
            supported: true,
            source: 'linux-nmcli',
            scannedAt: DateTime.utc(2026, 12, 9),
            networks: const [
              WifiNetwork(ssid: 'HomeWiFi', bssid: 'C0:A3:6E:00:00:01', security: 'WPA2', isConnected: true),
            ],
          ),
        ),
        enrichHosts: false,
      );
      final unredactedRes = await unredactedBackend.scanWifi();
      expect(unredactedRes['bssidRedacted'], isFalse);
      expect(unredactedRes['bssidRedactionNote'], isNull);
    });
  });

  group('Adversarial Audit Remediation Regressions (CLI, MCP, Bridge & Shared)', () {
    test('wakeSubnetArpCache accepts excludeIps, MCP passes localIps, and skipped/failed sweep never triggers clientIsolationDetected', () async {
      // 1. Real enricher skipped on 127.0.0 returns attempted=false.
      final realEnricher = BridgeHostEnricher();
      final skippedRes = await realEnricher.wakeSubnetArpCache('127.0.0', excludeIps: const {'127.0.0.1'});
      expect(skippedRes.attempted, isFalse);

      // 2. When enrichHosts=false (arpWake is skipped), gateway-only ARP MUST NOT set clientIsolationDetected=true.
      final skippedBackend = DefaultCliMcpBackend(
        arpReader: _DynamicArpReader(
          () => const [ArpEntry(ip: '192.168.0.1', mac: 'C0:A3:6E:00:00:01', interface: 'en0')],
        ),
        ipv6Reader: _EmptyIpv6Reader(),
        gatewayResolver: _FixedGateway(const GatewayInfo(ip: '192.168.0.1', interface: 'en0')),
        interfaceDetector: () async => const LanInterface('192.168.0.10', 'en0'),
        enrichHosts: false,
      );
      final skippedScan = await skippedBackend.scanSubnet();
      expect(skippedScan['clientIsolationDetected'], isFalse);
      expect(skippedScan['scanDurationMs'], isA<int>());
      expect(skippedScan['discoveryMethods'], isNot(contains('mDNS/UPnP/NetBIOS')));

      // 3. When enrichHosts=true and sweep succeeds with gateway-only host, clientIsolationDetected=true and excludeIps is passed.
      final recEnricher = _RecordingEnricher(
        wakeResult: const ArpWakeResult(attempted: true, succeeded: true, packetsSent: 253),
      );
      final isolatedBackend = DefaultCliMcpBackend(
        arpReader: _DynamicArpReader(
          () => const [ArpEntry(ip: '192.168.0.1', mac: 'C0:A3:6E:00:00:01', interface: 'en0')],
        ),
        ipv6Reader: _EmptyIpv6Reader(),
        gatewayResolver: _FixedGateway(const GatewayInfo(ip: '192.168.0.1', interface: 'en0')),
        enricher: recEnricher,
        interfaceDetector: () async => const LanInterface('192.168.0.10', 'en0'),
        enrichHosts: true,
      );
      final isolatedScan = await isolatedBackend.scanSubnet();
      expect(isolatedScan['clientIsolationDetected'], isTrue);
      expect(recEnricher.lastExcludeIps, contains('127.0.0.1'));
    });

    test('refuseSymlinkPathAndAncestors refuses nested symlinked ancestor dirs while allowing real systemTemp', () async {
      final realTemp = await Directory.systemTemp.createTemp('lk_anc_real_');
      addTearDown(() async {
        if (await realTemp.exists()) await realTemp.delete(recursive: true);
      });
      final realSub = Directory('${realTemp.path}/nested/sub');
      await realSub.create(recursive: true);

      // Genuine Directory.systemTemp path (including macOS /var -> /private/var) MUST pass.
      await refuseSymlinkPathAndAncestors('${realSub.path}/site_profile.json', 'site_profile.json');

      // Create a symlinked parent directory under /tmp (or systemTemp) and test deep child path.
      final symRoot = await Directory.systemTemp.createTemp('lk_anc_symholder_');
      addTearDown(() async {
        if (await symRoot.exists()) await symRoot.delete(recursive: true);
      });
      final symParent = Link('${symRoot.path}/lk_sym_parent');
      await symParent.create(realTemp.path);
      final traversedSub = '${symParent.path}/nested/sub';

      await expectLater(
        refuseSymlinkPathAndAncestors(traversedSub, 'config directory'),
        throwsA(isA<BridgeSecurityException>()),
      );
      await expectLater(
        resolveSafeExportDirectory(traversedSub),
        throwsA(isA<BridgeSecurityException>()),
      );

      // CLI `profile list --config-dir <sym_parent>/nested/sub` must refuse with exit code 1.
      final cliErr = StringBuffer();
      final exitCode = await runStandaloneCli(
        ['profile', 'list', '--config-dir', traversedSub, '--json'],
        out: StringBuffer(),
        err: cliErr,
      );
      expect(exitCode, equals(1));
      expect(cliErr.toString(), contains('Refusing symlinked'));

      // MCP `get_site_survey` with symlinked ancestor must return JSON-RPC -32001.
      final mcp = LanKinetixMcpServer(
        backend: DefaultCliMcpBackend(
          configDirOverride: traversedSub,
          arpReader: _EmptyArpReader(),
          ipv6Reader: _EmptyIpv6Reader(),
          gatewayResolver: _NoGateway(),
          enrichHosts: false,
        ),
      );
      final resp = await mcp.handleJsonRpcLine(
        jsonEncode({
          'jsonrpc': '2.0',
          'id': 9,
          'method': 'tools/call',
          'params': {'name': 'get_site_survey', 'arguments': {}},
        }),
      );
      expect((resp!['error'] as Map)['code'], equals(-32001));
    });

    test('renderHtmlReport renders 802.11 Wi-Fi spectrum table, Unknown OUI fallback, and restricts TCP/631 to HP/printers', () {
      expect(
        CommercialAuditReportBuilder.isSafeModePrinterOrPosHost({
          'ip': '192.168.1.40',
          'vendor': 'Raspberry Pi Trading Ltd',
          'openPorts': const [22, 631],
        }),
        isFalse,
      );
      expect(
        CommercialAuditReportBuilder.isSafeModePrinterOrPosHost({
          'ip': '192.168.1.41',
          'vendor': 'HP Inc.',
          'openPorts': const [80, 631],
        }),
        isTrue,
      );

      final html = CommercialAuditReportBuilder.renderHtmlReport(
        venueTitle: 'Harbour Audit',
        platformLabel: 'LanKinetix CLI Test',
        subnets: [
          SubnetAuditSnapshot(
            subnetCidr: '192.168.1.0/24',
            gatewayIp: '192.168.1.1',
            scannedAt: DateTime.utc(2026, 12, 9),
            hosts: const [
              {'ip': '192.168.1.1', 'mac': 'AA:BB:CC:DD:EE:01', 'vendor': ''},
            ],
          ),
        ],
        wifiNetworks: const [
          {
            'ssid': 'Cafe_Main',
            'bssid': 'C0:A3:6E:11:22:33',
            'vendor': 'Sky UK Limited',
            'band': '5 GHz',
            'channel': 36,
            'frequencyMhz': 5180,
            'rssiDbm': -54,
            'security': 'WPA2',
            'isConnected': true,
          },
          {
            'ssid': 'Open<script>Guest',
            'bssid': '',
            'band': '2.4 GHz',
            'channel': 6,
            'frequencyMhz': 2437,
            'rssiDbm': -71,
            'security': 'NONE',
          },
        ],
      );
      expect(html, contains('802.11 Wi-Fi Spectrum'));
      expect(html, contains('Cafe_Main'));
      expect(html, contains('C0:A3:6E:11:22:33'));
      expect(html, contains('Open&lt;script&gt;Guest'));
      expect(html, isNot(contains('Open<script>Guest')));
      expect(html, contains('Unknown OUI'));
      expect(
        html,
        contains("script-src 'sha256-9RceoiyiqChVyRw7K+yG0Zi9oXj9mf47gv8Tw7S+Cko='"),
      );
    });

    test('Ipv4.normalizeMac rejects trailing junk after whitespace and MCP lookup_oui returns -32602', () async {
      expect(Ipv4.normalizeMac('00:03:93:11:22:33 trailingjunk'), isEmpty);
      expect(Ipv4.normalizeMac('00:03:93:11:22:33\tgarbage'), isEmpty);
      expect(Ipv4.normalizeMac('  00:03:93:11:22:33  '), equals('00:03:93:11:22:33'));

      final mcp = LanKinetixMcpServer(backend: DefaultCliMcpBackend(enrichHosts: false));
      final resp = await mcp.handleJsonRpcLine(
        jsonEncode({
          'jsonrpc': '2.0',
          'id': 11,
          'method': 'tools/call',
          'params': {
            'name': 'lookup_oui',
            'arguments': {'mac': '00:03:93:11:22:33 trailingjunk'},
          },
        }),
      );
      expect((resp!['error'] as Map)['code'], equals(-32602));
    });

    test('OS parsers fix macOS ndp permanent/awdl filtering, airport redacted BSSIDs, system_profiler dedup, Linux iw SAE/OWE & Windows routes/ping/netsh', () {
      // 1. macOS ndp -an: excludes awdl0/llw0 always, excludes permanent when excludePermanent=true.
      const ndpLive = '''
Neighbor                                Linklayer Address  Netif Expire    St Flgs Prbs
2a02:c7e:6517:3200:10fe:b450:69ff:cab2  a8:be:27:cb:5d:dc    en1 permanent R
fe80::c2a3:6eff:fed1:b579%en1           c0:a3:6e:d1:b5:79    en1 20s       R  R
fe80::c0f0:8aff:fe4e:6fd7%awdl0         c2:f0:8a:4e:6f:d7  awdl0 permanent R
fe80::c0f0:8aff:fe4e:6fd7%llw0          c2:f0:8a:4e:6f:d7   llw0 permanent R
''';
      final ndpFiltered = parseMacosNdp(ndpLive, excludePermanent: true);
      expect(ndpFiltered.length, equals(1));
      expect(ndpFiltered.first.ip, equals('fe80::c2a3:6eff:fed1:b579'));
      expect(ndpFiltered.first.mac, equals('C0:A3:6E:D1:B5:79'));

      // 2. macOS 13 airport -s with blank/redacted BSSIDs and NONE -> OPEN.
      const airportOut = '''
                            SSID BSSID             RSSI CHANNEL HT CC SECURITY (auth/unicast/group)
                        SKYGMBLB                   -18  36      Y  -- RSN(PSK/AES/AES)
                   Tapo_Cam_0C4C                   -79  6       Y  -- NONE
''';
      final airportNets = parseAirportScan(airportOut);
      expect(airportNets.length, equals(2));
      expect(airportNets[0].ssid, equals('SKYGMBLB'));
      expect(airportNets[0].bssid, isEmpty);
      expect(airportNets[0].channel, equals(36));
      expect(airportNets[1].ssid, equals('Tapo_Cam_0C4C'));
      expect(airportNets[1].security, equals('OPEN'));

      // 3. system_profiler dedupes connected SSID from other_local_wireless_networks and detects empty interfaces.
      const spDupJson = '''
      {
        "SPAirPortDataType": [{
          "spairport_airport_interfaces": [{
            "spairport_status_information": "spairport_status_connected",
            "spairport_current_network_information": {
              "_name": "SKYGMBLB",
              "spairport_network_channel": "36 (5GHz, 80MHz)",
              "spairport_signal_noise": "-27 dBm / -90 dBm",
              "spairport_security_mode": "spairport_security_mode_wpa2_personal"
            },
            "spairport_airport_other_local_wireless_networks": [
              {
                "_name": "SKYGMBLB",
                "spairport_network_channel": "36 (5GHz, 80MHz)",
                "spairport_signal_noise": "-18 dBm / -90 dBm",
                "spairport_security_mode": "spairport_security_mode_wpa2_personal"
              },
              {
                "_name": "SKYGMBLB",
                "spairport_network_channel": "11 (2GHz, 20MHz)",
                "spairport_signal_noise": "-16 dBm / -90 dBm",
                "spairport_security_mode": "spairport_security_mode_wpa2_personal"
              }
            ]
          }]
        }]
      }
      ''';
      expect(systemProfilerHasWifiInterface(spDupJson), isTrue);
      final spNets = parseSystemProfilerWifi(spDupJson);
      expect(spNets.length, equals(2));
      expect(spNets[0].isConnected, isTrue);
      expect(spNets[0].channel, equals(36));
      expect(spNets[1].isConnected, isFalse);
      expect(spNets[1].channel, equals(11));

      expect(systemProfilerHasWifiInterface('{"SPAirPortDataType":[{"spairport_airport_interfaces":[]}]}'), isFalse);

      // 4. Windows route print stops at Persistent Routes.
      const winRoute = '''
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.10     35
Persistent Routes:
          0.0.0.0          0.0.0.0      10.0.0.1        10.0.0.2         1
''';
      expect(parseWindowsRoutePrint(winRoute).ip, equals('192.168.1.1'));

      // 5. Non-English ping RTT parsing.
      expect(parsePingRttMs('Antwort von 192.168.1.1: Bytes=32 Zeit=4ms TTL=64'), equals(4.0));
      expect(parsePingRttMs('Réponse de 192.168.1.1 : octets=32 temps=2,5 ms TTL=64'), equals(2.5));
      expect(parsePingRttMs('192.168.1.1 からの応答: バイト数 =32 時間 =3ms TTL=64'), equals(3.0));

      // 6. Linux iw scan: SSID containing "SAE" stays OPEN; RSN SAE -> WPA3; RSN OWE -> OWE.
      const iwSample = '''
BSS aa:bb:cc:dd:ee:01(on wlan0)
\tfreq: 2437
\tsignal: -55.00 dBm
\tSSID: SAE_Guest_Open
BSS aa:bb:cc:dd:ee:02(on wlan0)
\tfreq: 5180
\tsignal: -48.00 dBm
\tSSID: CorpWPA3
\tRSN: * Version: 1
\t\t * Authentication suites: SAE
BSS aa:bb:cc:dd:ee:03(on wlan0)
\tfreq: 5200
\tsignal: -61.00 dBm
\tSSID: EnhancedOpen
\tRSN: * Version: 1
\t\t * Authentication suites: OWE
''';
      final iwNets = parseLinuxIwScan(iwSample);
      expect(iwNets.length, equals(3));
      expect(iwNets[0].security, equals('OPEN'));
      expect(iwNets[1].security, equals('WPA3'));
      expect(iwNets[2].security, equals('OWE'));

      // 7. Windows netsh marks connected BSSID and ignores Station count.
      const winNetshNets = '''
SSID 1 : Studio
    Authentication          : WPA2-Personal
    BSSID 1                 : aa:bb:cc:11:22:01
         Signal             : 85%
         Station count      : 4
         Band               : 5 GHz
         Channel            : 36
    BSSID 2                 : aa:bb:cc:11:22:02
         Signal             : 50%
         Band               : 5 GHz
         Channel            : 44
''';
      const winNetshIface = '''
    Name                   : Wi-Fi
    SSID                   : Studio
    BSSID                  : aa:bb:cc:11:22:01
    Signal                 : 85%
    Channel                : 36
''';
      final winParsed = markConnectedNetshNetworks(parseNetshWlanNetworks(winNetshNets), winNetshIface);
      expect(winParsed[0].channel, equals(36));
      expect(winParsed[0].isConnected, isTrue);
      expect(winParsed[1].isConnected, isFalse);
    });

    test('MCP scan_wifi scopes isVirtualGuestLaa strictly to connected AP and detects ssidRedacted', () async {
      final backend = DefaultCliMcpBackend(
        arpReader: _EmptyArpReader(),
        ipv6Reader: _EmptyIpv6Reader(),
        gatewayResolver: _NoGateway(),
        wifiScanner: _FixedWifiScanner(
          WifiScanResult(
            supported: true,
            source: 'linux-nmcli',
            scannedAt: DateTime.utc(2026, 12, 9),
            networks: const [
              WifiNetwork(ssid: 'OwnAP', bssid: '8C:9A:8F:AA:00:00', security: 'WPA2', isConnected: true),
              WifiNetwork(ssid: 'OwnAP_Guest', bssid: '8E:9A:8F:AA:00:02', security: 'WPA2', isConnected: false),
              WifiNetwork(ssid: 'NeighborEnterpriseVAP', bssid: '02:DE:AD:BE:EF:01', security: 'WPA2', isConnected: false),
            ],
          ),
        ),
        enrichHosts: false,
      );
      final res = await backend.scanWifi();
      expect(res['virtualGuestCount'], equals(1));
      expect(res['ssidRedacted'], isFalse);
      final nets = (res['networks'] as List).cast<Map<String, dynamic>>();
      expect(nets[0]['isVirtualGuestLaa'], isFalse);
      expect(nets[1]['isVirtualGuestLaa'], isTrue);
      expect(nets[2]['isVirtualGuestLaa'], isFalse);

      final redactedBackend = DefaultCliMcpBackend(
        arpReader: _EmptyArpReader(),
        ipv6Reader: _EmptyIpv6Reader(),
        gatewayResolver: _NoGateway(),
        wifiScanner: _FixedWifiScanner(
          WifiScanResult(
            supported: true,
            source: 'system_profiler',
            scannedAt: DateTime.utc(2026, 12, 9),
            networks: const [
              WifiNetwork(ssid: '<redacted>', bssid: '', security: 'WPA2', isConnected: true),
            ],
          ),
        ),
        enrichHosts: false,
      );
      final redactedRes = await redactedBackend.scanWifi();
      expect(redactedRes['ssidRedacted'], isTrue);
    });

    test('MCP get_site_survey exposes syncedSubnets & floorplan, SiteSurveyStore preserves upstreamIp/Source, and protocol/prompts/dataSource work', () async {
      final tmp = await Directory.systemTemp.createTemp('lk_w4_survey_mcp_');
      addTearDown(() async {
        if (await tmp.exists()) await tmp.delete(recursive: true);
      });
      final surveyStore = SiteSurveyStore(File('${tmp.path}/${BridgeFiles.siteSurvey}'));
      final parsedSurvey = SiteSurveyProjectSnapshot.parse({
        'schema': BridgeProtocol.siteProjectSchema,
        'projectName': 'Harbour Cafe',
        'sourcePlatform': 'android',
        'exportedAt': '2026-12-09T01:00:00Z',
        'scannedSubnets': [
          {
            'subnetCidr': '192.168.50.0/24',
            'gatewayIp': '192.168.50.1',
            'scannedAt': '2026-12-09T01:00:00Z',
            'hosts': [
              {
                'ip': '192.168.50.25',
                'mac': '00:03:93:11:22:33',
                'vendor': 'Star Micronics',
                'upstreamIp': '192.168.50.10',
                'upstreamSource': 'Attached-Devices table @ 192.168.50.10',
              },
            ],
          },
        ],
        'floorplan': {
          'title': 'Ground Floor',
          'templateId': 'hospitality_pub',
          'aspectRatio': 1.5,
        },
      });
      expect(parsedSurvey, isNotNull);
      expect(parsedSurvey!.scannedSubnets.first['hosts'][0]['upstreamIp'], equals('192.168.50.10'));
      expect(parsedSurvey.scannedSubnets.first['hosts'][0]['upstreamSource'], contains('192.168.50.10'));
      await surveyStore.save(parsedSurvey);

      final backend = DefaultCliMcpBackend(
        configDirOverride: tmp.path,
        arpReader: _EmptyArpReader(),
        ipv6Reader: _EmptyIpv6Reader(),
        gatewayResolver: _NoGateway(),
        enrichHosts: false,
      );
      final surveyRes = await backend.getSiteSurvey();
      expect(surveyRes['hasSyncedSurvey'], isTrue);
      expect((surveyRes['syncedSubnets'] as List).length, equals(1));
      expect((surveyRes['floorplan'] as Map)['title'], equals('Ground Floor'));

      final safeRes = await backend.listSafeModeHosts();
      expect(safeRes['dataSource'], equals('saved'));
      expect(safeRes['scannedAt'], isNotEmpty);
      expect(safeRes['safeModeHostCount'], equals(1));

      final summaryRes = await backend.exportAuditSummary();
      expect(summaryRes['dataSource'], equals('saved'));
      expect(summaryRes['scannedAt'], isNotEmpty);
      expect(summaryRes['subnetCount'], equals(1));

      // Negotiate 2025-06-18 protocolVersion and reject non-string/unknown prompt args.
      final mcp = LanKinetixMcpServer(backend: backend);
      final initResp = await mcp.handleJsonRpcLine(
        jsonEncode({
          'jsonrpc': '2.0',
          'id': 1,
          'method': 'initialize',
          'params': {'protocolVersion': '2025-06-18'},
        }),
      );
      expect((initResp!['result'] as Map)['protocolVersion'], equals('2025-06-18'));

      final badPromptObj = await mcp.handleJsonRpcLine(
        jsonEncode({
          'jsonrpc': '2.0',
          'id': 2,
          'method': 'prompts/get',
          'params': {
            'name': 'lan_security_audit',
            'arguments': {'venue': {'bad': 1}},
          },
        }),
      );
      expect((badPromptObj!['error'] as Map)['code'], equals(-32602));

      final badPromptExtra = await mcp.handleJsonRpcLine(
        jsonEncode({
          'jsonrpc': '2.0',
          'id': 3,
          'method': 'prompts/get',
          'params': {
            'name': 'epos_printer_safety_check',
            'arguments': {'unexpected': 'x'},
          },
        }),
      );
      expect((badPromptExtra!['error'] as Map)['code'], equals(-32602));
    });

    test('version --json, proxy-MAC diff stability, quoted REPL tokenizer, loopback pairing URI, QuarantineStore no-op remove & BridgeServer streaming upload', () async {
      // 1. version --json outputs valid JSON.
      final out = StringBuffer();
      final code = await runStandaloneCli(['version', '--json'], out: out, err: StringBuffer());
      expect(code, equals(0));
      final verJson = jsonDecode(out.toString()) as Map<String, dynamic>;
      expect(verJson['name'], equals('lankinetix'));
      expect(verJson['version'], isNotEmpty);

      // 2. computeLanHostDiff avoids false churn when a MAC transitions from 1 host to 2 proxy-MAC hosts.
      final diff = computeLanHostDiff(
        const [
          {'ip': '192.168.1.10', 'mac': '02:0F:B5:00:00:01'},
        ],
        const [
          {'ip': '192.168.1.10', 'mac': '02:0F:B5:00:00:01'},
          {'ip': '192.168.1.11', 'mac': '02:0F:B5:00:00:01'},
        ],
      );
      expect(diff.unchangedCount, equals(1));
      expect(diff.removed, isEmpty);
      expect(diff.added.length, equals(1));
      expect(diff.added.first['ip'], equals('192.168.1.11'));

      // 3. tokenizeCliLine preserves quoted strings.
      expect(
        tokenizeCliLine('export --venue "Harbour Cafe" --out \'/tmp/my reports\' --current-only'),
        equals(['export', '--venue', 'Harbour Cafe', '--out', '/tmp/my reports', '--current-only']),
      );

      // 4. BridgePairingParseResult accepts 127.0.0.1 (--bind 127.0.0.1).
      final loopUri = BridgePairingInfo(
        ip: '127.0.0.1',
        port: 8787,
        token: 'A' * 32,
        certSha256: 'B' * 64,
      ).toUri();
      expect(BridgePairingParseResult.parse(loopUri).isValid, isTrue);

      // 5. QuarantineStore.remove is a true no-op when IP is absent (never creates file).
      final tmp = await Directory.systemTemp.createTemp('lk_w4_qnoop_');
      addTearDown(() async {
        if (await tmp.exists()) await tmp.delete(recursive: true);
      });
      final qFile = File('${tmp.path}/quarantine.json');
      final qStore = QuarantineStore(qFile);
      expect(await qStore.remove('192.168.1.99'), isFalse);
      expect(await qFile.exists(), isFalse);

      // 6. BridgeServer streams /api/throughput/upload with O(1) memory & exposes arpSweepSucceeded/wifiScanPending.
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
        wifiScanner: _FixedWifiScanner(WifiScanResult(supported: true, source: 'test', networks: const [])),
        airspaceScanner: _NoAirspace(),
        log: (_) {},
      );
      await server.start();
      addTearDown(() async => server.stop());

      expect(server.latestSnapshot['wifiSupported'], isTrue);
      expect(server.latestSnapshot['wifiScanPending'], isFalse);
      expect(server.latestSnapshot['arpSweepSucceeded'], isTrue);
      expect(server.latestSnapshot['clientIsolationDetected'], isFalse);

      final payload = List<int>.filled(32768, 0x5A);
      final headers = BridgeProtocol.signRequest(
        token: token,
        method: 'POST',
        path: BridgeProtocol.pathThroughputUp,
        bodyBytes: payload,
      );
      final client = HttpClient()..findProxy = (_) => 'DIRECT';
      addTearDown(client.close);
      final req = await client.postUrl(
        Uri(scheme: 'http', host: '127.0.0.1', port: server.httpPort, path: BridgeProtocol.pathThroughputUp),
      );
      req.headers.contentLength = payload.length;
      headers.forEach(req.headers.set);
      req.add(payload);
      final resp = await req.close();
      expect(resp.statusCode, equals(200));
      final bodyMap = jsonDecode(await utf8.decodeStream(resp)) as Map<String, dynamic>;
      expect(bodyMap['ok'], isTrue);
      expect(bodyMap['receivedBytes'], equals(32768));

      // 7. export --current-only flag parses cleanly and preserves existing site_profile.json untouched.
      final exportParsed = parseCliArgs(['export', '--current-only', '--venue', 'Temp Check']);
      expect(exportParsed.error, isNull);
      expect(exportParsed.currentOnly, isTrue);
    });

    test('computeLanHostDiff reconciles extender proxy-MAC vs realHardwareMac without false added+removed', () {
      const baseline = <Map<String, dynamic>>[
        {
          'ip': '192.168.0.49',
          'mac': '02:0F:B5:0B:32:31',
          'realHardwareMac': 'B4:62:2E:0B:32:31',
          'hostname': 'card-reader-2',
        },
        {
          'ip': '192.168.0.1',
          'mac': 'C0:A3:6E:D1:B5:79',
          'hostname': 'skyrouter',
        },
      ];
      // Live scan sees the same extender proxy MAC at .49 without resolving realHardwareMac.
      const liveSameIp = <Map<String, dynamic>>[
        {
          'ip': '192.168.0.49',
          'mac': '02:0F:B5:0B:32:31',
          'hostname': 'card-reader-2',
        },
        {
          'ip': '192.168.0.1',
          'mac': 'C0:A3:6E:D1:B5:79',
          'hostname': 'skyrouter',
        },
      ];
      final diffSame = computeLanHostDiff(baseline, liveSameIp);
      expect(diffSame.added, isEmpty);
      expect(diffSame.removed, isEmpty);
      expect(diffSame.ipChanged, isEmpty);
      expect(diffSame.unchangedCount, equals(2));

      // Same proxy MAC moving to a new IP reports ipChanged (not added+removed).
      const liveMovedIp = <Map<String, dynamic>>[
        {
          'ip': '192.168.0.55',
          'mac': '02:0F:B5:0B:32:31',
          'hostname': 'card-reader-2',
        },
        {
          'ip': '192.168.0.1',
          'mac': 'C0:A3:6E:D1:B5:79',
          'hostname': 'skyrouter',
        },
      ];
      final diffMoved = computeLanHostDiff(baseline, liveMovedIp);
      expect(diffMoved.added, isEmpty);
      expect(diffMoved.removed, isEmpty);
      expect(diffMoved.ipChanged.length, equals(1));
      expect(diffMoved.ipChanged.first.previousIp, equals('192.168.0.49'));
      expect(diffMoved.ipChanged.first.currentIp, equals('192.168.0.55'));
      expect(diffMoved.unchangedCount, equals(1));

      // A genuinely different MAC at .49 is still flagged as removed + added.
      const liveRogue = <Map<String, dynamic>>[
        {
          'ip': '192.168.0.49',
          'mac': 'AA:BB:CC:DD:EE:FF',
          'hostname': 'rogue',
        },
        {
          'ip': '192.168.0.1',
          'mac': 'C0:A3:6E:D1:B5:79',
          'hostname': 'skyrouter',
        },
      ];
      final diffRogue = computeLanHostDiff(baseline, liveRogue);
      expect(diffRogue.added.length, equals(1));
      expect(diffRogue.removed.length, equals(1));
      expect(diffRogue.unchangedCount, equals(1));
    });
  });
}
