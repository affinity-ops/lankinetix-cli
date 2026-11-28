/// LanKinetix Desktop Bridge CLI entrypoint (isolated copy in `lankinetix_cli/`).
///
/// Directly starts the Companion L2 Desktop Bridge server on `:8787` so
/// `dart run bin/lankinetix_desktop_bridge.dart` matches the documented workflow.
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
library;

import 'dart:async';
import 'dart:io';

import 'package:lankinetix_cli/bridge/bridge_cli.dart';

Future<void> main(List<String> args) async {
  final bridgeArgs = (args.isNotEmpty &&
          (args.first.trim() == 'bridge' || args.first.trim() == '--bridge'))
      ? args.sublist(1)
      : args;

  await runZonedGuarded(
    () async {
      try {
        final code = await runBridgeCli(bridgeArgs);
        if (code != 0) {
          exitCode = code;
        }
      } catch (error) {
        stderr.writeln('[LanKinetix Bridge] Fatal error: $error');
        exitCode = 1;
      }
    },
    (Object error, StackTrace stack) {
      // Ignore asynchronous TCP RST / broken pipe from LAN hosts during port sweeps
      if (error is SocketException ||
          error is HttpException ||
          error is HandshakeException) {
        return;
      }
      stderr.writeln(
        '[LanKinetix Bridge] Non-fatal async error: ${error.runtimeType}',
      );
    },
  );
}
