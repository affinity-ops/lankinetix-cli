/// LanKinetix Standalone CLI entrypoint.
///
/// Isolated in `lankinetix_cli/` so CLI development and packaging never touch the
/// main Flutter application codebase or conflict with a running Desktop Bridge on `:8787`.
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
library;

import 'dart:async';
import 'dart:io';

import 'package:lankinetix_cli/cli/standalone_cli.dart';

Future<void> main(List<String> args) async {
  await runZonedGuarded(
    () async {
      try {
        final code = await runStandaloneCli(args);
        if (code != 0) {
          exitCode = code;
        }
      } catch (error) {
        stderr.writeln('[LanKinetix CLI] Fatal error: $error');
        exitCode = 1;
      }
    },
    (Object error, StackTrace stack) {
      // Ignore asynchronous TCP RST / broken pipe from LAN hosts during port sweeps
      if (error is SocketException || error is HttpException || error is HandshakeException) {
        return;
      }
      stderr.writeln('[LanKinetix CLI] Non-fatal async error: ${error.runtimeType}');
    },
  );
}
