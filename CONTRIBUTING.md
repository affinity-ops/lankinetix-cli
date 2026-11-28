# Contributing to LanKinetix CLI

Thank you for your interest in contributing to **LanKinetix CLI, L2 Bridge & Local MCP Server**!

## Development Checks

Before opening a pull request, please verify:

```bash
dart pub get
dart analyze
dart test
```

All analyzer checks must report `No issues found!` and all tests must pass with zero failures.

## Non-Negotiable Safety Rules

- **Hardware Safe-Mode:** Never weaken TCP port quarantine (`8080`, `8081`, `9100–9102`), printer/EPOS classification, `Apple, Inc.` macOS CUPS `TCP/631` false-positive guards, or `SO_LINGER=0` teardown.
- **Read-Only MCP:** `lankinetix mcp` must remain strictly read-only (no disk writes, no packet injection/WoL, no credential reads, symlink refusal preserved).
- **Zero Telemetry:** Never add analytics, crash-reporting SDKs, or outbound cloud calls.

## Contributor Licensing Notice

This repository is licensed under **GNU GPL v3.0**. By submitting a pull request, you confirm that your contribution is your own original work and grant Patrick Matthews / ASAI (Affinity Smart AI) a perpetual, worldwide, royalty-free, irrevocable licence to distribute your contribution both under GPL-3.0 in this repository and within LanKinetix's commercial Desktop and Mobile editions.
