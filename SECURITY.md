# Security Policy — LanKinetix CLI, L2 Bridge & MCP Server

## Security Design Guarantees

1. **Permanent Hardware Safe-Mode:** TCP ports `8080`, `8081`, `9100`, `9101`, and `9102` are permanently quarantined across all host discovery and enrichment paths to protect thermal receipt printers and EPOS/card payment terminals. Active sockets use `SO_LINGER = 0` (`RST`) teardown.
2. **Strictly Read-Only MCP (`lankinetix mcp`):**
   - Zero file writes and zero state mutations.
   - Zero Wake-on-LAN or packet-injection tools exposed over MCP.
   - Refuses symlinks on configuration directories and profile files.
   - Never reads or exposes `bridge_token`, TLS private keys (`key.pem`), or licence files.
   - Enforces a `262,144`-byte maximum line buffer and strict JSON-RPC 2.0 validation.
3. **Hardened Companion L2 Bridge (`:8787`):**
   - Self-signed EC P-256 TLS certificate (RSA-2048 fallback) with SHA-256 certificate pinning in the pairing QR URI.
   - Zero-plaintext `HMAC-SHA256` request signing (`X-LanKinetix-Bridge-Signature`) + `±30s` timestamp window + bounded `2,048`-entry single-use `X-LanKinetix-Bridge-Nonce` replay guard.
   - Fail-closed browser CSRF / Origin / `Sec-Fetch-Site` enforcement and pre-auth body size caps.
   - `0600` file permissions on stored bridge credentials and survey files.
4. **Zero Cloud Telemetry:** LanKinetix CLI sends zero analytics, crash reports, or network inventories to ASAI or third-party servers.

## Reporting a Vulnerability

Please report security issues privately by emailing **`info@lankinetix.com`** with reproduction steps, affected OS/version, and impact. We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.
