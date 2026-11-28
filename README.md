# LanKinetix CLI, L2 Desktop Bridge & Local MCP Server

```text
╔══════════════════════════════════════════════════════════════════════════════════════════════════╗
║  ██╗      █████╗ ███╗   ██╗██╗  ██╗██╗███╗   ██╗███████╗████████╗██╗██╗  ██╗      .·:°*°:·.      ║
║  ██║     ██╔══██╗████╗  ██║██║ ██╔╝██║████╗  ██║██╔════╝╚══██╔══╝██║╚██╗██╔╝    .·  .---.  ·.    ║
║  ██║     ███████║██╔██╗ ██║█████╔╝ ██║██╔██╗ ██║█████╗     ██║   ██║ ╚███╔╝    :  /   _   \  :   ║
║  ██║     ██╔══██║██║╚██╗██║██╔═██╗ ██║██║╚██╗██║██╔══╝     ██║   ██║ ██╔██╗    : |   (_)━━━| :   ║
║  ███████╗██║  ██║██║ ╚████║██║  ██╗██║██║ ╚████║███████╗   ██║   ██║██╔╝ ██╗    ·.  '---'  .·    ║
║  ╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝╚═╝  ╚═╝      '·:._.:·'      ║
╠══════════════════════════════════════════════════════════════════════════════════════════════════╣
║  ASAI // AFFINITY SMART AI  │  L2 ARP • IPv6 NDP • HARDWARE SAFE-MODE • LOCAL READ-ONLY MCP      ║
║  lankinetix.com             │  Free Open-Source CLI v3.2.4 & Companion L2 Bridge v3.0.0          ║
╚══════════════════════════════════════════════════════════════════════════════════════════════════╝
```

**Local-first, zero-cloud LAN & Wi-Fi forensics CLI, Companion L2 Bridge (`:8787`), and read-only Model Context Protocol (MCP) server (`lankinetix mcp`) — with permanent Hardware Safe-Mode for EPOS card terminals and thermal receipt printers.**

> **Zero cloud accounts. Zero developer telemetry. Zero subscription.**  
> Engineered by Patrick Matthews • [ASAI (Affinity Smart AI)](https://affinitysmartai.co.uk) • [lankinetix.com](https://lankinetix.com)

---

## Why LanKinetix CLI?

- **Permanent Hardware Safe-Mode (`TCP 8080, 8081, 9100–9102` Quarantined):** Never triggers receipt-printer garbage rolls (Epson TM, Star Micronics, Zebra, Brother, HP JetDirect) or freezes single-socket EPOS payment terminals (Ingenico, Verifone, PAX, Worldpay, Clover). Uses `SO_LINGER=0` (`RST`) teardown and guards `Apple, Inc.` macOS CUPS (`TCP/631`) from false-positive printer alerts.
- **Built-In Read-Only MCP Server (`lankinetix mcp`):** Plug live local LAN discovery, baseline drift detection, 40,399+ IEEE OUI lookups, Safe-Mode inventory, and site survey summaries straight into **Claude Desktop, Cursor, Windsurf, Antigravity, or local LLMs (Ollama / Open WebUI)** over `stdio` JSON-RPC 2.0 — with zero disk writes, zero packet injection, and zero secret file reads.
- **Dual-Stack IPv4 ARP + IPv6 Neighbor Discovery:** Parses OS kernel ARP + IPv6 neighbor caches (`ndp -an` / `ip -6 neigh` / `netsh`) alongside safe mDNS, UPnP/SSDP, NetBIOS, and Gateway PTR enrichment.
- **Free Companion L2 Bridge (`:8787` TLS + HMAC-SHA256 + QR Pairing):** Gives the free Android app 100% Layer-2 kernel ARP MAC visibility, L2 extender/mesh parent mapping, 802.11 airspace capture, and local LAN throughput benchmarks without rooting your phone.
- **40,399+ Offline IEEE OUI Vendors:** Compressed `.bin.gz` RAM lookup — works 100% air-gapped.
- **Home Assistant & Automation Ready:** Clean `--json` output, baseline `diff`, Wake-on-LAN, and HTML5/Print-to-PDF audit reports ([view a live sample venue report](https://lankinetix.com/sample-audit-report.html)).

---

## Pre-Compiled Native Binaries (Zero Dart SDK Required)

Download ready-to-run native `v3.2.4` binaries (bundled with `assets/oui_vendors.bin.gz`, `assets/tcp_services.bin.gz`, and `SHA256SUMS.txt`) from **[GitHub Releases](https://github.com/affinity-ops/lankinetix-cli/releases)** or **[lankinetix.com/downloads.html](https://lankinetix.com/downloads.html#cli-bridge)**:

| Platform | Architecture | Archive |
| :--- | :--- | :--- |
| **macOS** | Apple Silicon (`arm64`) | `lankinetix-cli-v3.2.4-macos-arm64.zip` |
| **macOS** | Intel (`x86_64`) | `lankinetix-cli-v3.2.4-macos-x86_64.zip` |
| **Windows** | `x64` | `lankinetix-cli-v3.2.4-windows-x64.zip` |
| **Linux** | `x64` | `lankinetix-cli-v3.2.4-linux-x64.zip` |
| **Linux / Raspberry Pi** | `arm64` | `lankinetix-cli-v3.2.4-linux-arm64.zip` |

Unzip (keep `assets/` next to the binary) and run:

```bash
./lankinetix --help
./lankinetix scan
./lankinetix --bridge
```

---

## Local Read-Only MCP Server (`lankinetix mcp`)

Connect LanKinetix directly to **Claude Desktop**, **Cursor**, **Windsurf**, **Antigravity**, or any MCP-compatible AI client so your assistant can inspect your local LAN safely without uploading data to a cloud scanner:

```json
{
  "mcpServers": {
    "lankinetix": {
      "command": "/absolute/path/to/lankinetix",
      "args": ["mcp"]
    }
  }
}
```

### Exposed Read-Only MCP Tools (`JSON-RPC 2.0` over `stdio`)

Every tool carries human-readable **`LanKinetix • ...`** titles, official MCP read-only/local annotations (`readOnlyHint: true`, `openWorldHint: false`), and `poweredBy` provenance, while `lankinetix mcp` prints the `LanKinetix × ASAI` ASCII radar banner cleanly to `stderr` (keeping `stdout` 100% pure JSON-RPC 2.0):

| Tool | Description |
| :--- | :--- |
| `scan_subnet` | Live read-only IPv4 ARP + IPv6 neighbor discovery & Safe-Mode host enrichment on the active `/24`. |
| `diff_baseline` | Compares the live LAN against saved `site_profile.json` (added, removed, and IP-drifted devices) without modifying disk state. |
| `lookup_oui` | Instant offline IEEE OUI vendor lookup (40,399+ prefixes) + Locally Administered Address (`LAA`) randomization check. |
| `get_site_survey` | Reads saved local subnets and synced Mobile ↔ Desktop `lankinetix.site_project.v1` walk-test waypoints. |
| `list_safe_mode_hosts` | Lists detected printers & EPOS/payment terminals protected by Hardware Safe-Mode (`8080, 8081, 9100–9102` quarantined). |
| `export_audit_summary` | Computes KPIs, dual-stack IPv6 counts, and walk-test coverage summaries without writing files. |

### Built-In MCP Slash-Command Prompts (`prompts/list`)

Supported clients (Claude Desktop, Cursor, etc.) automatically surface three ready-to-run LanKinetix workflows:
- **`lan_security_audit`** — Full Safe-Mode LAN inventory + unknown-device baseline diff table.
- **`epos_printer_safety_check`** — Verify thermal printers & EPOS payment terminals protected under Hardware Safe-Mode.
- **`wifi_walktest_report`** — Room-by-room Wi-Fi walk-test summary flagging weak (`< -70 dBm`) and dead-spot (`< -78 dBm`) zones.

**Security boundaries:** `lankinetix mcp` is strictly read-only — zero file writes, zero Wake-on-LAN or packet injection, refuses symlinks, never reads bridge tokens or private TLS keys, enforces a `256 KiB` per-line cap, and keeps Hardware Safe-Mode permanently active. See [SECURITY.md](SECURITY.md).

---

## CLI Command Reference

```bash
lankinetix                                    # Interactive terminal console (never binds :8787)
lankinetix scan [--json]                      # L2 ARP + IPv6 NDP + Safe-Mode host enrichment
lankinetix wifi [--json]                      # 802.11 Wi-Fi channel & Virtual Guest LAA (0x02) audit
lankinetix airspace [--json]                  # Live 802.11 client station capture (tcpdump -I Radiotap)
lankinetix guest [--json]                     # Cross-subnet Guest /24 sweep via Gateway DNS PTR
lankinetix diff [--no-save] [--json]          # Diff live LAN against saved site_profile.json baseline
lankinetix profile list|clear                 # Inspect or clear saved baseline subnets
lankinetix oui <mac> [mac2 ...] [--json]      # Offline IEEE OUI vendor lookup (40,399+ prefixes)
lankinetix wol <mac> [--broadcast <ip>]       # Send Wake-on-LAN UDP/9 magic packet
lankinetix export [--venue "Site"] [--out ./] # Generate JSON + printable HTML5/PDF audit report
lankinetix mcp [--config-dir <dir>]           # Start read-only stdio MCP server for AI assistants
lankinetix --bridge [flags]                   # Start TLS + HMAC-SHA256 L2 Bridge on :8787 with ANSI QR
```

Global flags: `--json`, `--no-color` (or `NO_COLOR=1`), `--config-dir <path>`.  
Bridge flags: `--bind <ip>`, `--port <1..65535>`, `--udp-port <0..65535>`, `--rotate-token`, `--allow-plaintext-lan`, `--no-qr`.

---

## Build & Test From Source (Dart `^3.7.2`)

```bash
dart pub get
dart analyze
dart test

# Compile a standalone native executable:
mkdir -p build
dart compile exe bin/lankinetix.dart -o build/lankinetix
./build/lankinetix oui 00:03:93:11:22:33 --json
```

---

## Upgrade Path: From Free CLI to Full Native Apps (Zero Subscriptions for Solo Users)

This CLI, Companion L2 Bridge (`:8787`), and read-only MCP server are **free and open-source forever (GPL-3.0)**. When you want visual 2D/3D network maps, 2.4/5/6 GHz Wi-Fi 7 channel analysis, room-by-room walk-test surveys, architectural floorplan heatmaps, or white-label A4 client handover PDFs, upgrade directly to the native apps — with **zero cloud accounts, zero telemetry, and a 14-day refund window**:

| Step | Edition | Price | Best For | What It Unlocks Over the Free CLI | Get Started |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Start Free** | **CLI, L2 Bridge & MCP** *(this repo)* | **£0 forever** | Terminal pros, Raspberry Pi, Home Assistant & AI agents | Dual-stack ARP + IPv6 discovery, Hardware Safe-Mode, `lankinetix mcp`, `--json` / baseline `diff`, and `:8787` QR Bridge daemon | [Download Free Binaries](https://lankinetix.com/downloads.html#cli-bridge) |
| **2. Add Mobile** | **Android Standard & Mobile Pro** | **Free app** + optional **one-time Pro unlock** *(live Google Play pricing)* | Pocket diagnostics, Wi-Fi surveys & on-site walk-tests | Pairs free with this CLI Bridge (`:8787`) for 100% kernel ARP MACs; Mobile Pro adds 2.4/5/6 GHz Wi-Fi 7 Equalizer, 1 Hz 24-zone Walk-Test, 3D Orbit, Floorplan Heatmaps, Evil Twin radar, ONVIF/RTSP & BLE homing | [Join Android Closed Beta](https://lankinetix.com/beta.html) |
| **3. Solo Desktop** | **LanKinetix Desktop Edition** *(1 Seat)* | **£29 one-time** *(perpetual — no subscription)* | Homelabbers, sysadmins & power users leaving Fing | Full native Desktop GUI with embedded `:8787` Bridge, 60 FPS 3D Orbit, Floorplan IDW & `-60/-70/-78 dBm` Iso-Contours, Enterprise AP OUI Allowlist & 100% offline RFC 8032 Ed25519 licence (`Windows x64` & `Linux x64` downloads ready now; notarized macOS `.dmg` coming soon — included in your paid licence) | [**Buy Desktop (£29) →**](https://buy.polar.sh/polar_cl_jJy3CPW80rMxGuF543bfPBn3HZLiSAsZFcznX0PNM4q) · [Details](https://lankinetix.com/for-homelab.html) |
| **4. Commercial / Client Work** | **LanKinetix Commercial Multi-Tech** *(3 Named Techs)* | **£149 / year** | Wi-Fi, CCTV, fibre & EPOS field installers and MSPs | Everything in Desktop for **3 named technicians** + **White-Label Client A4 Handover PDFs** with your company logo, Before-vs-After Floorplan Iso-Contour sheets, and 1-tap Mobile ↔ Desktop survey handoff (`Windows x64` & `Linux x64` ready now; notarized macOS `.dmg` coming soon — included in your paid licence) | [**Buy Commercial (£149/yr) →**](https://buy.polar.sh/polar_cl_z4L6afvfXhnD8bwj3Q293pwVU0eDAySZYjN5W3mUCE0) · [Live Sample PDF](https://lankinetix.com/sample-audit-report.html) · [For Installers](https://lankinetix.com/for-installers.html) |

### How Offline Purchase & Activation Works
1. **Checkout via Polar** (our Merchant of Record handling UK/EU VAT invoices automatically) — **14-day no-questions refund window** on Desktop and Commercial licences.
2. **Instant Download & Signed Offline Key:** Download the native Desktop package immediately from your Polar order page; your signed **`LK1-...` RFC 8032 Ed25519 licence key** arrives by email within a minute.
3. **100% Offline Verification:** Paste your key into LanKinetix Desktop once — it verifies locally using embedded Ed25519 cryptography with **no cloud accounts and no remote licence check-ins**, so it works reliably on air-gapped client sites.

> **Want to see what clients actually receive?** Open a real exported handover report generated by the LanKinetix engine: **[View Live Sample A4 Handover Report →](https://lankinetix.com/sample-audit-report.html)**

---

## License

`lankinetix-cli` is licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see [LICENSE](LICENSE).  
You are free to audit, compile, run, and contribute to the CLI, L2 Bridge, and MCP server. Commercial proprietary redistribution requires a separate commercial licence from Patrick Matthews / ASAI (`info@lankinetix.com`).
