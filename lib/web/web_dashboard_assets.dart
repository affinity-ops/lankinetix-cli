/// Embedded static HTML, CSS, and vanilla JS assets for the LanKinetix Self-Hosted Web UI.
///
/// Security invariants:
/// - Zero external CDNs, fonts, or scripts (100% air-gap safe).
/// - Strict CSP: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`.
/// - Zero `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, or native `alert()`/`confirm()`/`prompt()`.
/// - All dynamic data (hostnames, vendors, MACs, events) is rendered exclusively via `textContent` and `createElement`/`createElementNS`.
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
library;

const String webDashboardHtml = '''<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="referrer" content="no-referrer">
  <title>LanKinetix — Self-Hosted LAN Monitor</title>
  <link rel="icon" type="image/png" href="/logo.png">
  <link rel="stylesheet" href="/app.css?v=336">
  <script defer src="/app.js?v=336"></script>
</head>
<body>
  <div id="auth-gate" class="auth-gate" hidden>
    <div class="auth-panel">
      <div class="brand-lockup">
        <img src="/logo.png" alt="LanKinetix" class="brand-logo" width="44" height="44">
        <div class="brand-text">
          <div class="brand-title-row">
            <span class="brand-name">LanKinetix</span>
            <span id="auth-site-badge" class="site-badge" hidden></span>
          </div>
          <span class="brand-sub">Docker Web UI <span class="brand-sep" aria-hidden="true">·</span> <span class="brand-safe"><span class="safe-dot" aria-hidden="true"></span>Hardware Safe-Mode Locked</span></span>
        </div>
      </div>
      <h1>Sign in to your local LAN monitor</h1>
      <p class="muted">
        Enter the access password (<code>LANKINETIX_WEB_PASS</code>) or the startup token printed in your container logs. All data stays strictly on your own network.
      </p>
      <form id="login-form" class="login-form" autocomplete="off">
        <label for="login-secret">Access Password or Startup Token</label>
        <input id="login-secret" name="secret" type="password" autocomplete="current-password" required placeholder="Enter password or token">
        <p id="login-error" class="form-error" role="alert" hidden></p>
        <button id="login-submit" type="submit" class="btn btn-primary">Unlock Dashboard</button>
      </form>
      <p class="auth-foot">Hardware Safe-Mode permanently active (TCP 8080, 8081, 9100–9102 quarantined).</p>
    </div>
  </div>

  <div id="app-shell" class="app-shell" hidden>
    <header class="topbar">
      <div class="topbar-inner">
        <div class="brand-lockup">
          <img src="/logo.png" alt="LanKinetix" class="brand-logo" width="46" height="46">
          <div class="brand-text">
            <div class="brand-title-row">
              <span class="brand-name">LanKinetix</span>
              <span id="site-badge" class="site-badge" hidden></span>
            </div>
            <span class="brand-sub">Docker Web UI <span class="brand-sep" aria-hidden="true">·</span> <span id="safe-mode-pill" class="brand-safe"><span class="safe-dot" aria-hidden="true"></span>Hardware Safe-Mode Locked</span></span>
          </div>
        </div>
        <div class="topbar-actions">
          <button id="help-btn" type="button" class="btn btn-ghost">Docker Guide</button>
          <button id="password-btn" type="button" class="btn btn-ghost" hidden>Set Password</button>
          <button id="mask-btn" type="button" class="btn btn-ghost" aria-pressed="false">Mask IDs</button>
          <button id="qr-btn" type="button" class="btn btn-ghost" hidden>Pair Phone QR</button>
          <button id="scan-btn" type="button" class="btn btn-primary">Scan Now</button>
          <button id="logout-btn" type="button" class="btn btn-ghost" hidden>Sign Out</button>
        </div>
      </div>
    </header>

    <main class="main-wrap">
      <section class="meta-hero" aria-label="Network summary">
        <div class="meta-hero-head">
          <span class="meta-hero-kicker">Local Subnet Telemetry · Zero Cloud</span>
          <p class="meta-hero-note">Hardware Safe-Mode permanently shields TCP 8080, 8081 &amp; 9100–9102 on every sweep</p>
        </div>
        <div class="meta-strip">
          <div class="meta-item">
            <span class="meta-label">Subnet</span>
            <strong id="meta-subnet">—</strong>
          </div>
          <div class="meta-item">
            <span class="meta-label">Gateway</span>
            <strong id="meta-gateway">—</strong>
          </div>
          <div class="meta-item">
            <span class="meta-label">Last Scan</span>
            <strong id="meta-scanned">Waiting for first sweep…</strong>
          </div>
          <div class="meta-item">
            <span class="meta-label">Auto-Interval</span>
            <strong id="meta-interval">—</strong>
          </div>
          <div class="meta-item">
            <span class="meta-label">OUI DB</span>
            <strong id="meta-oui">—</strong>
          </div>
        </div>
      </section>

      <div id="startup-pass-banner" class="setup-banner" hidden>
        <span><strong>Temporary Startup Token Active:</strong> Set a permanent password now so it persists across container restarts (stored locally as a salted PBKDF2-HMAC-SHA256 hash — zero plaintext on disk).</span>
        <button id="startup-set-pass-btn" type="button" class="btn btn-primary">Set Permanent Password</button>
      </div>

      <div id="status-banner" class="status-banner" role="status" hidden></div>

      <section class="kpi-grid" aria-label="Live metrics">
        <div class="kpi-box">
          <span class="kpi-label">Live LAN Hosts</span>
          <strong id="kpi-hosts" class="kpi-val">0</strong>
        </div>
        <div class="kpi-box">
          <span class="kpi-label">Safe-Mode Protected</span>
          <strong id="kpi-safe" class="kpi-val kpi-val-mint">0</strong>
        </div>
        <div class="kpi-box">
          <span class="kpi-label">IPv6 Neighbours</span>
          <strong id="kpi-ipv6" class="kpi-val kpi-val-cyan">0</strong>
        </div>
        <div class="kpi-box">
          <span class="kpi-label">Diff Events Logged</span>
          <strong id="kpi-events" class="kpi-val kpi-val-amber">0</strong>
        </div>
      </section>

      <section id="qr-drawer" class="panel qr-panel" hidden aria-label="Mobile Companion Bridge Pairing">
        <div class="qr-layout">
          <div id="qr-svg-host" class="qr-svg-host" aria-label="Companion Bridge QR code"></div>
          <div class="qr-copy">
            <h2>Pair Your Phone With This Container (:8787 Bridge)</h2>
            <p class="muted">
              Open <strong>LanKinetix</strong> on Android or iOS → tap the <strong>Bridge</strong> pill → scan this QR code to stream real OS kernel ARP MACs and IPv6 neighbours to your phone over encrypted local TLS.
            </p>
            <p class="qr-meta">Endpoint: <code id="qr-endpoint">—</code> · TLS SHA-256: <code id="qr-fp">—</code></p>
            <button id="qr-close-btn" type="button" class="btn btn-ghost">Hide QR Panel</button>
          </div>
        </div>
      </section>

      <section class="panel" aria-labelledby="hosts-heading">
        <div class="panel-head">
          <div>
            <h2 id="hosts-heading">Active LAN Inventory</h2>
            <p id="hosts-subtitle" class="muted">Read-only L2 ARP, IPv6 NDP &amp; Safe-Mode discovery · Click any device row for full details</p>
          </div>
          <div class="toolbar">
            <input id="search-input" type="search" class="search-input" placeholder="Filter IP, MAC, vendor, hostname…" aria-label="Filter discovered hosts">
            <div class="filter-group" role="group" aria-label="Host filters">
              <button type="button" class="chip is-active" data-filter="all">All</button>
              <button type="button" class="chip" data-filter="safe">Safe-Mode</button>
              <button type="button" class="chip" data-filter="gateway">Gateway</button>
              <button type="button" class="chip" data-filter="ipv6">IPv6</button>
            </div>
          </div>
        </div>

        <div class="table-wrap">
          <table class="host-table">
            <thead>
              <tr>
                <th scope="col">IP Address</th>
                <th scope="col">Hardware MAC</th>
                <th scope="col">Vendor (Offline OUI)</th>
                <th scope="col">Identity &amp; Ports</th>
                <th scope="col">Latency</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody id="hosts-tbody"></tbody>
          </table>
        </div>
        <p id="hosts-empty" class="empty-note" hidden>No matching LAN hosts found.</p>
      </section>

      <section class="panel" aria-labelledby="events-heading">
        <div class="panel-head">
          <div>
            <h2 id="events-heading">Recent Network Diff Timeline</h2>
            <p class="muted">New devices joined, hosts gone offline, and DHCP IP shifts recorded across sweeps</p>
          </div>
          <div class="toolbar">
            <button id="clear-events-btn" type="button" class="btn btn-ghost">Clear History</button>
          </div>
        </div>
        <ul id="events-list" class="events-list"></ul>
        <p id="events-empty" class="empty-note">No changes detected yet — subsequent sweeps will log new joins, departures, and IP shifts here.</p>
      </section>
    </main>

    <div id="scan-modal" class="modal-backdrop scan-backdrop" hidden role="dialog" aria-modal="true" aria-labelledby="scan-modal-title">
      <div class="scan-modal-box">
        <div class="scan-radar-wrap" aria-hidden="true">
          <div class="scan-radar">
            <span class="radar-ring radar-ring-1"></span>
            <span class="radar-ring radar-ring-2"></span>
            <span class="radar-ring radar-ring-3"></span>
            <span class="radar-sweep"></span>
            <span class="radar-core"></span>
          </div>
        </div>
        <div class="scan-modal-head">
          <span class="meta-hero-kicker">Hardware Safe-Mode Active · TCP 8080/8081/9100–9102 Quarantined</span>
          <h3 id="scan-modal-title">Sweeping Local Network</h3>
          <p id="scan-modal-stage" class="scan-modal-stage">Starting local subnet sweep…</p>
        </div>
        <progress id="scan-progress-bar" class="scan-progress-bar" max="100" value="8" aria-label="Network scan progress"></progress>
        <div class="scan-live-grid">
          <div class="scan-live-cell">
            <span class="scan-live-label">Hosts Found</span>
            <strong id="scan-count-hosts" class="scan-live-val">0</strong>
          </div>
          <div class="scan-live-cell">
            <span class="scan-live-label">Enriched</span>
            <strong id="scan-count-enriched" class="scan-live-val scan-live-cyan">0 / 0</strong>
          </div>
          <div class="scan-live-cell">
            <span class="scan-live-label">Safe-Mode</span>
            <strong id="scan-count-safe" class="scan-live-val scan-live-mint">0</strong>
          </div>
          <div class="scan-live-cell">
            <span class="scan-live-label">IPv6 Found</span>
            <strong id="scan-count-ipv6" class="scan-live-val scan-live-amber">0</strong>
          </div>
        </div>
        <div class="scan-modal-meta">
          <span id="scan-latest-host" class="mono muted">Waiting for L2 ARP replies…</span>
          <span id="scan-elapsed" class="mono muted">0.0s</span>
        </div>
        <div class="scan-modal-actions">
          <button id="scan-bg-btn" type="button" class="btn btn-ghost">Continue in Background</button>
        </div>
      </div>
    </div>

    <div id="host-modal" class="modal-backdrop scan-backdrop" hidden role="dialog" aria-modal="true" aria-labelledby="host-modal-title">
      <div class="detail-modal-box">
        <div class="detail-modal-head">
          <div>
            <span id="host-modal-kicker" class="meta-hero-kicker">Discovered LAN Host</span>
            <h3 id="host-modal-title">Device Details</h3>
          </div>
          <button id="host-modal-close" type="button" class="btn btn-ghost">Close</button>
        </div>
        <div id="host-modal-badges" class="detail-badges"></div>
        <dl id="host-modal-grid" class="detail-grid"></dl>
        <div class="detail-section">
          <span class="meta-label">Observed Safe TCP Ports</span>
          <div id="host-modal-ports" class="detail-chips"></div>
        </div>
        <div class="detail-section">
          <span class="meta-label">IPv6 Neighbour Addresses</span>
          <div id="host-modal-ipv6" class="detail-chips"></div>
        </div>
        <div class="detail-modal-foot">
          <span class="muted">Need active Smart Banner Grabber, ONVIF Camera Audit, or Client Handover PDFs? <a href="https://lankinetix.com/downloads.html" rel="noopener noreferrer" target="_blank">Explore Mobile Pro &amp; Desktop →</a></span>
          <div class="detail-foot-actions">
            <a id="host-modal-oui-link" href="https://lankinetix.com/oui-lookup.html" rel="noopener noreferrer" target="_blank" class="btn btn-ghost">OUI Lookup ↗</a>
            <button id="host-copy-ip" type="button" class="btn btn-primary">Copy IP</button>
          </div>
        </div>
      </div>
    </div>

    <div id="help-modal" class="modal-backdrop scan-backdrop" hidden role="dialog" aria-modal="true" aria-labelledby="help-modal-title">
      <div class="detail-modal-box help-modal-box">
        <div class="detail-modal-head">
          <div>
            <span class="meta-hero-kicker">LanKinetix CLI &amp; Container Reference</span>
            <h3 id="help-modal-title">Docker &amp; Self-Hosted Web UI Guide</h3>
          </div>
          <button id="help-modal-close" type="button" class="btn btn-ghost">Close</button>
        </div>

        <div class="help-sections">
          <section class="help-block">
            <h4>1. Why Docker Needs <code>network_mode: host</code></h4>
            <p class="muted">
              Standard Docker bridge networks isolate containers behind a private virtual subnet (<code>172.17.x.x</code>), hiding your real home or office router and devices. Setting <code>network_mode: host</code> lets LanKinetix read real OS kernel L2 ARP and IPv6 neighbours on your LAN with zero inbound firewall ports opened to the internet.
            </p>
          </section>

          <section class="help-block">
            <h4>2. Key Environment Variables &amp; Command Flags</h4>
            <ul class="help-list">
              <li><code>LANKINETIX_WEB_PASS</code> — Set a strong persistent sign-in password (12+ chars recommended). When omitted, a fresh random startup token is printed to container logs on each boot.</li>
              <li><code>--bind 0.0.0.0 --port 8788</code> — Bind port inside Docker (defaults to <code>127.0.0.1:8788</code> when run directly on macOS/Linux/Windows).</li>
              <li><code>--interval 300</code> — Background auto-sweep interval in seconds (default 5 min; set <code>0</code> for manual scans only). Changes are saved to <code>web_events.jsonl</code> on your mounted volume.</li>
              <li><code>--site-name "Label"</code> (or <code>LANKINETIX_SITE_NAME</code>) — Optional runtime label (max 48 chars) shown in the browser tab title, header pill, and JSON snapshot when running multiple containers across sites or VLANs.</li>
              <li><code>--with-bridge</code> — Also runs the encrypted <code>:8787</code> Companion L2 Bridge and unlocks the <strong>Pair Phone QR</strong> button so your Android/iOS app gets full hardware MACs.</li>
              <li><code>--no-auth</code> — Disables built-in login only if you already sit behind a private Tailscale/Authelia/Caddy auth proxy.</li>
            </ul>
          </section>

          <section class="help-block">
            <h4>3. Hardware Safe-Mode &amp; Privacy Boundaries</h4>
            <p class="muted">
              TCP ports <code>8080</code>, <code>8081</code>, and <code>9100–9102</code> are permanently quarantined across every scan so thermal receipt printers (Star, Epson, Zebra) and card terminals (Ingenico, Verifone, PAX) never spit blank paper or freeze. Zero data ever leaves your local network; click <strong>Mask IDs</strong> before sharing screenshots.
            </p>
          </section>

          <section class="help-block">
            <h4>4. Same Container Also Powers CLI, Home Assistant &amp; Local MCP</h4>
            <p class="muted">
              The same <code>ghcr.io/affinity-ops/lankinetix-cli</code> image also supports one-shot <code>scan --json</code>, <code>diff</code>, static HTML5 <code>export</code>, and the 7-tool local read-only <code>mcp</code> stdio server for Claude, Cursor, and Gemini.
            </p>
          </section>

          <section class="help-block">
            <h4>5. Full Online Documentation on lankinetix.com</h4>
            <div class="help-link-grid">
              <a class="help-link-card" href="https://lankinetix.com/for-homelab.html" rel="noopener noreferrer" target="_blank">
                <strong>Homelab &amp; Self-Hosted Guide ↗</strong>
                <span>Raspberry Pi, Docker, IPv6, Home Assistant &amp; local MCP setup</span>
              </a>
              <a class="help-link-card" href="https://lankinetix.com/docs.html" rel="noopener noreferrer" target="_blank">
                <strong>CLI, Bridge &amp; MCP Docs ↗</strong>
                <span>Full command flags, exit codes, TLS pinning &amp; JSON schemas</span>
              </a>
              <a class="help-link-card" href="https://lankinetix.com/field-guide.html" rel="noopener noreferrer" target="_blank">
                <strong>Field Guide &amp; 144-Term Glossary ↗</strong>
                <span>Plain-English troubleshooting, dBm thresholds &amp; networking A–Z</span>
              </a>
              <a class="help-link-card" href="https://lankinetix.com/guide-printers-epos-safe-mode.html" rel="noopener noreferrer" target="_blank">
                <strong>EPOS &amp; Printer Safe-Mode Guide ↗</strong>
                <span>Why generic port scanners break receipt printers &amp; card tills</span>
              </a>
              <a class="help-link-card" href="https://lankinetix.com/oui-lookup.html" rel="noopener noreferrer" target="_blank">
                <strong>Free 59,592+ MAC / OUI Lookup ↗</strong>
                <span>Zero-logging IEEE prefix anatomy &amp; vendor directory</span>
              </a>
              <a class="help-link-card" href="https://lankinetix.com/downloads.html" rel="noopener noreferrer" target="_blank">
                <strong>Mobile Pro, Desktop &amp; Commercial ↗</strong>
                <span>3D maps, 1 Hz walk-tests, floorplan heatmaps &amp; handover PDFs</span>
              </a>
            </div>
          </section>
        </div>
      </div>
    </div>

    <div id="password-modal" class="modal-backdrop scan-backdrop" hidden role="dialog" aria-modal="true" aria-labelledby="password-modal-title">
      <div class="detail-modal-box password-modal-box">
        <div class="detail-modal-head">
          <div>
            <span class="meta-hero-kicker">Local Credential Security · PBKDF2-HMAC-SHA256</span>
            <h3 id="password-modal-title">Set Permanent Dashboard Password</h3>
          </div>
          <button id="password-modal-close" type="button" class="btn btn-ghost">Close</button>
        </div>
        <p id="password-modal-desc" class="muted">
          Choose a strong password (12–128 characters; any symbols allowed). Only a salted cryptographic hash is stored in <code>web_auth.json</code> (mode <code>0600</code>) on your config volume.
        </p>
        <form id="password-form" class="login-form" autocomplete="off">
          <div id="current-pass-wrap" hidden>
            <label for="current-pass-input">Current Password</label>
            <input id="current-pass-input" type="password" autocomplete="current-password" placeholder="Enter current password">
          </div>
          <div>
            <label for="new-pass-input">New Password (minimum 12 characters)</label>
            <input id="new-pass-input" type="password" autocomplete="new-password" minlength="12" maxlength="128" required placeholder="At least 12 characters">
          </div>
          <div>
            <label for="confirm-pass-input">Confirm New Password</label>
            <input id="confirm-pass-input" type="password" autocomplete="new-password" minlength="12" maxlength="128" required placeholder="Re-enter new password">
          </div>
          <p id="password-error" class="form-error" role="alert" hidden></p>
          <p id="password-success" class="form-success" role="status" hidden></p>
          <div class="modal-actions">
            <button id="password-cancel-btn" type="button" class="btn btn-ghost">Cancel</button>
            <button id="password-submit-btn" type="submit" class="btn btn-primary">Save Password</button>
          </div>
        </form>
      </div>
    </div>

    <div id="confirm-modal" class="modal-backdrop" hidden role="dialog" aria-modal="true" aria-labelledby="confirm-title">
      <div class="modal-box">
        <h3 id="confirm-title">Clear diff event history?</h3>
        <p class="muted">This deletes saved join/leave timeline entries from your local config directory. Live inventory scans are unaffected.</p>
        <div class="modal-actions">
          <button id="confirm-cancel-btn" type="button" class="btn btn-ghost">Cancel</button>
          <button id="confirm-ok-btn" type="button" class="btn btn-danger">Clear History</button>
        </div>
      </div>
    </div>

    <footer class="app-footer">
      <span><strong>LanKinetix CLI &amp; Self-Hosted Web UI</strong> (GPL-3.0) · 100% local · Zero cloud telemetry · Hardware Safe-Mode always active</span>
      <span>Need 3D Topology, 1 Hz Wi-Fi Walk-Tests, Floorplan Heatmaps, or White-Label Handover PDFs? <a href="https://lankinetix.com/downloads.html" rel="noopener noreferrer" target="_blank">Explore Mobile Pro, Desktop &amp; Commercial →</a></span>
      <span class="footer-copy">Copyright © 2026 <a href="https://lankinetix.com/" rel="noopener noreferrer" target="_blank">lankinetix.com</a> · Patrick Matthews / ASAI (Affinity Smart AI). All Rights Reserved.</span>
    </footer>
  </div>
</body>
</html>
''';

const String webDashboardCss = '''
*, *::before, *::after { box-sizing: border-box; }
:root {
  --bg: #081018;
  --surface: #0E1924;
  --surface-2: #132231;
  --border: rgba(148, 163, 184, 0.16);
  --text: #F1F5F9;
  --muted: #94A3B8;
  --mint: #34D399;
  --mint-strong: #059669;
  --cyan: #38BDF8;
  --amber: #FBBF24;
  --danger: #F87171;
  --radius: 12px;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
}
html, body {
  margin: 0;
  padding: 0;
  min-height: 100%;
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
body {
  position: relative;
  overflow-x: hidden;
}
body::before {
  content: "";
  position: fixed;
  inset: 0;
  z-index: 0;
  background-image: url("/page-bg.jpg?v=331");
  background-size: cover;
  background-position: center center;
  background-repeat: no-repeat;
  opacity: 0.68;
  pointer-events: none;
}
body::after {
  content: "";
  position: fixed;
  inset: 0;
  z-index: 0;
  background:
    radial-gradient(ellipse 85% 75% at 50% 42%, rgba(8, 16, 24, 0.28) 0%, rgba(8, 16, 24, 0.56) 70%, rgba(8, 16, 24, 0.78) 100%),
    linear-gradient(180deg, rgba(8, 16, 24, 0.48) 0%, rgba(8, 16, 24, 0.34) 45%, rgba(8, 16, 24, 0.72) 100%);
  pointer-events: none;
}
.auth-gate, .app-shell {
  position: relative;
  z-index: 1;
}
[hidden] { display: none !important; }
code {
  font-family: var(--mono);
  font-size: 0.88em;
  background: rgba(15, 23, 42, 0.7);
  padding: 0.12rem 0.38rem;
  border-radius: 5px;
  color: #CBD5E1;
}
a { color: var(--mint); text-decoration: none; }
a:hover { text-decoration: underline; }
.muted { color: var(--muted); font-size: 0.9rem; margin: 0.2rem 0 0; }

.auth-gate {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 1.5rem;
}
.auth-panel {
  width: 100%;
  max-width: 450px;
  background: rgba(11, 20, 30, 0.86);
  backdrop-filter: blur(14px);
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 2rem;
  box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
}
.auth-panel h1 { font-size: 1.35rem; margin: 1rem 0 0.45rem; }
.login-form { display: flex; flex-direction: column; gap: 0.75rem; margin-top: 1.25rem; }
.login-form label { font-size: 0.86rem; font-weight: 600; color: #CBD5E1; }
.login-form input {
  width: 100%;
  padding: 0.72rem 0.9rem;
  border-radius: 9px;
  border: 1px solid rgba(148, 163, 184, 0.28);
  background: #070E15;
  color: var(--text);
  font-size: 0.96rem;
}
.login-form input:focus { outline: 2px solid var(--mint); border-color: transparent; }
.form-error { color: var(--danger); font-size: 0.86rem; margin: 0; }
.auth-foot { margin: 1.25rem 0 0; font-size: 0.8rem; color: var(--muted); }

.topbar {
  position: sticky;
  top: 0;
  z-index: 20;
  background: rgba(8, 16, 24, 0.84);
  backdrop-filter: blur(14px);
  border-bottom: 1px solid var(--border);
}
.topbar-inner {
  max-width: 1260px;
  margin: 0 auto;
  padding: 0.9rem 1.25rem;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.85rem 1.25rem;
}
.brand-lockup {
  display: flex;
  align-items: center;
  gap: 0.85rem;
}
.brand-logo {
  width: 46px;
  height: 46px;
  border-radius: 11px;
  display: block;
  flex-shrink: 0;
  box-shadow: 0 6px 20px rgba(5, 150, 105, 0.28);
}
.brand-text {
  display: flex;
  flex-direction: column;
  gap: 0.12rem;
}
.brand-title-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.55rem;
}
.brand-name {
  font-weight: 800;
  font-size: 1.5rem;
  line-height: 1.08;
  letter-spacing: -0.025em;
  color: #FFFFFF;
}
.site-badge {
  display: inline-flex;
  align-items: center;
  padding: 0.16rem 0.58rem;
  border-radius: 999px;
  font-size: 0.74rem;
  font-weight: 700;
  letter-spacing: 0.03em;
  color: #BAE6FD;
  background: rgba(14, 165, 233, 0.14);
  border: 1px solid rgba(56, 189, 248, 0.36);
}
.brand-sub {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.45rem;
  font-size: 0.78rem;
  font-weight: 600;
  letter-spacing: 0.03em;
  color: #CBD5E1;
}
.brand-sep {
  color: #64748B;
}
.brand-safe {
  display: inline-flex;
  align-items: center;
  gap: 0.38rem;
  color: var(--mint);
}
.safe-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--mint);
  box-shadow: 0 0 8px rgba(52, 211, 153, 0.85);
}
.topbar-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; }

.btn {
  appearance: none;
  border: 1px solid var(--border);
  border-radius: 9px;
  padding: 0.52rem 0.92rem;
  font-size: 0.86rem;
  font-weight: 600;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease;
}
.btn:disabled { opacity: 0.55; cursor: not-allowed; }
.btn-primary {
  background: var(--mint-strong);
  border-color: var(--mint);
  color: #FFFFFF;
}
.btn-primary:hover:not(:disabled) { background: #047857; }
.btn-ghost {
  background: rgba(15, 23, 42, 0.65);
  color: #E2E8F0;
}
.btn-ghost:hover:not(:disabled) { border-color: rgba(52, 211, 153, 0.45); color: #FFFFFF; }
.btn-ghost[aria-pressed="true"] {
  background: rgba(52, 211, 153, 0.15);
  border-color: var(--mint);
  color: var(--mint);
}
.btn-danger {
  background: rgba(248, 113, 113, 0.18);
  border-color: rgba(248, 113, 113, 0.5);
  color: #FECACA;
}
.btn-danger:hover:not(:disabled) { background: rgba(248, 113, 113, 0.3); }

.main-wrap {
  max-width: 1260px;
  margin: 0 auto;
  padding: 1.35rem 1.25rem 2.5rem;
  display: flex;
  flex-direction: column;
  gap: 1.25rem;
}
.meta-hero {
  position: relative;
  overflow: hidden;
  border-radius: 16px;
  border: 1px solid rgba(52, 211, 153, 0.24);
  background-color: #0B1520;
  padding: 1.45rem 1.5rem 1.35rem;
  box-shadow: 0 16px 40px rgba(0, 0, 0, 0.34);
}
.meta-hero::before {
  content: "";
  position: absolute;
  inset: 0;
  background-image: url("/hero-bg.jpg?v=331");
  background-size: cover;
  background-position: right center;
  background-repeat: no-repeat;
  opacity: 0.92;
  z-index: 0;
  pointer-events: none;
}
.meta-hero::after {
  content: "";
  position: absolute;
  inset: 0;
  background:
    linear-gradient(90deg, rgba(8, 16, 24, 0.84) 0%, rgba(8, 16, 24, 0.66) 56%, rgba(8, 16, 24, 0.18) 100%),
    linear-gradient(180deg, rgba(8, 16, 24, 0.14) 0%, rgba(8, 16, 24, 0.52) 100%);
  z-index: 1;
  pointer-events: none;
}
.meta-hero-head, .meta-strip {
  position: relative;
  z-index: 2;
}
.meta-hero-head {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 0.35rem 1.25rem;
  padding-bottom: 1rem;
  margin-bottom: 1rem;
  border-bottom: 1px solid rgba(148, 163, 184, 0.18);
}
.meta-hero-kicker {
  font-family: var(--mono);
  font-size: 0.74rem;
  font-weight: 700;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  color: var(--mint);
}
.meta-hero-note {
  margin: 0;
  font-size: 0.82rem;
  color: #CBD5E1;
}
.meta-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 0.9rem 1.15rem;
}
.meta-label {
  display: block;
  font-size: 0.72rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: #94A3B8;
  margin-bottom: 0.18rem;
}
.meta-item strong {
  font-family: var(--mono);
  font-size: 1rem;
  color: #FFFFFF;
  text-shadow: 0 1px 10px rgba(0, 0, 0, 0.6);
}

.status-banner {
  background: rgba(251, 191, 36, 0.14);
  backdrop-filter: blur(10px);
  border: 1px solid rgba(251, 191, 36, 0.38);
  color: #FDE68A;
  padding: 0.75rem 1rem;
  border-radius: var(--radius);
  font-size: 0.9rem;
}
.setup-banner {
  background: rgba(52, 211, 153, 0.12);
  backdrop-filter: blur(10px);
  border: 1px solid rgba(52, 211, 153, 0.38);
  color: #D1FAE5;
  padding: 0.85rem 1.1rem;
  border-radius: var(--radius);
  font-size: 0.88rem;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem 1rem;
}
.password-modal-box { max-width: 480px; }
.form-success { color: var(--mint); font-size: 0.86rem; margin: 0; }

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
  gap: 0.9rem;
}
.kpi-box {
  background: rgba(9, 17, 26, 0.70);
  backdrop-filter: blur(9px);
  border: 1px solid rgba(148, 163, 184, 0.20);
  border-radius: var(--radius);
  padding: 1rem 1.15rem;
}
.kpi-label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; font-weight: 600; }
.kpi-val { display: block; font-size: 1.85rem; font-weight: 800; margin-top: 0.2rem; letter-spacing: -0.02em; }
.kpi-val-mint { color: var(--mint); }
.kpi-val-cyan { color: var(--cyan); }
.kpi-val-amber { color: var(--amber); }

.panel {
  background: rgba(9, 17, 26, 0.72);
  backdrop-filter: blur(9px);
  border: 1px solid rgba(148, 163, 184, 0.20);
  border-radius: var(--radius);
  padding: 1.25rem;
}
.panel-head {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  justify-content: space-between;
  gap: 0.9rem 1.25rem;
  margin-bottom: 1rem;
}
.panel-head h2 { margin: 0; font-size: 1.1rem; }
.toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 0.6rem; }
.search-input {
  min-width: 240px;
  padding: 0.5rem 0.8rem;
  border-radius: 9px;
  border: 1px solid rgba(148, 163, 184, 0.26);
  background: #070E15;
  color: var(--text);
  font-size: 0.88rem;
}
.search-input:focus { outline: 2px solid var(--mint); border-color: transparent; }
.filter-group { display: flex; flex-wrap: wrap; gap: 0.4rem; }
.chip {
  appearance: none;
  background: rgba(15, 23, 42, 0.7);
  border: 1px solid var(--border);
  color: var(--muted);
  border-radius: 999px;
  padding: 0.34rem 0.72rem;
  font-size: 0.8rem;
  font-weight: 600;
  cursor: pointer;
}
.chip.is-active {
  background: rgba(52, 211, 153, 0.14);
  border-color: var(--mint);
  color: var(--mint);
}

.table-wrap { overflow-x: auto; }
.host-table {
  width: 100%;
  border-collapse: collapse;
  min-width: 780px;
  text-align: left;
  font-size: 0.88rem;
}
.host-table th {
  font-size: 0.74rem;
  text-transform: uppercase;
  letter-spacing: 0.07em;
  color: var(--muted);
  padding: 0.65rem 0.75rem;
  border-bottom: 1px solid rgba(148, 163, 184, 0.24);
}
.host-table td {
  padding: 0.72rem 0.75rem;
  border-bottom: 1px solid rgba(148, 163, 184, 0.1);
  vertical-align: middle;
}
.host-table tbody tr {
  cursor: pointer;
  transition: background 0.14s ease;
}
.host-table tbody tr:hover,
.host-table tbody tr:focus-visible {
  background: rgba(52, 211, 153, 0.08);
  outline: none;
}
.host-table tr:last-child td { border-bottom: 0; }
.mono { font-family: var(--mono); }
.nowrap { white-space: nowrap; }
.ip-cell { font-family: var(--mono); font-weight: 700; color: #FFFFFF; white-space: nowrap; }
.gw-tag, .safe-tag, .ipv6-tag, .ev-badge {
  display: inline-block;
  font-family: var(--mono);
  font-size: 0.7rem;
  font-weight: 700;
  padding: 0.14rem 0.45rem;
  border-radius: 6px;
  margin-right: 0.3rem;
  white-space: nowrap;
}
.gw-tag { background: rgba(56, 189, 248, 0.16); color: var(--cyan); border: 1px solid rgba(56, 189, 248, 0.32); }
.safe-tag { background: rgba(52, 211, 153, 0.14); color: var(--mint); border: 1px solid rgba(52, 211, 153, 0.35); }
.ipv6-tag { background: rgba(148, 163, 184, 0.14); color: #CBD5E1; border: 1px solid rgba(148, 163, 184, 0.28); }
.subline { display: block; font-size: 0.78rem; color: var(--muted); margin-top: 0.15rem; }
.empty-note { color: var(--muted); font-size: 0.9rem; margin: 0.75rem 0 0; }

.events-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 0.5rem;
}
.event-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem 1rem;
  padding: 0.65rem 0.85rem;
  border-radius: 9px;
  background: var(--surface-2);
  border: 1px solid rgba(148, 163, 184, 0.12);
  font-size: 0.86rem;
}
.ev-joined { background: rgba(52, 211, 153, 0.16); color: var(--mint); border: 1px solid rgba(52, 211, 153, 0.34); }
.ev-left { background: rgba(248, 113, 113, 0.16); color: var(--danger); border: 1px solid rgba(248, 113, 113, 0.34); }
.ev-changed { background: rgba(251, 191, 36, 0.16); color: var(--amber); border: 1px solid rgba(251, 191, 36, 0.34); }
.ev-time { font-family: var(--mono); font-size: 0.78rem; color: var(--muted); }

.qr-panel { border-color: rgba(52, 211, 153, 0.35); }
.qr-layout { display: flex; flex-wrap: wrap; gap: 1.5rem; align-items: center; }
.qr-svg-host {
  width: 184px;
  height: 184px;
  background: #FFFFFF;
  border-radius: 10px;
  padding: 10px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.qr-svg-host svg { width: 100%; height: 100%; display: block; }
.qr-copy { flex: 1; min-width: 240px; }
.qr-copy h2 { margin: 0 0 0.45rem; font-size: 1.08rem; }
.qr-meta { font-size: 0.82rem; color: var(--muted); margin: 0.75rem 0 0.9rem; word-break: break-all; }

.modal-backdrop {
  position: fixed;
  inset: 0;
  z-index: 50;
  background: rgba(4, 9, 14, 0.75);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 1rem;
}
.modal-box {
  width: 100%;
  max-width: 400px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 1.4rem;
}
.modal-box h3 { margin: 0 0 0.5rem; font-size: 1.06rem; }
.modal-actions { display: flex; justify-content: flex-end; gap: 0.6rem; margin-top: 1.25rem; }

.scan-backdrop {
  background: rgba(5, 11, 18, 0.58);
  backdrop-filter: blur(5px);
}
.scan-modal-box {
  width: 100%;
  max-width: 500px;
  background: rgba(10, 19, 29, 0.94);
  backdrop-filter: blur(16px);
  border: 1px solid rgba(52, 211, 153, 0.36);
  border-radius: 18px;
  padding: 1.75rem 1.75rem 1.45rem;
  box-shadow: 0 28px 70px rgba(0, 0, 0, 0.55), 0 0 40px rgba(5, 150, 105, 0.14);
  text-align: center;
}
.scan-radar-wrap {
  display: flex;
  justify-content: center;
  margin-bottom: 1rem;
}
.scan-radar {
  position: relative;
  width: 88px;
  height: 88px;
  border-radius: 50%;
  background: radial-gradient(circle, rgba(52, 211, 153, 0.16) 0%, rgba(8, 16, 24, 0.85) 72%);
  border: 1px solid rgba(52, 211, 153, 0.36);
  overflow: hidden;
}
.radar-ring {
  position: absolute;
  inset: 0;
  margin: auto;
  border-radius: 50%;
  border: 1px solid rgba(52, 211, 153, 0.25);
}
.radar-ring-1 { width: 28px; height: 28px; }
.radar-ring-2 { width: 56px; height: 56px; }
.radar-ring-3 {
  width: 84px;
  height: 84px;
  border-color: rgba(56, 189, 248, 0.3);
  animation: lkSonar 1.8s ease-out infinite;
}
.radar-sweep {
  position: absolute;
  inset: 0;
  border-radius: 50%;
  background: conic-gradient(from 0deg, rgba(52, 211, 153, 0.55) 0deg, rgba(52, 211, 153, 0.14) 55deg, transparent 90deg, transparent 360deg);
  animation: lkSpin 1.6s linear infinite;
}
.radar-core {
  position: absolute;
  top: 50%;
  left: 50%;
  width: 10px;
  height: 10px;
  margin: -5px 0 0 -5px;
  border-radius: 50%;
  background: var(--mint);
  box-shadow: 0 0 14px rgba(52, 211, 153, 0.95);
}
@keyframes lkSpin {
  from { transform: rotate(0deg); }
  to { transform: rotate(360deg); }
}
@keyframes lkSonar {
  0% { transform: scale(0.35); opacity: 0.85; }
  100% { transform: scale(1.05); opacity: 0; }
}
@media (prefers-reduced-motion: reduce) {
  .radar-sweep, .radar-ring-3 { animation: none; }
}
.scan-modal-head h3 {
  margin: 0.35rem 0 0.25rem;
  font-size: 1.25rem;
  color: #FFFFFF;
}
.scan-modal-stage {
  margin: 0;
  font-size: 0.9rem;
  color: #CBD5E1;
  min-height: 1.35rem;
}
.scan-progress-bar {
  display: block;
  appearance: none;
  -webkit-appearance: none;
  margin: 1.1rem 0 1.15rem;
  height: 7px;
  width: 100%;
  border: 0;
  border-radius: 999px;
  background: rgba(148, 163, 184, 0.16);
  overflow: hidden;
}
.scan-progress-bar::-webkit-progress-bar {
  background: rgba(148, 163, 184, 0.16);
  border-radius: 999px;
}
.scan-progress-bar::-webkit-progress-value {
  background: linear-gradient(90deg, #059669 0%, #34D399 55%, #38BDF8 100%);
  border-radius: 999px;
  transition: width 0.25s ease;
}
.scan-progress-bar::-moz-progress-bar {
  background: linear-gradient(90deg, #059669 0%, #34D399 55%, #38BDF8 100%);
  border-radius: 999px;
}
.scan-live-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 0.6rem;
}
.scan-live-cell {
  background: rgba(15, 23, 42, 0.72);
  border: 1px solid rgba(148, 163, 184, 0.16);
  border-radius: 10px;
  padding: 0.65rem 0.45rem;
}
.scan-live-label {
  display: block;
  font-size: 0.68rem;
  font-weight: 700;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--muted);
}
.scan-live-val {
  display: block;
  margin-top: 0.2rem;
  font-family: var(--mono);
  font-size: 1.12rem;
  font-weight: 800;
  color: #FFFFFF;
}
.scan-live-mint { color: var(--mint); }
.scan-live-cyan { color: var(--cyan); }
.scan-live-amber { color: var(--amber); }
.scan-modal-meta {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 0.75rem;
  margin-top: 0.9rem;
  padding-top: 0.75rem;
  border-top: 1px solid rgba(148, 163, 184, 0.14);
  font-size: 0.78rem;
  text-align: left;
}
.scan-modal-meta span:first-child {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.scan-modal-actions {
  margin-top: 1rem;
  display: flex;
  justify-content: center;
}
@media (max-width: 520px) {
  .scan-live-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}

.detail-modal-box {
  width: 100%;
  max-width: 660px;
  max-height: 88vh;
  overflow-y: auto;
  background: rgba(10, 19, 29, 0.96);
  backdrop-filter: blur(18px);
  border: 1px solid rgba(52, 211, 153, 0.32);
  border-radius: 18px;
  padding: 1.5rem 1.6rem;
  box-shadow: 0 28px 70px rgba(0, 0, 0, 0.6);
  text-align: left;
}
.help-modal-box {
  max-width: 760px;
}
.detail-modal-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 1rem;
  padding-bottom: 1rem;
  border-bottom: 1px solid var(--border);
}
.detail-modal-head h3 {
  margin: 0.3rem 0 0;
  font-size: 1.25rem;
  color: #FFFFFF;
}
.detail-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
  margin-top: 0.9rem;
}
.detail-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0.85rem 1.25rem;
  margin: 1rem 0 0;
  padding: 1rem 0;
  border-top: 1px solid rgba(148, 163, 184, 0.12);
  border-bottom: 1px solid rgba(148, 163, 184, 0.12);
}
.detail-kv dt {
  font-size: 0.72rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.07em;
  color: var(--muted);
}
.detail-kv dd {
  margin: 0.18rem 0 0;
  font-size: 0.9rem;
  color: #F1F5F9;
  word-break: break-word;
}
.detail-section {
  margin-top: 0.95rem;
}
.detail-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
  margin-top: 0.45rem;
}
.port-chip {
  font-family: var(--mono);
  font-size: 0.76rem;
  color: #E2E8F0;
  background: rgba(15, 23, 42, 0.85);
  border: 1px solid rgba(148, 163, 184, 0.24);
  border-radius: 7px;
  padding: 0.22rem 0.55rem;
}
.detail-modal-foot {
  margin-top: 1.25rem;
  padding-top: 1rem;
  border-top: 1px solid var(--border);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.85rem 1rem;
}
.detail-foot-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
}
.help-sections {
  display: flex;
  flex-direction: column;
  gap: 1.15rem;
  margin-top: 1rem;
}
.help-block h4 {
  margin: 0 0 0.35rem;
  font-size: 0.98rem;
  color: #FFFFFF;
}
.help-list {
  margin: 0.35rem 0 0;
  padding-left: 1.15rem;
  display: flex;
  flex-direction: column;
  gap: 0.42rem;
  font-size: 0.88rem;
  color: #CBD5E1;
}
.help-link-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0.65rem;
  margin-top: 0.55rem;
}
.help-link-card {
  display: flex;
  flex-direction: column;
  gap: 0.18rem;
  padding: 0.75rem 0.9rem;
  border-radius: 10px;
  background: rgba(15, 23, 42, 0.78);
  border: 1px solid rgba(148, 163, 184, 0.2);
  text-decoration: none;
  transition: border-color 0.15s ease, background 0.15s ease;
}
.help-link-card:hover {
  border-color: rgba(52, 211, 153, 0.5);
  background: rgba(16, 32, 46, 0.92);
  text-decoration: none;
}
.help-link-card strong {
  color: var(--mint);
  font-size: 0.88rem;
}
.help-link-card span {
  color: var(--muted);
  font-size: 0.8rem;
  line-height: 1.4;
}
@media (max-width: 640px) {
  .detail-grid, .help-link-grid { grid-template-columns: minmax(0, 1fr); }
}

.app-footer {
  max-width: 1260px;
  margin: 0 auto;
  padding: 1.35rem 1.25rem 2.25rem;
  border-top: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  gap: 0.45rem;
  font-size: 0.82rem;
  color: var(--muted);
}
.footer-copy {
  margin-top: 0.2rem;
  font-size: 0.78rem;
  color: #64748B;
}
''';

const String webDashboardJs = '''
(() => {
  'use strict';

  const state = {
    authenticated: false,
    authRequired: true,
    csrfToken: '',
    maskIds: false,
    filter: 'all',
    search: '',
    data: null,
    pollTimer: null,
    scanPollTimer: null,
    scanModalOpen: false,
    scanStartedAt: 0,
    selectedHost: null,
  };

  const PORT_LABELS = {
    22: 'SSH',
    53: 'DNS',
    80: 'HTTP',
    443: 'HTTPS',
    445: 'SMB',
    548: 'AFP',
    554: 'RTSP Video',
    631: 'IPP / CUPS',
    1883: 'MQTT',
    3389: 'RDP',
    5000: 'UPnP / NAS',
    5353: 'mDNS',
    5431: 'UPnP IGD',
    7000: 'AirPlay',
    8000: 'HTTP Alt',
    8006: 'Proxmox VE',
    8008: 'Cast / Web',
    8009: 'Cast TLS',
    8123: 'Home Assistant',
    8443: 'HTTPS Alt',
    8787: 'LanKinetix Bridge',
    8899: 'ONVIF',
    9006: 'Media Control',
    49152: 'UPnP Device',
    49153: 'UPnP Event',
    62078: 'Apple Lockdown',
  };

  const el = (id) => document.getElementById(id);

  function maskMac(mac) {
    if (!mac) return '—';
    if (!state.maskIds) return mac;
    const parts = String(mac).split(':');
    if (parts.length === 6) {
      return parts[0] + ':' + parts[1] + ':' + parts[2] + ':••:••:••';
    }
    return '••:••:••:••:••:••';
  }

  function maskIp(ip) {
    if (!ip) return '—';
    if (!state.maskIds) return ip;
    const parts = String(ip).split('.');
    if (parts.length === 4) {
      return parts[0] + '.' + parts[1] + '.•••.' + parts[3];
    }
    return '•••.•••.•••.•••';
  }

  function formatTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }

  function showBanner(msg) {
    const b = el('status-banner');
    if (!msg) {
      b.hidden = true;
      b.textContent = '';
      return;
    }
    b.textContent = msg;
    b.hidden = false;
  }

  async function apiFetch(url, opts = {}) {
    const headers = Object.assign({ 'Accept': 'application/json' }, opts.headers || {});
    if (opts.method && opts.method !== 'GET' && state.csrfToken) {
      headers['X-CSRF-Token'] = state.csrfToken;
    }
    const res = await fetch(url, Object.assign({ credentials: 'same-origin' }, opts, { headers }));
    let body = null;
    try {
      body = await res.json();
    } catch (_) {
      body = null;
    }
    return { status: res.status, ok: res.ok, body };
  }

  function renderQrSvg(qr) {
    const host = el('qr-svg-host');
    host.replaceChildren();
    if (!qr || !Array.isArray(qr.rows) || qr.rows.length === 0) return;
    const size = qr.rows.length;
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 ' + size + ' ' + size);
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'LanKinetix Companion Bridge QR code');
    const bg = document.createElementNS(ns, 'rect');
    bg.setAttribute('width', String(size));
    bg.setAttribute('height', String(size));
    bg.setAttribute('fill', '#FFFFFF');
    svg.appendChild(bg);
    for (let y = 0; y < size; y++) {
      const row = qr.rows[y];
      for (let x = 0; x < row.length; x++) {
        if (row.charCodeAt(x) === 49) {
          const r = document.createElementNS(ns, 'rect');
          r.setAttribute('x', String(x));
          r.setAttribute('y', String(y));
          r.setAttribute('width', '1');
          r.setAttribute('height', '1');
          r.setAttribute('fill', '#081018');
          svg.appendChild(r);
        }
      }
    }
    host.appendChild(svg);
  }

  function renderHosts(hosts) {
    const tbody = el('hosts-tbody');
    tbody.replaceChildren();
    const query = state.search.trim().toLowerCase();
    const filtered = (hosts || []).filter((h) => {
      if (state.filter === 'safe' && !h.safeModeProtected) return false;
      if (state.filter === 'gateway' && !h.isGateway) return false;
      if (state.filter === 'ipv6' && (!Array.isArray(h.ipv6Addresses) || h.ipv6Addresses.length === 0)) return false;
      if (!query) return true;
      const hay = [
        h.ip,
        h.mac,
        h.realHardwareMac,
        h.vendor,
        h.hostname,
        h.upnpFriendlyName,
        h.upnpModelName,
        h.safeModeReason,
      ].join(' ').toLowerCase();
      return hay.includes(query);
    });

    el('hosts-empty').hidden = filtered.length > 0;
    for (const h of filtered) {
      const tr = document.createElement('tr');

      const tdIp = document.createElement('td');
      tdIp.className = 'ip-cell';
      tdIp.textContent = maskIp(h.ip);
      if (h.isGateway) {
        const sub = document.createElement('span');
        sub.className = 'subline';
        const badge = document.createElement('span');
        badge.className = 'gw-tag';
        badge.textContent = 'GATEWAY';
        sub.appendChild(badge);
        tdIp.appendChild(sub);
      }
      tr.appendChild(tdIp);

      const tdMac = document.createElement('td');
      tdMac.className = 'mono';
      tdMac.textContent = maskMac(h.realHardwareMac || h.mac);
      if (h.realHardwareMac && h.mac && h.realHardwareMac !== h.mac) {
        const sub = document.createElement('span');
        sub.className = 'subline';
        sub.textContent = 'Proxy: ' + maskMac(h.mac);
        tdMac.appendChild(sub);
      }
      tr.appendChild(tdMac);

      const tdVendor = document.createElement('td');
      tdVendor.textContent = h.vendor || 'Unknown OUI';
      if (h.discoveryMethod) {
        const sub = document.createElement('span');
        sub.className = 'subline';
        sub.textContent = h.discoveryMethod;
        tdVendor.appendChild(sub);
      }
      tr.appendChild(tdVendor);

      const tdId = document.createElement('td');
      const nameParts = [];
      if (h.hostname) nameParts.push(state.maskIds ? 'Redacted Host' : h.hostname);
      if (h.upnpFriendlyName && h.upnpFriendlyName !== h.hostname) {
        nameParts.push(state.maskIds ? 'UPnP Device' : h.upnpFriendlyName);
      }
      if (h.upnpModelName && !nameParts.includes(h.upnpModelName)) nameParts.push(h.upnpModelName);
      tdId.textContent = nameParts.length > 0 ? nameParts.join(' · ') : '—';
      const ports = Array.isArray(h.openPorts) ? h.openPorts : [];
      if (ports.length > 0 || h.linkType) {
        const sub = document.createElement('span');
        sub.className = 'subline mono';
        const bits = [];
        if (h.linkType) bits.push(h.linkType);
        if (ports.length > 0) bits.push('TCP: ' + ports.join(', '));
        sub.textContent = bits.join(' · ');
        tdId.appendChild(sub);
      }
      tr.appendChild(tdId);

      const tdLat = document.createElement('td');
      tdLat.className = 'mono nowrap';
      const lat = typeof h.latencyMs === 'number' && Number.isFinite(h.latencyMs) && h.latencyMs > 0
        ? h.latencyMs.toFixed(1) + ' ms'
        : 'ARP';
      tdLat.textContent = lat;
      tr.appendChild(tdLat);

      const tdStatus = document.createElement('td');
      tdStatus.className = 'nowrap';
      if (h.safeModeProtected) {
        const safe = document.createElement('span');
        safe.className = 'safe-tag';
        safe.textContent = 'SAFE LOCK';
        safe.title = h.safeModeReason || 'Printer / EPOS protected';
        tdStatus.appendChild(safe);
      }
      if (Array.isArray(h.ipv6Addresses) && h.ipv6Addresses.length > 0) {
        const v6 = document.createElement('span');
        v6.className = 'ipv6-tag';
        v6.textContent = 'IPv6 ×' + h.ipv6Addresses.length;
        tdStatus.appendChild(v6);
      }
      if (!h.safeModeProtected && (!Array.isArray(h.ipv6Addresses) || h.ipv6Addresses.length === 0)) {
        const ok = document.createElement('span');
        ok.className = 'muted';
        ok.textContent = 'Active';
        tdStatus.appendChild(ok);
      }
      tr.appendChild(tdStatus);
      tr.tabIndex = 0;
      tr.setAttribute('aria-label', 'Inspect device ' + maskIp(h.ip));
      tr.addEventListener('click', () => openHostModal(h));
      tr.addEventListener('keydown', (evt) => {
        if (evt.key === 'Enter' || evt.key === ' ') {
          evt.preventDefault();
          openHostModal(h);
        }
      });

      tbody.appendChild(tr);
    }
  }

  function addDetailKv(dl, label, value, isMono) {
    const wrap = document.createElement('div');
    wrap.className = 'detail-kv';
    const dt = document.createElement('dt');
    dt.textContent = label;
    const dd = document.createElement('dd');
    if (isMono) dd.className = 'mono';
    dd.textContent = value || '—';
    wrap.appendChild(dt);
    wrap.appendChild(dd);
    dl.appendChild(wrap);
  }

  function openHostModal(h) {
    state.selectedHost = h;
    const primaryMac = h.realHardwareMac || h.mac || '';
    const titleLabel = state.maskIds
      ? maskIp(h.ip)
      : (h.hostname || h.upnpFriendlyName || h.ip || 'LAN Host');
    el('host-modal-kicker').textContent = h.isGateway
      ? 'Primary Gateway · Local Subnet'
      : (h.safeModeProtected ? 'Hardware Safe-Mode Protected Device' : 'Active LAN Host');
    el('host-modal-title').textContent = titleLabel;

    const badges = el('host-modal-badges');
    badges.replaceChildren();
    if (h.isGateway) {
      const b = document.createElement('span');
      b.className = 'gw-tag';
      b.textContent = 'GATEWAY';
      badges.appendChild(b);
    }
    if (h.safeModeProtected) {
      const b = document.createElement('span');
      b.className = 'safe-tag';
      b.textContent = 'SAFE LOCK · ' + (h.safeModeReason || 'PRINTER / EPOS');
      badges.appendChild(b);
    } else {
      const b = document.createElement('span');
      b.className = 'ipv6-tag';
      b.textContent = 'Safe-Mode Ports Quarantined (8080/8081/9100-9102)';
      badges.appendChild(b);
    }

    const dl = el('host-modal-grid');
    dl.replaceChildren();
    addDetailKv(dl, 'IPv4 Address', maskIp(h.ip), true);
    addDetailKv(dl, 'Hardware MAC', maskMac(primaryMac), true);
    if (h.realHardwareMac && h.mac && h.realHardwareMac !== h.mac) {
      addDetailKv(dl, 'Extender Proxy MAC', maskMac(h.mac), true);
    }
    addDetailKv(dl, 'IEEE OUI Vendor', h.vendor || 'Unknown OUI', false);
    addDetailKv(dl, 'Hostname / PTR', state.maskIds ? 'Masked' : (h.hostname || '—'), true);
    addDetailKv(dl, 'UPnP / Model', state.maskIds ? 'Masked' : ([h.upnpFriendlyName, h.upnpModelName].filter(Boolean).join(' · ') || '—'), false);
    addDetailKv(dl, 'Discovery Plane', h.discoveryMethod || 'Kernel L2 ARP', false);
    addDetailKv(dl, 'MAC Provenance', h.macSource || 'ARP_kernel', true);
    addDetailKv(dl, 'Link / Latency', [h.linkType || 'LAN', (typeof h.latencyMs === 'number' && h.latencyMs > 0) ? (h.latencyMs.toFixed(1) + ' ms') : 'ARP cache'].join(' · '), true);
    if (h.upstreamIp) {
      addDetailKv(dl, 'L2 Upstream Parent', maskIp(h.upstreamIp) + (h.upstreamSource ? ' (' + h.upstreamSource + ')' : ''), true);
    }
    if (typeof h.l2ClientCount === 'number' && h.l2ClientCount > 0) {
      addDetailKv(dl, 'Attached L2 Clients', String(h.l2ClientCount), true);
    }

    const portsHost = el('host-modal-ports');
    portsHost.replaceChildren();
    const ports = Array.isArray(h.openPorts) ? h.openPorts : [];
    if (ports.length === 0) {
      const empty = document.createElement('span');
      empty.className = 'muted';
      empty.textContent = h.safeModeProtected
        ? 'Active banner/port probes skipped automatically under Hardware Safe-Mode.'
        : 'No common safe-list TCP ports responded.';
      portsHost.appendChild(empty);
    } else {
      for (const p of ports) {
        const chip = document.createElement('span');
        chip.className = 'port-chip';
        const name = PORT_LABELS[p];
        chip.textContent = name ? ('TCP ' + p + ' · ' + name) : ('TCP ' + p);
        portsHost.appendChild(chip);
      }
    }

    const ipv6Host = el('host-modal-ipv6');
    ipv6Host.replaceChildren();
    const v6s = Array.isArray(h.ipv6Addresses) ? h.ipv6Addresses : [];
    if (v6s.length === 0) {
      const empty = document.createElement('span');
      empty.className = 'muted';
      empty.textContent = 'No IPv6 neighbour entries observed for this MAC.';
      ipv6Host.appendChild(empty);
    } else {
      for (const addr of v6s) {
        const chip = document.createElement('span');
        chip.className = 'port-chip';
        chip.textContent = state.maskIds ? 'fe80::••••:••••' : addr;
        ipv6Host.appendChild(chip);
      }
    }

    const copyBtn = el('host-copy-ip');
    copyBtn.textContent = 'Copy IP';
    el('host-modal').hidden = false;
  }

  function closeHostModal() {
    state.selectedHost = null;
    el('host-modal').hidden = true;
  }

  el('host-modal-close').addEventListener('click', closeHostModal);
  el('host-modal').addEventListener('click', (evt) => {
    if (evt.target === el('host-modal')) closeHostModal();
  });

  el('host-copy-ip').addEventListener('click', async () => {
    if (!state.selectedHost || !state.selectedHost.ip) return;
    const btn = el('host-copy-ip');
    try {
      await navigator.clipboard.writeText(maskIp(state.selectedHost.ip));
      btn.textContent = 'Copied ✓';
      setTimeout(() => { btn.textContent = 'Copy IP'; }, 1400);
    } catch (_) {
      btn.textContent = maskIp(state.selectedHost.ip);
    }
  });

  el('help-btn').addEventListener('click', () => {
    el('help-modal').hidden = false;
  });
  el('help-modal-close').addEventListener('click', () => {
    el('help-modal').hidden = true;
  });
  el('help-modal').addEventListener('click', (evt) => {
    if (evt.target === el('help-modal')) el('help-modal').hidden = true;
  });

  function openPasswordModal() {
    const authMeta = (state.data && state.data.authMeta) || {};
    const hasExisting = Boolean(authMeta.hasPersistedPassword);
    el('password-modal-title').textContent = hasExisting
      ? 'Change Dashboard Password'
      : 'Set Permanent Dashboard Password';
    el('current-pass-wrap').hidden = !hasExisting;
    el('current-pass-input').required = hasExisting;
    el('current-pass-input').value = '';
    el('new-pass-input').value = '';
    el('confirm-pass-input').value = '';
    el('password-error').hidden = true;
    el('password-success').hidden = true;
    el('password-modal').hidden = false;
    (hasExisting ? el('current-pass-input') : el('new-pass-input')).focus();
  }

  function closePasswordModal() {
    el('current-pass-input').value = '';
    el('new-pass-input').value = '';
    el('confirm-pass-input').value = '';
    el('password-modal').hidden = true;
  }

  el('password-btn').addEventListener('click', openPasswordModal);
  el('startup-set-pass-btn').addEventListener('click', openPasswordModal);
  el('password-modal-close').addEventListener('click', closePasswordModal);
  el('password-cancel-btn').addEventListener('click', closePasswordModal);
  el('password-modal').addEventListener('click', (evt) => {
    if (evt.target === el('password-modal')) closePasswordModal();
  });

  el('password-form').addEventListener('submit', async (evt) => {
    evt.preventDefault();
    const errEl = el('password-error');
    const okEl = el('password-success');
    errEl.hidden = true;
    okEl.hidden = true;
    const newPass = el('new-pass-input').value;
    const confirmPass = el('confirm-pass-input').value;
    if (newPass.length < 12) {
      errEl.textContent = 'Password must be at least 12 characters long.';
      errEl.hidden = false;
      return;
    }
    if (newPass !== confirmPass) {
      errEl.textContent = 'Passwords do not match.';
      errEl.hidden = false;
      return;
    }
    const submitBtn = el('password-submit-btn');
    submitBtn.disabled = true;
    try {
      const res = await apiFetch('/api/web/password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          currentPassword: el('current-pass-input').value,
          newPassword: newPass,
        }),
      });
      if (res.ok && res.body && res.body.ok) {
        if (res.body.csrfToken) state.csrfToken = String(res.body.csrfToken);
        renderState(res.body);
        okEl.textContent = 'Password saved securely (other sessions invalidated).';
        okEl.hidden = false;
        setTimeout(closePasswordModal, 900);
      } else {
        errEl.textContent = (res.body && res.body.message) || 'Could not update password.';
        errEl.hidden = false;
      }
    } finally {
      submitBtn.disabled = false;
    }
  });

  document.addEventListener('keydown', (evt) => {
    if (evt.key === 'Escape') {
      if (!el('host-modal').hidden) closeHostModal();
      if (!el('help-modal').hidden) el('help-modal').hidden = true;
      if (!el('password-modal').hidden) closePasswordModal();
      if (!el('confirm-modal').hidden) el('confirm-modal').hidden = true;
    }
  });

  function renderEvents(events) {
    const list = el('events-list');
    list.replaceChildren();
    const items = Array.isArray(events) ? events : [];
    el('events-empty').hidden = items.length > 0;
    for (const ev of items) {
      const li = document.createElement('li');
      li.className = 'event-row';

      const left = document.createElement('div');
      const badge = document.createElement('span');
      badge.className = 'ev-badge ' + (
        ev.kind === 'joined' ? 'ev-joined' : ev.kind === 'left' ? 'ev-left' : 'ev-changed'
      );
      badge.textContent = ev.kind === 'joined' ? 'JOINED' : ev.kind === 'left' ? 'OFFLINE' : 'IP DRIFT';
      left.appendChild(badge);

      const desc = document.createElement('span');
      const label = state.maskIds
        ? maskIp(ev.ip) + ' (' + maskMac(ev.mac) + ')'
        : (ev.label || ev.ip || ev.mac || 'Device');
      if (ev.kind === 'ip_changed') {
        desc.textContent = label + ' moved ' + maskIp(ev.previousIp) + ' → ' + maskIp(ev.ip);
      } else {
        desc.textContent = label + (ev.vendor ? ' · ' + ev.vendor : '');
      }
      left.appendChild(desc);

      const right = document.createElement('span');
      right.className = 'ev-time';
      right.textContent = formatTime(ev.timestamp);

      li.appendChild(left);
      li.appendChild(right);
      list.appendChild(li);
    }
  }

  function applySiteName(rawName) {
    const clean = typeof rawName === 'string' ? rawName.trim() : '';
    state.siteName = clean;
    const shown = clean ? (state.maskIds ? 'Private Site' : clean) : '';
    const appBadge = el('site-badge');
    const authBadge = el('auth-site-badge');
    if (appBadge) {
      appBadge.textContent = shown;
      appBadge.hidden = !shown;
    }
    if (authBadge) {
      authBadge.textContent = clean;
      authBadge.hidden = !clean;
    }
    document.title = shown
      ? (shown + ' — LanKinetix LAN Monitor')
      : 'LanKinetix — Self-Hosted LAN Monitor';
  }

  function renderState(data) {
    state.data = data;
    applySiteName(data.siteName || state.siteName || '');
    el('meta-subnet').textContent = state.maskIds ? 'Private /24 (Masked)' : (data.subnetCidr || '—');
    el('meta-gateway').textContent = maskIp(data.gatewayIp);
    el('meta-scanned').textContent = data.scannedAt ? formatTime(data.scannedAt) : 'Scanning…';
    el('meta-interval').textContent = data.intervalSeconds > 0 ? ('Every ' + data.intervalSeconds + 's') : 'Manual only';
    el('meta-oui').textContent = data.ouiDatabaseSize ? (data.ouiDatabaseSize.toLocaleString() + ' prefixes') : 'Offline IEEE';

    el('kpi-hosts').textContent = String(data.hostCount || 0);
    el('kpi-safe').textContent = String(data.safeModeCount || 0);
    el('kpi-ipv6').textContent = String(data.ipv6NeighborCount || 0);
    el('kpi-events').textContent = String((data.events || []).length);

    if (data.clientIsolationDetected) {
      showBanner('AP Client Isolation / Private VLAN likely active on this subnet — only the gateway responded.');
    } else if (data.lastWarning) {
      showBanner(data.lastWarning);
    } else {
      showBanner('');
    }

    const authMeta = data.authMeta || {};
    const passBtn = el('password-btn');
    const setupBanner = el('startup-pass-banner');
    if (authMeta.authRequired && !authMeta.managedByEnv) {
      passBtn.hidden = false;
      passBtn.textContent = authMeta.usingStartupToken ? 'Set Password' : 'Password';
      setupBanner.hidden = !authMeta.usingStartupToken;
    } else {
      passBtn.hidden = true;
      setupBanner.hidden = true;
    }

    const qrBtn = el('qr-btn');
    if (data.bridge && data.bridge.enabled) {
      qrBtn.hidden = false;
      el('qr-endpoint').textContent = data.bridge.endpoint || '—';
      el('qr-fp').textContent = data.bridge.certFingerprintShort || 'plaintext-lan';
      renderQrSvg(data.bridge.qr);
    } else {
      qrBtn.hidden = true;
      el('qr-drawer').hidden = true;
    }

    const scanBtn = el('scan-btn');
    scanBtn.disabled = Boolean(data.scanInProgress);
    scanBtn.textContent = data.scanInProgress ? 'Scanning…' : 'Scan Now';

    renderHosts(data.hosts || []);
    renderEvents(data.events || []);
  }

  async function refreshState() {
    const res = await apiFetch('/api/web/state');
    if (res.status === 401) {
      showAuthGate();
      return;
    }
    if (res.ok && res.body && res.body.ok) {
      renderState(res.body);
    }
  }

  function showAuthGate() {
    state.authenticated = false;
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
    el('app-shell').hidden = true;
    el('auth-gate').hidden = false;
    el('login-secret').focus();
  }

  function showAppShell() {
    state.authenticated = true;
    el('auth-gate').hidden = true;
    el('app-shell').hidden = false;
    el('logout-btn').hidden = !state.authRequired;
    refreshState();
    if (!state.pollTimer) {
      state.pollTimer = setInterval(refreshState, 15000);
    }
  }

  async function bootstrap() {
    const res = await apiFetch('/api/web/auth');
    if (!res.ok || !res.body) {
      showAuthGate();
      return;
    }
    state.authRequired = Boolean(res.body.authRequired);
    state.csrfToken = String(res.body.csrfToken || '');
    applySiteName(res.body.siteName || '');
    if (res.body.authenticated) {
      showAppShell();
    } else {
      showAuthGate();
    }
  }

  el('login-form').addEventListener('submit', async (evt) => {
    evt.preventDefault();
    const errEl = el('login-error');
    const secretInput = el('login-secret');
    errEl.hidden = true;
    const submitBtn = el('login-submit');
    submitBtn.disabled = true;
    try {
      const res = await apiFetch('/api/web/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ secret: secretInput.value }),
      });
      secretInput.value = '';
      if (res.ok && res.body && res.body.ok) {
        state.csrfToken = String(res.body.csrfToken || state.csrfToken);
        showAppShell();
      } else {
        errEl.textContent = (res.body && res.body.message) || 'Invalid access password or token.';
        errEl.hidden = false;
      }
    } finally {
      submitBtn.disabled = false;
    }
  });

  el('logout-btn').addEventListener('click', async () => {
    await apiFetch('/api/web/logout', { method: 'POST' });
    state.data = null;
    window.location.reload();
  });

  function updateScanModal(data) {
    if (!state.scanModalOpen) return;
    const p = (data && data.scanProgress) || {};
    const titleEl = el('scan-modal-title');
    const stageEl = el('scan-modal-stage');
    const barEl = el('scan-progress-bar');
    const hostsEl = el('scan-count-hosts');
    const enrichedEl = el('scan-count-enriched');
    const safeEl = el('scan-count-safe');
    const ipv6El = el('scan-count-ipv6');
    const latestEl = el('scan-latest-host');
    const elapsedEl = el('scan-elapsed');

    const discovered = Number(p.hostsDiscovered || 0);
    const enriched = Number(p.hostsEnriched || 0);
    const safeCount = Number(p.safeModeCount || 0);
    const ipv6Count = Number(p.ipv6Count || 0);
    const pct = Math.max(6, Math.min(100, Number(p.percent || 8)));
    const elapsedMs = p.elapsedMs > 0
      ? Number(p.elapsedMs)
      : Math.max(0, Date.now() - state.scanStartedAt);

    titleEl.textContent = data && data.scanInProgress ? 'Sweeping Local Network' : 'Sweep Complete';
    stageEl.textContent = p.stage || (data && data.scanInProgress ? 'Scanning subnet…' : 'Updated live inventory');
    barEl.value = pct;
    hostsEl.textContent = String(discovered);
    enrichedEl.textContent = discovered > 0 ? (enriched + ' / ' + discovered) : String(enriched);
    safeEl.textContent = String(safeCount);
    ipv6El.textContent = String(ipv6Count);
    latestEl.textContent = p.latestHost
      ? (state.maskIds ? 'Host verified (IDs masked)' : p.latestHost)
      : (data && data.scanInProgress ? 'Listening for L2 ARP & IPv6 replies…' : 'Inventory refreshed');
    elapsedEl.textContent = (elapsedMs / 1000).toFixed(1) + 's';
  }

  function closeScanModal() {
    state.scanModalOpen = false;
    if (state.scanPollTimer) {
      clearInterval(state.scanPollTimer);
      state.scanPollTimer = null;
    }
    el('scan-modal').hidden = true;
  }

  function openScanModal(initialData) {
    state.scanModalOpen = true;
    state.scanStartedAt = Date.now();
    el('scan-modal').hidden = false;
    updateScanModal(initialData);
  }

  el('scan-bg-btn').addEventListener('click', () => {
    closeScanModal();
  });

  el('scan-btn').addEventListener('click', async () => {
    const btn = el('scan-btn');
    btn.disabled = true;
    btn.textContent = 'Scanning…';
    openScanModal({
      scanInProgress: true,
      scanProgress: {
        stage: 'Starting local subnet sweep…',
        percent: 8,
        hostsDiscovered: 0,
        hostsEnriched: 0,
        safeModeCount: 0,
        ipv6Count: 0,
        latestHost: '',
        elapsedMs: 0,
      },
    });

    const res = await apiFetch('/api/web/scan?async=1', { method: 'POST' });
    if (res.status === 401) {
      closeScanModal();
      showAuthGate();
      return;
    }
    if (!res.ok || !res.body || !res.body.ok) {
      closeScanModal();
      btn.disabled = false;
      btn.textContent = 'Scan Now';
      showBanner((res.body && res.body.message) || 'Scan failed or rate-limited.');
      return;
    }

    renderState(res.body);
    updateScanModal(res.body);

    if (!res.body.scanInProgress) {
      setTimeout(closeScanModal, 550);
      return;
    }

    if (state.scanPollTimer) clearInterval(state.scanPollTimer);
    state.scanPollTimer = setInterval(async () => {
      const poll = await apiFetch('/api/web/state');
      if (poll.status === 401) {
        closeScanModal();
        showAuthGate();
        return;
      }
      if (!poll.ok || !poll.body || !poll.body.ok) return;
      renderState(poll.body);
      updateScanModal(poll.body);
      if (!poll.body.scanInProgress) {
        clearInterval(state.scanPollTimer);
        state.scanPollTimer = null;
        setTimeout(closeScanModal, 600);
      }
    }, 350);
  });

  el('mask-btn').addEventListener('click', () => {
    state.maskIds = !state.maskIds;
    const btn = el('mask-btn');
    btn.setAttribute('aria-pressed', String(state.maskIds));
    btn.textContent = state.maskIds ? 'IDs Masked' : 'Mask IDs';
    if (state.data) renderState(state.data);
  });

  el('qr-btn').addEventListener('click', () => {
    const drawer = el('qr-drawer');
    drawer.hidden = !drawer.hidden;
  });

  el('qr-close-btn').addEventListener('click', () => {
    el('qr-drawer').hidden = true;
  });

  el('search-input').addEventListener('input', (evt) => {
    state.search = String(evt.target.value || '');
    if (state.data) renderHosts(state.data.hosts || []);
  });

  document.querySelectorAll('.chip[data-filter]').forEach((chip) => {
    chip.addEventListener('click', () => {
      state.filter = chip.getAttribute('data-filter') || 'all';
      document.querySelectorAll('.chip[data-filter]').forEach((c) => {
        c.classList.toggle('is-active', c === chip);
      });
      if (state.data) renderHosts(state.data.hosts || []);
    });
  });

  el('clear-events-btn').addEventListener('click', () => {
    el('confirm-modal').hidden = false;
  });

  el('confirm-cancel-btn').addEventListener('click', () => {
    el('confirm-modal').hidden = true;
  });

  el('confirm-ok-btn').addEventListener('click', async () => {
    el('confirm-modal').hidden = true;
    const res = await apiFetch('/api/web/events/clear', { method: 'POST' });
    if (res.ok && res.body && res.body.ok) {
      renderState(res.body);
    }
  });

  bootstrap();
})();
''';
