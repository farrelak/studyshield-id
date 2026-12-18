# StudyShield NAC

Extensionless Network Access Control (NAC), DNS & kernel-level content moderation, native OS captive portal onboarding, real-time QoS/quota management, and live security analytics for President University dormitory Wi-Fi.

## Quick Links & Documentation

| Category | Direct Link | Description |
| :--- | :--- | :--- |
| **Live Web URL (Student Portal)** | [studyshield-id.netlify.app](https://studyshield-id.netlify.app) | Apple Wallet 3-Card Pass portal: intent-first mobile layout, state-synced exception tickets, MAC onboarding & captive dismissal, live 3s QoS telemetry |
| **Live Web URL (Admin Console)** | [studyshield-id.netlify.app/admin](https://studyshield-id.netlify.app/admin) | Supabase Auth Action-First Console: sticky jump nav, 4-KPI strip, Panels 1–3 above fold (in-place DOM sync & 5.5s Undo), collapsible Panel 4 Chart.js analytics, Panel 5 10-URL audit |
| **GitHub Source Repository** | [github.com/farrelak/studyshield-id](https://github.com/farrelak/studyshield-id) | Full source code, macOS/Windows kernel gateways, serverless policy bridge, database schema, and documentation (`main`) |
| **Technical Report (PDF)** | [StudyShield_NAC_Project_Brief_Updated.pdf](https://github.com/farrelak/studyshield-id/blob/main/docs/StudyShield_NAC_Project_Brief_Updated.pdf) | Complete 35-page technical report with annotated Option 2 screenshots, frontend engineering deep-dive, 16-scenario verification matrix, and operational runbook |
| **Technical Report (DOCX)** | [StudyShield_NAC_Project_Brief_Updated.docx](https://github.com/farrelak/studyshield-id/blob/main/docs/StudyShield_NAC_Project_Brief_Updated.docx) | Editable Word version of the full 35-page Project Brief with embedded annotated figures and verified clickable links |
| **Windows Setup Tutorial (PDF)** | [StudyShield_Windows_Setup_Tutorial.pdf](https://github.com/farrelak/studyshield-id/blob/main/docs/StudyShield_Windows_Setup_Tutorial.pdf) | Printable 2-page Windows 10/11 setup, unified gateway launch, client CA, and troubleshooting guide |
| **Simulation & Verification Suites** | [macOS Self-Test](https://github.com/farrelak/studyshield-id/blob/main/gateway/mac/self-test.mjs) · [Windows WinDivert Test](https://github.com/farrelak/studyshield-id/blob/main/gateway/windows/hotspot-divert.py) · [Hotspot Harness](https://github.com/farrelak/studyshield-id/blob/main/gateway/windows/gateway-agent-win.mjs) | Automated CLI simulation and regression suites (DNS/PF/QUIC/DoH/PQ-TLS SNI, CIDR builder, captive & Netflix lifecycle) |
| **Demo Walkthrough Video** | *Pending recording (add YouTube Unlisted / Google Drive link before Jan 8, 23:59)* | Live end-to-end hotspot captive onboarding, blocking, timed unblock, and Admin Console walkthrough |

## Key Repository Modules

| Module / Path | Purpose |
| :--- | :--- |
| [`web/`](https://github.com/farrelak/studyshield-id/tree/main/web) | Apple Wallet 3-Card Student Portal ([`index.html`](https://github.com/farrelak/studyshield-id/blob/main/web/index.html)), Action-First Admin Console ([`admin.html`](https://github.com/farrelak/studyshield-id/blob/main/web/admin.html)), 7-step Apple typography & WCAG AA Porcelain/Obsidian tokens ([`styles.css`](https://github.com/farrelak/studyshield-id/blob/main/web/styles.css)), and public Supabase config ([`config.js`](https://github.com/farrelak/studyshield-id/blob/main/web/config.js)) |
| [`gateway/policy.mjs`](https://github.com/farrelak/studyshield-id/blob/main/gateway/policy.mjs) | Single source of truth for policy constants, `COMPANION_DOMAINS`, DoH canaries/IPs, `computePolicySets()`, and non-blocking `createPolicySyncController()` |
| [`gateway/hosts.mjs`](https://github.com/farrelak/studyshield-id/blob/main/gateway/hosts.mjs) | Shared macOS (`/etc/hosts`) & Windows (`hosts`) block/restore manager with LF/CRLF handling and Netflix/CDN subdomains |
| [`gateway/shared.mjs`](https://github.com/farrelak/studyshield-id/blob/main/gateway/shared.mjs) | `.env.local` loader (BOM/UTF-16 safe), MAC normalizer, no-cache redirect/captive helpers, SSRF-guarded public DNS & HTTP proxy, Walled Garden resolver |
| [`gateway/mac/`](https://github.com/farrelak/studyshield-id/tree/main/gateway/mac) | Unified macOS gateway daemon (PF anchor with `const <ss_blocked_ips>` & QUIC UDP/443 drop, Dummynet QoS, DNS proxy with unfiltered allowed-domain bypass, Campus CA + passthrough, self-tests) |
| [`gateway/windows/`](https://github.com/farrelak/studyshield-id/tree/main/gateway/windows) | Unified Windows 10/11 gateway (`gateway-agent-win.mjs` with automatic DNS fallback, WinDivert kernel `hotspot-divert.py` with QUIC/DoH/PQ-TLS SNI filtering, dual-stack `cidr.mjs`, `start-windows.ps1`) |
| [`netlify/functions/policy.js`](https://github.com/farrelak/studyshield-id/blob/main/netlify/functions/policy.js) | JWT-authenticated serverless bridge to NextDNS API with strict FQDN sanitization, companion domain expansion, and upstream status verification |
| [`database/supabase_setup.sql`](https://github.com/farrelak/studyshield-id/blob/main/database/supabase_setup.sql) | Reproducible PostgreSQL schema (`registered_devices`, `unblock_requests`, `policy_rules`), indexes, security-definer RPCs (`devices_by_nim`, `device_status`), and least-privilege RLS policies |
| [`docs/`](https://github.com/farrelak/studyshield-id/tree/main/docs) | Technical Project Brief (`.pdf` & `.docx`) and Windows Setup Tutorial (`.pdf`) |

## Folder Structure

```text
StudyShield/
├── web/                          # Student portal & admin console (published to Netlify)
│   ├── index.html
│   ├── admin.html
│   ├── styles.css
│   └── config.js
├── netlify/functions/            # JWT-authenticated serverless bridge to NextDNS API
│   └── policy.js
├── gateway/
│   ├── policy.mjs                # Shared policy sets, companion CDNs & non-blocking sync
│   ├── hosts.mjs                 # Shared macOS/Windows hosts file sync & restore
│   ├── shared.mjs                # Shared env loader, MAC, Walled Garden & SSRF-guarded proxy
│   ├── mac/                      # macOS unified gateway (PF + Dummynet + DNS + Campus CA)
│   │   ├── gateway-agent.mjs     # Unified host + hotspot CLI entrypoint & 1s sync loop
│   │   ├── dns-proxy.mjs         # UDP :1053 DNS proxy (NextDNS DoH + unfiltered 1.1.1.1 bypass)
│   │   ├── https-redirector.mjs  # Campus Root CA, no-cache HTTPS 302 & Layer-1/2 passthrough
│   │   ├── pf-firewall.mjs       # BSD PF anchor, NAT/RDR, IPv6/DoH block & Dummynet QoS
│   │   ├── portal-server.mjs     # Local captive portal, /ca.crt, /ca.cer & HTTP passthrough
│   │   └── self-test.mjs         # Automated DNS/PF/TLS/Netflix lifecycle suite (--test-dns)
│   └── windows/                  # Windows 10/11 unified gateway & WinDivert kernel engine
│       ├── gateway-agent-win.mjs # Unified host + hotspot gateway & stale-DNS passthrough
│       ├── hotspot-divert.py     # WinDivert (pydivert) DNS, SNI/Host & RFC 5961 RST engine
│       ├── cidr.mjs              # Pure-JS IPv4/IPv6 firewall complement builder (--test-cidr)
│       └── start-windows.ps1     # Elevated PowerShell auto-bootstrap launcher
├── database/                     # Consolidated Supabase PostgreSQL schema, RPCs & RLS
│   └── supabase_setup.sql
├── docs/                         # Technical Project Brief (.pdf/.docx) & Windows Tutorial (.pdf)
│   ├── StudyShield_NAC_Project_Brief_Updated.pdf
│   ├── StudyShield_NAC_Project_Brief_Updated.docx
│   └── StudyShield_Windows_Setup_Tutorial.pdf
├── netlify.toml
├── .gitignore
├── .netlifyignore
└── .env.local                    # Local-only SUPABASE_SERVICE_KEY (strictly gitignored)
```

## Unified Quick Start (Single Command)

Both macOS and Windows gateways run in **unified mode by default**: one elevated command protects **the gateway laptop's own browsers** and **every phone connected to its shared hotspot** simultaneously, with hosts-first DNS flush ordering, unfiltered public DNS bypass for allowed domains, and SSRF-guarded stale-DNS passthrough so unblocked sites (such as Netflix or TikTok) open immediately without browser cache loops.

### Prerequisites
- **Node.js 18+ LTS** ([nodejs.org](https://nodejs.org)) and **Git** ([git-scm.com](https://git-scm.com))
- **Windows only:** **Python 3 (64-bit)** ([python.org](https://python.org) — check *"Add Python to PATH"*) so `start-windows.ps1` auto-installs `pydivert` (WinDivert kernel driver)
- Create a local `.env.local` file in the repository root (strictly gitignored — never commit):
  ```text
  SUPABASE_SERVICE_KEY=<YOUR_SUPABASE_SERVICE_KEY>
  ```

### macOS — Unified Host Browser + Hotspot NAC
```bash
# 1. Verify environment, Supabase connectivity, and automated regression suite
node gateway/mac/gateway-agent.mjs --check
node gateway/mac/gateway-agent.mjs --test-dns

# 2. Launch unified gateway (protects this MacBook AND Internet Sharing bridge100 clients)
sudo node gateway/mac/gateway-agent.mjs
```
- Optional flags: `--no-self` (hotspot only), `--self` (MacBook browser only), `--dns-only` (DNS filtering without MAC blocking), `--no-https-redirect` (disable port `8443`).
- Press **`Ctrl+C`** anytime to cleanly restore `/etc/hosts`, flush `mDNSResponder`, and clear PF/Dummynet rules.
- *(One-time optional Campus CA for hotspot clients: open `http://192.168.2.1:8787/ca.crt` on iOS/macOS/Windows or `http://192.168.2.1:8787/ca.cer` on Android.)*

### Windows 10/11 — Unified Host Browser + Mobile Hotspot NAC (Admin PowerShell)
1. Right-click **Start** -> **Terminal (Admin)** or **Windows PowerShell (Admin)**.
2. Ensure **Windows Defender Firewall** is **ON** and turn **OFF** *Random hardware addresses* on Wi-Fi (**Settings -> Network & internet -> Wi-Fi -> Hardware properties**).
3. Clone/update the repository and configure `.env.local`:
   ```powershell
   git clone https://github.com/farrelak/studyshield-id.git
   cd studyshield-id
   Remove-Item Env:SUPABASE_SERVICE_KEY -ErrorAction SilentlyContinue
   Set-Content -Path .env.local -Encoding ASCII -Value "SUPABASE_SERVICE_KEY=<YOUR_SUPABASE_SERVICE_KEY>"
   ```
4. Launch the unified gateway (and turn **ON** Windows Mobile Hotspot):
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\gateway\windows\start-windows.ps1
   ```
   - Filters host Chrome/Edge via loopback `127.0.0.1`/`::1` + trusted Campus CA **and** intercepts Mobile Hotspot phones at the Windows kernel layer via WinDivert (`WinDivert : READY`, `Captive :80`) in **zero-certificate mode by default** (no certificate and no manual phone DNS needed).
   - Optional flags: `--no-self` (hotspot only), `--dns-only` (disable MAC popup gate), `--https-redirect` (opt hotspot phones into Campus CA via `http://192.168.137.1/ca.crt` or `/ca.cer`).
5. Press **`Ctrl+C`** when done to restore `hosts`, flush DNS, stop WinDivert, and remove temporary `StudyShield_*` rules. *(If closed abruptly via `X`, run `.\gateway\windows\start-windows.ps1 --restore-dns`.)*

### Automated Verification & Netlify Deployment
```bash
# Cross-platform automated regression tests (incl. Netflix block -> unblock -> passthrough -> re-block)
node gateway/mac/gateway-agent.mjs --test-dns
python3 gateway/windows/hotspot-divert.py --self-test
node gateway/windows/gateway-agent-win.mjs --test-cidr
node gateway/windows/gateway-agent-win.mjs --test-hotspot

# Deploy web portal & serverless functions to https://studyshield-id.netlify.app
npx netlify-cli deploy --prod
```

## Live Demo Flow (5 Steps)

1. **Pre-Flight Check:** Open [Admin Console](https://studyshield-id.netlify.app/admin), confirm `DB: SUPABASE LIVE CONNECTED`, verify Panel 3 category rules are `ENFORCED (BLOCKED)`, clear stale test tickets in Panel 1, and start the unified gateway.
2. **Instant Blocking & Diagnostics:** Navigate to `https://netflix.com` or `https://tiktok.com` to demonstrate immediate redirection to the [Student Portal](https://studyshield-id.netlify.app/?domain=netflix.com) while `puis.president.ac.id` and `github.com` stay open.
3. **Timed Academic Exception (1 Min Demo / 15s Fast):** Submit a student ticket on Tab 1, click **Grant Timed Access** in Admin Panel 1 (defaults to `1 Min (Demo)`, with `15 Secs (Fast)`–`1 Hour` selectable), wait ~1.2s for **Open Site Now** to activate, confirm immediate Netflix/TikTok playback without stale-DNS redirect loops, and watch automatic cutoff at `00:00` (or immediately on **Revoke & Delete**).
4. **Live Analytics & 10-URL Compliance Audit:** Showcase Panel 0's real-time Chart.js KPIs and charts, inspect Panel 2's MAC/QoS/quota controls, and run Panel 4's **10-URL Audit** to verify `10/10 (100% COMPLIANCE)`.
5. **Mobile Hotspot Captive Portal Showcase:** Connect an iPhone or Android to the hotspot (DNS Automatic, Private DNS Off) to trigger the automatic native **"Sign in to Wi-Fi network"** sheet with MAC pre-filled, approve it in Panel 2 to observe automatic banner dismissal, and click **Block** to verify instant revocation.

## Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `Must run PowerShell as Administrator` | Standard PowerShell opened instead of elevated Admin shell | Right-click Start -> **Terminal (Admin)** or **Windows PowerShell (Admin)** and re-run |
| `running scripts is disabled on this system` | Default Windows PowerShell ExecutionPolicy | Run `Set-ExecutionPolicy -Scope Process Bypass` before `.\gateway\windows\start-windows.ps1` |
| Phone does not pop up or blocked sites still load on Hotspot | `pydivert` missing, phone already `approved` in Admin, port `80` busy, or phone Private DNS ON | Verify `WinDivert : READY` and `Captive :80`; click **Block** or delete phone in `/admin` and reconnect; turn phone Private DNS **Off**; confirm Panel 3 rules are `ENFORCED` |
| Still blocked or no DNS after closing Windows terminal via `X` | Abrupt termination skipped cleanup handler | Run `.\gateway\windows\start-windows.ps1 --restore-dns` in Admin PowerShell |
| `New-NetQosPolicy requires Windows Pro/Enterprise` | Windows Home omits Policy-based QoS cmdlets | MAC NAC, DNS/SNI blocking & data quota still enforce normally; use macOS gateway for full bidirectional download+upload bandwidth shaping |
