# StudyShield NAC

DNS-level content moderation, MAC access control, and real-time QoS/quota management.

## Folder Structure

```text
StudyShield/
├── web/                          # Student portal & admin console (published to Netlify)
│   ├── index.html
│   ├── admin.html
│   ├── styles.css
│   └── config.js
├── netlify/functions/            # Serverless bridge to NextDNS API (JWT-authenticated)
│   └── policy.js
├── gateway/
│   ├── shared.mjs                # Shared env loader, MAC normalizer, walled-garden & HTTP helpers
│   ├── mac/                      # macOS gateway daemon (PF firewall + DNS sinkhole + portal + Campus CA)
│   │   ├── gateway-agent.mjs     # CLI entrypoint & Supabase/PF sync loop
│   │   ├── dns-proxy.mjs         # UDP DNS sinkhole & NextDNS DoH proxy (:1053)
│   │   ├── https-redirector.mjs  # Campus Root CA & per-SNI HTTPS -> StudyShield 302 redirector (:8443)
│   │   ├── pf-firewall.mjs       # BSD PF anchor, NAT/RDR, IPv6/DoH block & Dummynet QoS
│   │   ├── portal-server.mjs     # Local captive portal, DNS sinkhole & /ca.crt server (:8787)
│   │   └── self-test.mjs         # Automated DNS/PF/TLS/hosts verification (--test-dns)
│   └── windows/                  # Windows 10/11 gateway agent & launcher
│       ├── gateway-agent-win.mjs
│       ├── cidr.mjs              # Pure-JS IPv4/IPv6 firewall complement builder & --test-cidr
│       └── start-windows.ps1
├── database/                     # Supabase schema & RPCs
│   └── supabase_setup.sql
├── docs/                         # Updated Project Brief (.docx and .pdf)
├── netlify.toml
├── .gitignore
├── .netlifyignore
└── .env.local                    # Local-only SUPABASE_SERVICE_KEY (gitignored)
```

## Quick Commands

- **macOS — Run Directly on This MacBook (Extensionless HTTP + HTTPS Redirect):**
  ```bash
  sudo node gateway/mac/gateway-agent.mjs --self
  ```
- **macOS — 100% DNS-Only Mode for Hotspot/USB Clients:**
  ```bash
  sudo node gateway/mac/gateway-agent.mjs --dns-only
  ```
  *(One-time per client for extensionless `https://` redirect: open `http://192.168.2.1:8787/ca.crt` and trust `StudyShield Campus Root CA`. Add `--no-https-redirect` to disable port 8443.)*
- **macOS — Full NAC Mode (MAC registration + Captive Portal + QoS + DNS):**
  ```bash
  sudo node gateway/mac/gateway-agent.mjs
  ```
- **macOS — Verify DNS, PF syntax, and local redirects:**
  ```bash
  node gateway/mac/gateway-agent.mjs --check
  node gateway/mac/gateway-agent.mjs --test-dns
  ```
- **Windows (Admin PowerShell):**
  ```powershell
  .\gateway\windows\start-windows.ps1
  ```
- **Deploy web portal & functions to Netlify (`https://studyshield-id.netlify.app`):**
  ```bash
  npx netlify-cli deploy --prod
  ```

## Windows Setup & Run Tutorial

### Prerequisites
- Install **Node.js LTS** (`https://nodejs.org`) and **Git** (`https://git-scm.com`).
- Ensure **Windows Defender Firewall** is **ON** (required for MAC NAC enforcement).
- Turn **OFF** *Random hardware addresses* for your active Wi-Fi network (**Settings -> Network & internet -> Wi-Fi -> Hardware properties**) so your MAC stays consistent.

### 1. Clone or Update the Repository
```powershell
git clone https://github.com/farrelak/studyshield-id.git
cd studyshield-id
```
*(If already cloned earlier, run `git pull origin main` inside `studyshield-id`.)*

### 2. Configure Your Local Key File
Create `.env.local` in the `studyshield-id` root (never commit this file):
```powershell
Set-Content -Path .env.local -Value "SUPABASE_SERVICE_KEY=<YOUR_SUPABASE_SERVICE_KEY>"
```

### 3. Run the Windows Gateway Agent (Admin PowerShell)
1. Right-click **Start** -> **Terminal (Admin)** or **Windows PowerShell (Admin)**.
2. Change into the `studyshield-id` directory and run:
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\gateway\windows\start-windows.ps1
```
This runs `node gateway\windows\gateway-agent-win.mjs --check` first, then starts the local helper (`http://localhost:8787/`) and live 3-second Supabase NAC/QoS sync loop.

### 4. Register & Approve the Device
1. Open `http://localhost:8787/` (auto-detects your Wi-Fi IP and MAC) or `https://studyshield-id.netlify.app` -> **2. Register Device (MAC)** and submit your Student NIM + MAC.
2. In `https://studyshield-id.netlify.app/admin` (**Panel 2**), click **Approve** and set speed cap / quota.
3. Press **`Ctrl+C`** in Admin PowerShell when done — StudyShield automatically removes its temporary firewall and QoS policies on exit.

### Notes & Troubleshooting
- **Firewall Command Limit Fixed**: `gateway-agent-win.mjs` executes PowerShell scripts via temporary `.ps1` files (`os.tmpdir()`) instead of Base64 `-EncodedCommand` so dual-stack CIDR firewall rules never hit `cmd.exe`'s 8,191-character limit.
- **Upload QoS on Windows Home**: `New-NetQosPolicy` requires Windows Pro/Enterprise (upload-only). Use the macOS gateway hotspot for full bidirectional bandwidth shaping.
- **Connecting Windows as a Hotspot Client (DNS + HTTPS Redirect)**: When connecting Windows to the macOS StudyShield hotspot (`bridge100`), open `http://192.168.2.1:8787/ca.crt`, double-click `studyshield-ca.crt`, choose **Install Certificate -> Local Machine -> Trusted Root Certification Authorities**.
