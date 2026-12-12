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
│       ├── hotspot-divert.py     # WinDivert (pydivert) kernel hotspot DNS + captive firewall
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
- Install **Node.js LTS** (`https://nodejs.org`), **Git** (`https://git-scm.com`), and **Python 3 (64-bit)** (`https://python.org` — check *"Add Python to PATH"*).
- `start-windows.ps1` automatically installs **`pydivert`** (WinDivert kernel packet filter) so Windows Mobile Hotspot intercepts phone DNS and blocks unapproved HTTPS at the kernel level — **guaranteed automatic phone popup with ZERO certificate and ZERO phone DNS setup**.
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
Remove-Item Env:SUPABASE_SERVICE_KEY -ErrorAction SilentlyContinue
Set-Content -Path .env.local -Encoding ASCII -Value "SUPABASE_SERVICE_KEY=<YOUR_SUPABASE_SERVICE_KEY>"
```

### 3. Run the Windows Hotspot & NAC Agent (Admin PowerShell)
1. Right-click **Start** -> **Terminal (Admin)** or **Windows PowerShell (Admin)**.
2. Turn **ON** Windows Mobile Hotspot and run:
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\gateway\windows\start-windows.ps1
```
   - With `pydivert` active (`WinDivert : READY`), StudyShield intercepts hotspot client packets directly at the Windows kernel layer without modifying your laptop's own Wi-Fi DNS.
   - Runs in **zero-certificate mode by default** (no certificate installation needed on phones!). Pass `--https-redirect` only if you want optional Campus CA HTTPS redirects.

### 4. Phone Captive Portal Popup & Content Blocking
1. **Automatic Popup on Unregistered / Blocked Phones**: Connect any iPhone or Android to the Windows Mobile Hotspot (leave phone DNS on **Automatic**, Private DNS **Off**). Unregistered/blocked phones automatically pop up **"Sign in to Wi-Fi network"** showing `http://192.168.137.1/portal?tab=mac&captive=1` with the phone's MAC pre-filled — **zero certificate needed**! *(If the phone is already `approved` in `/admin`, click **Block** or delete it in `/admin` and reconnect to demo the popup again.)*
2. **Approve & Content Blocking**: Click **Approve** in `https://studyshield-id.netlify.app/admin` (**Panel 2**) -> the captive popup closes automatically. Blocked `https://` sites (`tiktok.com`, `netflix.com`, `instagram.com`, etc.) are cleanly blocked (zero cert warning) and `http://` links redirect to `https://studyshield-id.netlify.app/?domain=...`.
3. Press **`Ctrl+C`** in Admin PowerShell when done — StudyShield stops WinDivert and removes all temporary firewall/QoS rules cleanly.

### Notes & Troubleshooting
- **Firewall Command Limit Fixed**: `gateway-agent-win.mjs` executes PowerShell scripts via temporary `.ps1` files (`os.tmpdir()`) instead of Base64 `-EncodedCommand` so dual-stack CIDR firewall rules never hit `cmd.exe`'s 8,191-character limit.
- **Verify Windows Agent Tests**:
  ```powershell
  python gateway\windows\hotspot-divert.py --self-test
  node gateway\windows\gateway-agent-win.mjs --test-cidr
  node gateway\windows\gateway-agent-win.mjs --test-hotspot
  ```
- **DNS-Only Mode (No MAC Popup Gate)**: Run `.\gateway\windows\start-windows.ps1 --dns-only`.
- **Optional Campus CA HTTPS Redirect**: Run `.\gateway\windows\start-windows.ps1 --https-redirect`, then open `http://192.168.137.1/ca.crt` (iPhone/macOS/Windows) or `http://192.168.137.1/ca.cer` (Android).
- **Upload QoS on Windows Home**: `New-NetQosPolicy` requires Windows Pro/Enterprise (upload-only). Use the macOS gateway hotspot for full bidirectional bandwidth shaping.
