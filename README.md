# StudyShield NAC

DNS-level content moderation, MAC access control, and real-time QoS/quota management.

## Folder Structure

```text
StudyShield/
├── web/                          # Student portal & admin console (published to Netlify)
│   ├── index.html
│   ├── admin.html
│   └── config.js
├── netlify/functions/            # Serverless bridge to NextDNS API (JWT-authenticated)
│   └── policy.js
├── gateway/
│   ├── mac/                      # macOS gateway daemon (PF firewall + DNS sinkhole + portal + Campus CA)
│   │   ├── gateway-agent.mjs     # CLI entrypoint & Supabase/PF sync loop
│   │   ├── dns-proxy.mjs         # UDP DNS sinkhole & NextDNS DoH proxy (:1053)
│   │   ├── https-redirector.mjs  # Campus Root CA & per-SNI HTTPS -> StudyShield 302 redirector (:8443)
│   │   ├── pf-firewall.mjs       # BSD PF anchor, NAT/RDR, IPv6/DoH block & Dummynet QoS
│   │   └── portal-server.mjs     # Local captive portal, DNS sinkhole & /ca.crt server (:8787)
│   └── windows/                  # Windows 10/11 gateway agent & launcher
│       ├── gateway-agent-win.mjs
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
