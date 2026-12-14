import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { cleanHost } from "./dns-proxy.mjs";
import { CA_CERT_PATH, ensureCampusCa } from "./https-redirector.mjs";
import { handlePolicyProxy, serveStaticWebFile } from "../shared.mjs";

function pemCertToDer(pemText) {
  const b64 = String(pemText || "")
    .replace(/-----BEGIN CERTIFICATE-----/g, "")
    .replace(/-----END CERTIFICATE-----/g, "")
    .replace(/\s+/g, "");
  return Buffer.from(b64, "base64");
}

function sendCaptiveSuccessResponse(res, rawHost, reqUrlPath) {
  if (rawHost === "captive.apple.com" || reqUrlPath.includes("hotspot-detect")) {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>");
    return;
  }
  if (rawHost === "www.msftconnecttest.com" || rawHost === "www.msftncsi.com") {
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
    res.end(rawHost === "www.msftncsi.com" ? "Microsoft NCSI" : "Microsoft Connect Test");
    return;
  }
  if (rawHost === "detectportal.firefox.com") {
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
    res.end("success\n");
    return;
  }
  res.writeHead(204, { "Cache-Control": "no-store" });
  res.end();
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, "../../web");
const require = createRequire(import.meta.url);
const { handler: policyHandler } = require("../../netlify/functions/policy.js");

export const CAPTIVE_PROBE_HOSTS = new Set([
  "captive.apple.com",
  "connectivitycheck.gstatic.com",
  "clients3.google.com",
  "clients1.google.com",
  "connectivitycheck.android.com",
  "connect.rom.miui.com",
  "connectivitycheck.platform.hicloud.com",
  "www.msftconnecttest.com",
  "www.msftncsi.com",
  "detectportal.firefox.com",
  "nmcheck.gnome.org"
]);

function sendRedirectResponse(res, locationUrl) {
  const safeHref = locationUrl.replace(/"/g, "&quot;");
  res.writeHead(302, {
    Location: locationUrl,
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "Content-Type": "text/html; charset=utf-8"
  });
  res.end(
    `<!DOCTYPE html><html><head><meta http-equiv="refresh" content="0;url=${safeHref}"><title>Redirecting to StudyShield</title></head><body>Redirecting to <a href="${safeHref}">${safeHref}</a>...</body></html>`
  );
}

export function startLocalPortalServer({
  port = 8787,
  bindHost = "0.0.0.0",
  alwaysRedirectToPortal = false,
  quietStartup = false,
  hotspotIface,
  portalUrl,
  getGatewayIp,
  isDnsOnlyMode,
  readHotspotClients,
  getLiveApprovedIps,
  counters,
  recordEvent
}) {
  const portalPort = port === 0 ? 8787 : port;

  const server = http.createServer(async (req, res) => {
    try {
      const currentGatewayIp = getGatewayIp();
      const rawHost = String(req.headers.host || "").split(":")[0].toLowerCase().trim();
      const isLocalHost =
        !rawHost ||
        rawHost === currentGatewayIp ||
        rawHost === "localhost" ||
        rawHost === "127.0.0.1";
      const rawIp = (req.socket.remoteAddress || "").replace(/^::ffff:/, "");

      if (!isLocalHost) {
        const { ipToMac } = readHotspotClients(hotspotIface);
        const clientMac = ipToMac.get(rawIp);
        const macParam = clientMac ? `&mac=${encodeURIComponent(clientMac)}` : "";
        const portalBase = `http://${currentGatewayIp}:${portalPort}/portal`;
        const liveApprovedIps = getLiveApprovedIps();

        if (!alwaysRedirectToPortal && !isDnsOnlyMode && CAPTIVE_PROBE_HOSTS.has(rawHost) && liveApprovedIps.has(rawIp)) {
          sendCaptiveSuccessResponse(res, rawHost, String(req.url || "/"));
          return;
        }

        if (!alwaysRedirectToPortal && !isDnsOnlyMode && (!liveApprovedIps.has(rawIp) || CAPTIVE_PROBE_HOSTS.has(rawHost))) {
          const target = `${portalBase}?tab=mac&captive=1${macParam}`;
          counters.captiveRedirects += 1;
          console.log(`[Captive Portal] ${rawIp} (${clientMac || "no-mac"}) http://${rawHost}${req.url || "/"} -> ${target}`);
          recordEvent("captive_redirect", `${rawIp} http://${rawHost} -> ${target}`);
          sendRedirectResponse(res, target);
          return;
        }

        const blockedDomain = cleanHost(rawHost) || rawHost;
        const target = `${portalUrl}/?domain=${encodeURIComponent(blockedDomain)}`;
        counters.dnsHttpRedirects += 1;
        console.log(`[DNS Redirect] ${rawIp} http://${rawHost} -> ${target}`);
        recordEvent("dns_redirect", `${rawIp} http://${rawHost} -> ${target}`);
        sendRedirectResponse(res, target);
        return;
      }

      const reqUrl = new URL(req.url || "/", `http://${req.headers.host || `${currentGatewayIp}:${port}`}`);
      const pathname = reqUrl.pathname;

      if (pathname === "/portal/" || pathname === "/admin/") {
        res.writeHead(302, { Location: pathname.slice(0, -1) + reqUrl.search });
        res.end();
        return;
      }

      if ((req.method === "GET" || req.method === "HEAD") && pathname === "/") {
        if (req.method === "HEAD") {
          res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
          res.end();
          return;
        }
        const { ipToMac } = readHotspotClients(hotspotIface);
        const detectedMac = ipToMac.get(rawIp) || "Not found in ARP (turn off Private Wi-Fi Address)";

        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!DOCTYPE html>
<html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>StudyShield Device Detector</title>
<style>body{font-family:-apple-system,sans-serif;max-width:460px;margin:40px auto;padding:20px;background:#f3f4f6;}
.box{background:#fff;border:1px solid #d1d5db;padding:22px;border-radius:4px;}
code{display:block;font-size:18px;font-weight:700;background:#f9fafb;border:1px solid #e5e7eb;padding:10px;margin:12px 0;}
a{display:inline-block;background:#0f294a;color:#fff;padding:10px 16px;text-decoration:none;border-radius:3px;font-weight:600;margin-top:6px;margin-right:8px;}
a.sec{background:#4b5563;}</style>
</head><body><div class="box">
<h2>Your Dorm Wi-Fi Hardware Info</h2>
<p>Local IP: <strong>${rawIp}</strong></p>
<p>Detected MAC Address:</p>
<code>${detectedMac}</code>
<a href="${portalUrl}" target="_blank">Open StudyShield Portal (HTTPS)</a>
<a href="/portal" class="sec">Local Fallback</a>
<div style="margin-top:16px;padding-top:14px;border-top:1px solid #e5e7eb;font-size:13px;line-height:1.45;">
  <strong>Enable Automatic HTTPS Redirect (1-time setup):</strong><br/>
  <a href="/ca.crt" style="background:#047857;margin-top:8px;">Download StudyShield Campus CA (/ca.crt)</a>
  <div style="margin-top:8px;color:#4b5563;font-size:12px;">
    <strong>iPhone:</strong> Tap Allow → Settings → General → VPN &amp; Device Management → Install Profile → General → About → Certificate Trust Settings → enable StudyShield Campus Root CA.<br/>
    <strong>macOS:</strong> Double-click → Keychain Access → Always Trust.<br/>
    <strong>Windows:</strong> Install Certificate → Local Machine → Trusted Root Certification Authorities.<br/>
    <strong>Android:</strong> Settings → Security → Encryption &amp; credentials → Install CA certificate.
  </div>
</div>
</div></body></html>`);
        return;
      }

      if (req.method === "GET" && (pathname === "/ca.crt" || pathname === "/studyshield-ca.crt" || pathname === "/ca.cer")) {
        ensureCampusCa();
        const certPem = fs.readFileSync(CA_CERT_PATH, "utf8");
        if (pathname === "/ca.cer") {
          const derBuf = pemCertToDer(certPem);
          res.writeHead(200, {
            "Content-Type": "application/pkix-cert",
            "Cache-Control": "no-store, no-cache, must-revalidate"
          });
          res.end(derBuf);
          return;
        }
        // Serve inline (no Content-Disposition: attachment) so iPhone Safari triggers Profile Installer directly
        res.writeHead(200, {
          "Content-Type": "application/x-x509-ca-cert",
          "Cache-Control": "no-store, no-cache, must-revalidate"
        });
        res.end(certPem);
        return;
      }

      if ((req.method === "GET" || req.method === "HEAD") && (pathname === "/portal" || pathname === "/index.html")) {
        serveStaticWebFile(res, WEB_DIR, "index.html", "text/html; charset=utf-8", req.method);
        return;
      }

      if (req.method === "GET" && (pathname === "/admin" || pathname === "/admin.html")) {
        serveStaticWebFile(res, WEB_DIR, "admin.html", "text/html; charset=utf-8");
        return;
      }

      if (req.method === "GET" && pathname === "/styles.css") {
        serveStaticWebFile(res, WEB_DIR, "styles.css", "text/css; charset=utf-8");
        return;
      }

      if (req.method === "GET" && pathname === "/config.js") {
        serveStaticWebFile(res, WEB_DIR, "config.js", "application/javascript; charset=utf-8");
        return;
      }

      if (req.method === "GET" && pathname === "/api/whoami") {
        const { ipToMac } = readHotspotClients(hotspotIface);
        const clientMac = ipToMac.get(rawIp) || null;
        res.writeHead(200, {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store, no-cache, must-revalidate",
          "Access-Control-Allow-Origin": "*"
        });
        res.end(JSON.stringify({ ok: true, ip: rawIp, mac: clientMac, gatewayIp: currentGatewayIp }));
        return;
      }

      if (pathname === "/.netlify/functions/policy" || pathname === "/api/policy") {
        await handlePolicyProxy(req, res, { policyHandler, portalUrl });
        return;
      }

      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
    } catch (err) {
      res.writeHead(500, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok: false, error: err.message }));
    }
  });

  server.on("error", (err) => {
    console.warn(`[HTTP :${port} Warning] Could not bind ${bindHost}:${port} (${err.message})`);
  });

  server.listen(port, bindHost, () => {
    if (port === 0) return;
    if (quietStartup) {
      const displayHost = bindHost.includes(":") ? `[${bindHost}]` : bindHost;
      console.log(`Self HTTP  : http://${displayHost}:${port}/ -> ${portalUrl}`);
      return;
    }
    const currentGatewayIp = bindHost === "0.0.0.0" ? getGatewayIp() : bindHost;
    console.log(`MAC Helper : http://${currentGatewayIp}:${port}/`);
    console.log(`Portal     : http://${currentGatewayIp}:${port}/portal`);
    console.log(`Admin      : http://localhost:${port}/admin`);
    console.log(
      `Policy API : ${
        process.env.NEXTDNS_API_KEY
          ? "Local netlify/functions/policy.js"
          : `Proxied to ${portalUrl}/.netlify/functions/policy`
      }`
    );
  });

  return server;
}
