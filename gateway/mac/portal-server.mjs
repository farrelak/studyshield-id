import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { cleanHost } from "./dns-proxy.mjs";
import { CA_CERT_PATH, ensureCampusCa } from "./https-redirector.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, "../../web");
const require = createRequire(import.meta.url);
const { handler: policyHandler } = require("../../netlify/functions/policy.js");

export const CAPTIVE_PROBE_HOSTS = new Set([
  "captive.apple.com",
  "connectivitycheck.gstatic.com",
  "clients3.google.com",
  "connectivitycheck.android.com",
  "www.msftconnecttest.com",
  "www.msftncsi.com",
  "detectportal.firefox.com",
  "nmcheck.gnome.org"
]);

function readRequestBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function serveLocalFile(res, filename, contentType, method = "GET") {
  const filePath = path.join(WEB_DIR, filename);
  const content = fs.readFileSync(filePath, "utf8");
  res.writeHead(200, { "Content-Type": contentType });
  if (method === "HEAD") {
    res.end();
    return;
  }
  res.end(content);
}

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

      if (pathname === "/portal/") {
        res.writeHead(302, { Location: "/portal" + reqUrl.search });
        res.end();
        return;
      }
      if (pathname === "/admin/") {
        res.writeHead(302, { Location: "/admin" + reqUrl.search });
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

      if (req.method === "GET" && (pathname === "/ca.crt" || pathname === "/studyshield-ca.crt")) {
        ensureCampusCa();
        const certPem = fs.readFileSync(CA_CERT_PATH, "utf8");
        res.writeHead(200, {
          "Content-Type": "application/x-x509-ca-cert",
          "Content-Disposition": 'attachment; filename="StudyShield-Campus-CA.crt"',
          "Cache-Control": "no-store, no-cache, must-revalidate"
        });
        res.end(certPem);
        return;
      }

      if ((req.method === "GET" || req.method === "HEAD") && (pathname === "/portal" || pathname === "/index.html")) {
        serveLocalFile(res, "index.html", "text/html; charset=utf-8", req.method);
        return;
      }

      if (req.method === "GET" && (pathname === "/admin" || pathname === "/admin.html")) {
        serveLocalFile(res, "admin.html", "text/html; charset=utf-8");
        return;
      }

      if (req.method === "GET" && pathname === "/config.js") {
        serveLocalFile(res, "config.js", "application/javascript; charset=utf-8");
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
        const body = await readRequestBody(req);
        if (process.env.NEXTDNS_API_KEY) {
          process.env.NEXTDNS_PROFILE_ID = process.env.NEXTDNS_PROFILE_ID || "7c8b39";
          const result = await policyHandler({
            httpMethod: req.method,
            headers: req.headers,
            body
          });
          res.writeHead(result.statusCode || 200, result.headers || { "Content-Type": "application/json" });
          res.end(result.body || "");
          return;
        }

        const proxyHeaders = {};
        if (req.headers.authorization) proxyHeaders.Authorization = req.headers.authorization;
        if (req.headers["content-type"]) proxyHeaders["Content-Type"] = req.headers["content-type"];
        const upstream = await fetch(`${portalUrl}/.netlify/functions/policy`, {
          method: req.method,
          headers: proxyHeaders,
          body: req.method !== "GET" && req.method !== "HEAD" ? body : undefined
        });
        const text = await upstream.text();
        res.writeHead(upstream.status, {
          "Content-Type": upstream.headers.get("content-type") || "application/json",
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Headers": "Content-Type, Authorization",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
        });
        res.end(text);
        return;
      }

      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
    } catch (err) {
      res.writeHead(500, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok: false, error: err.message }));
    }
  });

  server.listen(port, bindHost, () => {
    if (port === 0) return;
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
