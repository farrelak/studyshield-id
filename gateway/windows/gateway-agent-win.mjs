#!/usr/bin/env node
import { execSync } from "node:child_process";
import crypto from "node:crypto";
import dgram from "node:dgram";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

import {
  CAPTIVE_PROBE_HOSTS,
  DEFAULT_BLOCKED_DOMAINS,
  SAFETY_ALLOWED_DOMAINS,
  cleanHost,
  createDnsProxyController,
  encodeDnsQueryPacket,
  extractIpv4AnswersFromDns,
  matchesDomainSet,
  parseDnsQuery
} from "../mac/dns-proxy.mjs";
import {
  CA_CERT_PATH,
  ensureCampusCa,
  ensureWindowsSystemTrustCa,
  findOpenSslBinary,
  startHttpsRedirectServer
} from "../mac/https-redirector.mjs";
import {
  DEFAULT_NEXTDNS_PROFILE_ID,
  DEFAULT_SUPABASE_URL,
  ENV_LOCAL_PATH,
  PORTAL_URL,
  createWalledGardenResolver,
  handlePolicyProxy,
  isPlaceholderKey,
  loadEnvLocalFile,
  normalizeMac,
  serveStaticWebFile
} from "../shared.mjs";
import { buildIpv4ComplementCidrs, buildIpv6ComplementCidrs, runCidrSelfTest } from "./cidr.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, "../../web");
const require = createRequire(import.meta.url);
const { handler: policyHandler } = require("../../netlify/functions/policy.js");

const POLL_INTERVAL_MS = 3000;
const HOTSPOT_GATEWAY_IP = "192.168.137.1";
const HOTSPOT_PREFIX = "192.168.137.";
const FW_RULE_PREFIX = "StudyShield_Block_Self_";
const FW_RULE_V4 = `${FW_RULE_PREFIX}V4`;
const FW_RULE_V6 = `${FW_RULE_PREFIX}V6`;
const FW_INBOUND_PREFIX = "StudyShield_Inbound_Hotspot_";
const QOS_POLICY_NAME = "StudyShield_Self_QoS";
const DNS_BACKUP_PATH = path.join(os.tmpdir(), "studyshield-win-dns-backup.json");

loadEnvLocalFile();

const supabaseUrl = (process.env.SUPABASE_URL || DEFAULT_SUPABASE_URL).replace(/\/+$/, "");
const supabaseKey = (process.env.SUPABASE_SERVICE_KEY || "").trim();
const isCheckMode = process.argv.includes("--check");
const isTestCidr = process.argv.includes("--test-cidr");
const isTestHotspot = process.argv.includes("--test-hotspot");
const isDnsOnlyMode = process.argv.includes("--dns-only");
const isRestoreDnsMode = process.argv.includes("--restore-dns");
const enableHttpsRedirect = !process.argv.includes("--no-https-redirect");

if (isTestCidr) {
  runCidrSelfTest();
}

function runPs(script) {
  const tmpFile = path.join(os.tmpdir(), `studyshield-ps-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString("hex")}.ps1`);
  fs.writeFileSync(tmpFile, `$ProgressPreference = 'SilentlyContinue'\n${script}\n`, "utf8");
  try {
    return execSync(`powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${tmpFile}"`, {
      encoding: "utf8",
      windowsHide: true
    }).trim();
  } finally {
    try { fs.unlinkSync(tmpFile); } catch {}
  }
}

function psEscape(str) {
  return String(str || "").replace(/'/g, "''");
}

function restoreHostDnsFromBackup({ verbose = false } = {}) {
  if (!fs.existsSync(DNS_BACKUP_PATH)) return false;
  try {
    const saved = JSON.parse(fs.readFileSync(DNS_BACKUP_PATH, "utf8"));
    const alias = psEscape(saved.adapterName);
    if (alias) {
      if (Array.isArray(saved.originalServers) && saved.originalServers.length > 0 && !saved.wasAutomatic) {
        const arr = saved.originalServers.map((ip) => `'${psEscape(ip)}'`).join(",");
        runPs(`Set-DnsClientServerAddress -InterfaceAlias '${alias}' -ServerAddresses @(${arr}) -ErrorAction SilentlyContinue; Clear-DnsClientCache -ErrorAction SilentlyContinue`);
      } else {
        runPs(`Set-DnsClientServerAddress -InterfaceAlias '${alias}' -ResetServerAddresses -ErrorAction SilentlyContinue; Clear-DnsClientCache -ErrorAction SilentlyContinue`);
      }
      if (verbose) console.log(`[DNS Restore] Restored upstream DNS on adapter "${saved.adapterName}"`);
    }
    fs.unlinkSync(DNS_BACKUP_PATH);
    return true;
  } catch (err) {
    if (verbose) console.warn(`[DNS Restore Warning] ${err.message}`);
    return false;
  }
}

function removeInboundHotspotRules() {
  try {
    runPs(`Remove-NetFirewallRule -DisplayName '${FW_INBOUND_PREFIX}*' -ErrorAction SilentlyContinue`);
  } catch {}
}

function removeSelfBlockRule() {
  try {
    runPs(`Remove-NetFirewallRule -DisplayName '${FW_RULE_PREFIX}*' -ErrorAction SilentlyContinue`);
  } catch {}
}

function removeSelfQosPolicy() {
  try {
    runPs(`Remove-NetQosPolicy -Name '${QOS_POLICY_NAME}' -Confirm:$false -ErrorAction SilentlyContinue`);
  } catch {}
}

if (isRestoreDnsMode) {
  console.log("=== StudyShield Windows DNS & Firewall Recovery (--restore-dns) ===");
  const restored = restoreHostDnsFromBackup({ verbose: true });
  if (!restored) {
    console.log("No saved DNS backup found; resetting firewall & QoS rules only.");
  }
  removeInboundHotspotRules();
  removeSelfBlockRule();
  removeSelfQosPolicy();
  console.log("Recovery complete.");
  process.exit(0);
}

const SAFETY_ALLOWED_SET = new Set(SAFETY_ALLOWED_DOMAINS.map(cleanHost));
let activeBlockedDomains = new Set(DEFAULT_BLOCKED_DOMAINS.map(cleanHost));
let activeAllowedDomains = new Set(SAFETY_ALLOWED_SET);
let cachedNextDnsDenylist = [];
let cachedNextDnsAllowlist = [];
let lastNextDnsFetchAt = 0;
let hasLiveNextDns = false;
let liveApprovedHotspotIps = new Set();
let liveHotspotIpToMac = new Map();
let hotspotActiveNow = false;
let currentUpstreamIp = null;
let configuredDnsAdapter = null;
let configuredDnsIp = null;
const counters = {
  dnsQueriesTotal: 0,
  dnsSinkholeHits: 0,
  dnsUpstreamForwards: 0,
  captiveRedirects: 0,
  dnsHttpRedirects: 0,
  httpsRedirects: 0
};

function isDomainBlocked(hostname) {
  const host = cleanHost(hostname);
  if (!host) return false;
  if (matchesDomainSet(host, SAFETY_ALLOWED_SET)) return false;
  if (matchesDomainSet(host, activeAllowedDomains)) return false;
  return matchesDomainSet(host, activeBlockedDomains);
}

function getSinkholeIp() {
  return hotspotActiveNow ? HOTSPOT_GATEWAY_IP : "127.0.0.1";
}

function isHotspotClientIp(ip) {
  return Boolean(ip && ip.startsWith(HOTSPOT_PREFIX) && ip !== HOTSPOT_GATEWAY_IP);
}

function isUnapprovedHotspotClient(ip) {
  if (isDnsOnlyMode) return false;
  if (!isHotspotClientIp(ip)) return false;
  return !liveApprovedHotspotIps.has(ip);
}

function sendRedirectResponse(res, locationUrl) {
  const safeHref = locationUrl.replace(/"/g, "&quot;");
  res.writeHead(302, {
    Location: locationUrl,
    "Cache-Control": "no-store, no-cache, must-revalidate",
    Connection: "close",
    "Content-Type": "text/html; charset=utf-8"
  });
  res.end(
    `<!DOCTYPE html><html><head><meta http-equiv="refresh" content="0;url=${safeHref}"><title>Redirecting to StudyShield</title></head><body>Redirecting to <a href="${safeHref}">${safeHref}</a>...</body></html>`
  );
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

function startHttpRedirectServer({ port = 80, bindHost = "0.0.0.0", portalPort = 8787, getClientIpOverride = null } = {}) {
  const server = http.createServer((req, res) => {
    try {
      const rawHost = String(req.headers.host || "").split(":")[0].toLowerCase().trim();
      const rawIp = (getClientIpOverride ? getClientIpOverride(req) : req.socket.remoteAddress || "").replace(/^::ffff:/, "");
      const reqUrlPath = String(req.url || "/");
      const gatewayHost = getSinkholeIp();
      const isLocalHost =
        !rawHost ||
        rawHost === HOTSPOT_GATEWAY_IP ||
        rawHost === currentUpstreamIp ||
        rawHost === "localhost" ||
        rawHost === "127.0.0.1";

      if (isLocalHost) {
        sendRedirectResponse(res, `http://${gatewayHost}:${portalPort}/portal`);
        return;
      }

      const clientMac = liveHotspotIpToMac.get(rawIp) || null;
      const macParam = clientMac ? `&mac=${encodeURIComponent(clientMac)}` : "";

      if (CAPTIVE_PROBE_HOSTS.has(rawHost)) {
        if (isUnapprovedHotspotClient(rawIp)) {
          const target = `http://${HOTSPOT_GATEWAY_IP}:${portalPort}/portal?tab=mac&captive=1${macParam}`;
          counters.captiveRedirects += 1;
          console.log(`[Captive Popup] ${rawIp} (${clientMac || "no-mac"}) http://${rawHost}${reqUrlPath} -> ${target}`);
          sendRedirectResponse(res, target);
          return;
        }
        sendCaptiveSuccessResponse(res, rawHost, reqUrlPath);
        return;
      }

      if (isUnapprovedHotspotClient(rawIp)) {
        const target = `http://${HOTSPOT_GATEWAY_IP}:${portalPort}/portal?tab=mac&captive=1${macParam}`;
        counters.captiveRedirects += 1;
        console.log(`[Captive Redirect] ${rawIp} (${clientMac || "no-mac"}) http://${rawHost}${reqUrlPath} -> ${target}`);
        sendRedirectResponse(res, target);
        return;
      }

      const blockedDomain = cleanHost(rawHost) || rawHost;
      const target = `${PORTAL_URL}/?domain=${encodeURIComponent(blockedDomain)}`;
      counters.dnsHttpRedirects += 1;
      console.log(`[HTTP Redirect] ${rawIp} http://${rawHost}${reqUrlPath} -> ${target}`);
      sendRedirectResponse(res, target);
    } catch (err) {
      res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Redirect error: " + err.message);
    }
  });

  server.on("error", (err) => {
    console.warn(`[HTTP :${port} Warning] Could not bind ${bindHost}:${port} (${err.message})`);
  });

  server.listen(port, bindHost, () => {
    if (port === 0) return;
    console.log(`HTTP Redir : http://${bindHost}:${port}/ (Captive portal popup + blocked-site 302)`);
  });

  return server;
}

function startLocalPortalServer({ port = 8787, bindHost = "0.0.0.0", readSnapshot = readWindowsSnapshot } = {}) {
  const server = http.createServer(async (req, res) => {
    try {
      const reqUrl = new URL(req.url || "/", `http://${req.headers.host || `localhost:${port}`}`);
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
        const rawIp = (req.socket.remoteAddress || "").replace(/^::ffff:/, "");
        const snap = readSnapshot();
        const isLocal = rawIp === "127.0.0.1" || rawIp === "::1" || rawIp === snap.adapter.ip;
        const detectedMac = isLocal
          ? snap.adapter.mac || "Unable to read adapter MAC"
          : snap.ipToMac.get(rawIp) || liveHotspotIpToMac.get(rawIp) || "Not found in Neighbor cache (turn off Private Wi-Fi Address)";
        const displayIp = isLocal ? snap.adapter.ip || rawIp : rawIp;
        const hasCa = Boolean(findOpenSslBinary());
        const caBlock = hasCa
          ? `<div style="margin-top:16px;padding-top:14px;border-top:1px solid #e5e7eb;font-size:13px;line-height:1.45;">
  <strong>Enable Automatic HTTPS Redirect (1-time setup):</strong><br/>
  <a href="/ca.crt" style="background:#047857;margin-top:8px;">Download StudyShield Campus CA (/ca.crt)</a>
  <div style="margin-top:8px;color:#4b5563;font-size:12px;">
    <strong>iPhone:</strong> Tap Allow &rarr; Settings &rarr; General &rarr; VPN &amp; Device Management &rarr; Install Profile &rarr; General &rarr; About &rarr; Certificate Trust Settings &rarr; enable StudyShield Campus Root CA.<br/>
    <strong>Android:</strong> Settings &rarr; Security &rarr; Encryption &amp; credentials &rarr; Install CA certificate.<br/>
    <strong>Windows:</strong> Install Certificate &rarr; Local Machine &rarr; Trusted Root Certification Authorities.
  </div>
</div>`
          : "";

        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!DOCTYPE html>
<html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>StudyShield Device Detector</title>
<style>body{font-family:-apple-system,Segoe UI,sans-serif;max-width:460px;margin:40px auto;padding:20px;background:#f3f4f6;}
.box{background:#fff;border:1px solid #d1d5db;padding:22px;border-radius:4px;}
code{display:block;font-size:18px;font-weight:700;background:#f9fafb;border:1px solid #e5e7eb;padding:10px;margin:12px 0;}
a{display:inline-block;background:#0f294a;color:#fff;padding:10px 16px;text-decoration:none;border-radius:3px;font-weight:600;margin-top:6px;margin-right:8px;}
a.sec{background:#4b5563;}</style>
</head><body><div class="box">
<h2>Your Dorm Wi-Fi Hardware Info</h2>
<p>Local IP: <strong>${displayIp}</strong></p>
<p>Detected MAC Address:</p>
<code>${detectedMac}</code>
<a href="${PORTAL_URL}" target="_blank">Open StudyShield Portal (HTTPS)</a>
<a href="/portal" class="sec">Local Fallback</a>
${caBlock}
</div></body></html>`);
        return;
      }

      if (req.method === "GET" && (pathname === "/ca.crt" || pathname === "/studyshield-ca.crt")) {
        if (!findOpenSslBinary()) {
          res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Campus CA unavailable: install Git for Windows (includes OpenSSL).");
          return;
        }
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
        const rawIp = (req.socket.remoteAddress || "").replace(/^::ffff:/, "");
        const snap = readSnapshot();
        const isLocal = rawIp === "127.0.0.1" || rawIp === "::1" || rawIp === snap.adapter.ip;
        const clientIp = isLocal ? snap.adapter.ip || rawIp : rawIp;
        const clientMac = isLocal ? snap.adapter.mac || null : snap.ipToMac.get(rawIp) || liveHotspotIpToMac.get(rawIp) || null;
        res.writeHead(200, {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store, no-cache, must-revalidate",
          "Access-Control-Allow-Origin": "*"
        });
        res.end(
          JSON.stringify({
            ok: true,
            ip: clientIp,
            mac: clientMac,
            gatewayIp: isHotspotClientIp(rawIp) ? HOTSPOT_GATEWAY_IP : snap.adapter.gateway || HOTSPOT_GATEWAY_IP
          })
        );
        return;
      }

      if (pathname === "/.netlify/functions/policy" || pathname === "/api/policy") {
        await handlePolicyProxy(req, res, { policyHandler, portalUrl: PORTAL_URL });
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
    console.warn(`[Portal :${port} Warning] Could not bind ${bindHost}:${port} (${err.message})`);
  });

  server.listen(port, bindHost, () => {
    if (port === 0) return;
    console.log(`MAC Helper : http://${HOTSPOT_GATEWAY_IP}:${port}/ (and http://localhost:${port}/)`);
    console.log(`Portal     : http://${HOTSPOT_GATEWAY_IP}:${port}/portal`);
    console.log(`Admin      : http://localhost:${port}/admin`);
  });

  return server;
}

const dnsProxy = createDnsProxyController({
  getGatewayIp: getSinkholeIp,
  isHotspotActive: () => hotspotActiveNow,
  isDomainBlocked,
  shouldInterceptCaptiveProbe: () => hotspotActiveNow,
  counters
});

async function runHotspotSelfTest() {
  const { strict: assert } = await import("node:assert");
  hotspotActiveNow = true;
  liveHotspotIpToMac.set("192.168.137.50", "04:5E:0A:01:03:68");

  // 1. Test DNS sinkhole for captive probe, blocked domain, and DoH canary NXDOMAIN
  const udpSrv = dgram.createSocket("udp4");
  udpSrv.on("message", (msg, rinfo) => dnsProxy.handleMessage(udpSrv, msg, rinfo));
  await new Promise((resolve) => udpSrv.bind(0, "127.0.0.1", resolve));
  const dnsPort = udpSrv.address().port;
  const udpClient = dgram.createSocket("udp4");
  const queryDns = (name, qtype = 1) =>
    new Promise((resolve, reject) => {
      const id = Math.floor(Math.random() * 0xffff);
      const timer = setTimeout(() => reject(new Error(`DNS timeout for ${name}`)), 2000);
      udpClient.once("message", (reply) => {
        clearTimeout(timer);
        resolve(reply);
      });
      udpClient.send(encodeDnsQueryPacket(id, name, qtype), dnsPort, "127.0.0.1");
    });

  try {
    for (const host of ["captive.apple.com", "connectivitycheck.gstatic.com", "www.tiktok.com"]) {
      const rep = await queryDns(host, 1);
      const parsed = parseDnsQuery(rep);
      assert.deepEqual(extractIpv4AnswersFromDns(rep, parsed.questionEnd), [HOTSPOT_GATEWAY_IP], `Expected ${host} -> ${HOTSPOT_GATEWAY_IP}`);
    }
    const canaryRep = await queryDns("mask.icloud.com", 1);
    assert.equal(canaryRep.readUInt16BE(2) & 0x000f, 3, "Expected NXDOMAIN for mask.icloud.com");
  } finally {
    try { udpClient.close(); } catch {}
    await new Promise((resolve) => udpSrv.close(resolve));
  }

  // 2. Test HTTP :80 Captive Portal Popup (unapproved -> 302, approved -> 204/Success) & blocked site 302
  const rawHttp = (port, reqPath, hostHeader, clientIp = "192.168.137.50") =>
    new Promise((resolve, reject) => {
      const req = http.request(
        { host: "127.0.0.1", port, path: reqPath, method: "GET", headers: { Host: hostHeader, "X-Test-Ip": clientIp } },
        (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => resolve({ status: res.statusCode, location: res.headers.location || "", body: Buffer.concat(chunks).toString("utf8") }));
        }
      );
      req.on("error", reject);
      req.end();
    });

  const httpSrv = startHttpRedirectServer({
    port: 0,
    bindHost: "127.0.0.1",
    getClientIpOverride: (req) => String(req.headers["x-test-ip"] || "192.168.137.50")
  });
  await new Promise((resolve) => httpSrv.once("listening", resolve));
  const httpPort = httpSrv.address().port;
  try {
    // Unapproved phone -> native captive portal popup 302
    const iosUnapproved = await rawHttp(httpPort, "/hotspot-detect.html", "captive.apple.com", "192.168.137.50");
    assert.equal(iosUnapproved.status, 302);
    assert.equal(iosUnapproved.location, "http://192.168.137.1:8787/portal?tab=mac&captive=1&mac=04%3A5E%3A0A%3A01%3A03%3A68");

    const androidUnapproved = await rawHttp(httpPort, "/generate_204", "connectivitycheck.gstatic.com", "192.168.137.50");
    assert.equal(androidUnapproved.status, 302);
    assert.equal(androidUnapproved.location, "http://192.168.137.1:8787/portal?tab=mac&captive=1&mac=04%3A5E%3A0A%3A01%3A03%3A68");

    // Approved phone -> OS captive check succeeds (popup dismisses), blocked domain -> StudyShield portal 302
    liveApprovedHotspotIps.add("192.168.137.50");
    const iosApproved = await rawHttp(httpPort, "/hotspot-detect.html", "captive.apple.com", "192.168.137.50");
    assert.equal(iosApproved.status, 200);
    assert.ok(iosApproved.body.includes("Success"));

    const androidApproved = await rawHttp(httpPort, "/generate_204", "connectivitycheck.gstatic.com", "192.168.137.50");
    assert.equal(androidApproved.status, 204);

    const blockedRes = await rawHttp(httpPort, "/", "www.tiktok.com", "192.168.137.50");
    assert.equal(blockedRes.status, 302);
    assert.equal(blockedRes.location, `${PORTAL_URL}/?domain=tiktok.com`);
  } finally {
    await new Promise((resolve) => httpSrv.close(resolve));
  }

  // 3. Test Portal /ca.crt & Campus CA HTTPS redirector
  const portalSrv = startLocalPortalServer({
    port: 0,
    bindHost: "127.0.0.1",
    readSnapshot: () => ({ adapter: { name: "Wi-Fi", ip: "192.168.1.7", mac: "B0:6B:11:53:56:BD", gateway: "192.168.1.1" }, ipToMac: liveHotspotIpToMac })
  });
  await new Promise((resolve) => portalSrv.once("listening", resolve));
  const portalPort = portalSrv.address().port;
  try {
    if (findOpenSslBinary()) {
      const caRes = await rawHttp(portalPort, "/ca.crt", "127.0.0.1");
      assert.equal(caRes.status, 200);
      assert.ok(caRes.body.includes("-----BEGIN CERTIFICATE-----"));

      const httpsSrv = startHttpsRedirectServer({
        port: 0,
        bindHost: "127.0.0.1",
        portalUrl: PORTAL_URL,
        getGatewayIp: () => HOTSPOT_GATEWAY_IP,
        isDnsOnlyMode: true,
        getClientMac: (ip) => liveHotspotIpToMac.get(ip) || null,
        isUnapprovedClient: () => false,
        counters
      });
      await new Promise((resolve) => httpsSrv.once("listening", resolve));
      const httpsPort = httpsSrv.address().port;
      try {
        const caPem = fs.readFileSync(CA_CERT_PATH, "utf8");
        const tlsRes = await new Promise((resolve, reject) => {
          const req = https.request(
            { host: "127.0.0.1", port: httpsPort, path: "/browse", method: "GET", servername: "www.netflix.com", headers: { Host: "www.netflix.com" }, ca: caPem, rejectUnauthorized: true },
            (res) => { res.resume(); resolve({ status: res.statusCode, location: res.headers.location || "" }); }
          );
          req.on("error", reject);
          req.end();
        });
        assert.equal(tlsRes.status, 302);
        assert.equal(tlsRes.location, `${PORTAL_URL}/?domain=netflix.com`);
      } finally {
        await new Promise((resolve) => httpsSrv.close(resolve));
      }
    }
  } finally {
    await new Promise((resolve) => portalSrv.close(resolve));
  }

  console.log("WIN_HOTSPOT_CAPTIVE_AND_DNS_TESTS_OK");
  process.exit(0);
}

if (isTestHotspot) {
  await runHotspotSelfTest();
}

if (isPlaceholderKey(supabaseKey)) {
  console.error("ERROR: Missing or placeholder SUPABASE_SERVICE_KEY environment variable.");
  console.error(`Save it in ${ENV_LOCAL_PATH} or run in PowerShell:`);
  console.error('  $env:SUPABASE_SERVICE_KEY="sb_secret_..."; node gateway/windows/gateway-agent-win.mjs --check');
  process.exit(1);
}

const SB_HEADERS = {
  apikey: supabaseKey,
  Authorization: `Bearer ${supabaseKey}`,
  "Content-Type": "application/json"
};

function readWindowsSnapshot() {
  try {
    const raw = runPs(`
      $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
      $fwEnabled = (@(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { $_.Enabled }).Count -gt 0)
      $hotspotActive = (@(Get-NetIPAddress -IPAddress '192.168.137.1' -AddressFamily IPv4 -ErrorAction SilentlyContinue).Count -gt 0)
      $routes = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue
      $best = $null
      $bestScore = [int]::MaxValue
      foreach ($r in $routes) {
        $a = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
        if (-not $a) { continue }
        $score = [int]$r.RouteMetric + [int]$r.InterfaceMetric
        if ($score -lt $bestScore) {
          $bestScore = $score
          $best = @{ r = $r; a = $a }
        }
      }
      $adapterObj = $null
      $bytes = $null
      if ($best) {
        $ip = Get-NetIPAddress -InterfaceIndex $best.a.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
        $stats = Get-NetAdapterStatistics -Name $best.a.Name -ErrorAction SilentlyContinue
        if ($stats) { $bytes = [double]$stats.ReceivedBytes + [double]$stats.SentBytes }
        $dnsCfg = Get-DnsClientServerAddress -InterfaceIndex $best.a.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        $dnsServers = if ($dnsCfg -and $dnsCfg.ServerAddresses) { @($dnsCfg.ServerAddresses) } else { @() }
        $adapterObj = @{ name = $best.a.Name; mac = $best.a.MacAddress; ip = $ip.IPAddress; gw = $best.r.NextHop; dns = $dnsServers }
      }
      $hotspot = @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -like '192.168.137.*' -and $_.IPAddress -ne '192.168.137.1' -and $_.State -ne 'Unreachable' -and $_.State -ne 'Incomplete' } |
        ForEach-Object { @{ ip = $_.IPAddress; mac = $_.LinkLayerAddress } })
      [PSCustomObject]@{ isAdmin = $isAdmin; fwEnabled = $fwEnabled; hotspotActive = $hotspotActive; adapter = $adapterObj; bytes = $bytes; hotspot = $hotspot } | ConvertTo-Json -Depth 4 -Compress
    `);
    if (!raw) {
      return { isAdmin: false, fwEnabled: true, hotspotActive: false, adapter: { name: null, ip: null, mac: null, gateway: null, dns: [] }, bytes: null, macToIp: new Map(), ipToMac: new Map() };
    }
    const data = JSON.parse(raw);
    const ad = data.adapter || {};
    const macToIp = new Map();
    const ipToMac = new Map();
    const hsList = Array.isArray(data.hotspot) ? data.hotspot : data.hotspot ? [data.hotspot] : [];
    for (const h of hsList) {
      if (h && h.ip && h.mac) {
        const ip = String(h.ip).trim();
        const mac = normalizeMac(h.mac);
        if (mac) {
          macToIp.set(mac, ip);
          ipToMac.set(ip, mac);
        }
      }
    }
    return {
      isAdmin: Boolean(data.isAdmin),
      fwEnabled: Boolean(data.fwEnabled),
      hotspotActive: Boolean(data.hotspotActive),
      adapter: {
        name: ad.name || null,
        ip: ad.ip || null,
        mac: ad.mac ? normalizeMac(ad.mac) : null,
        gateway: ad.gw || null,
        dns: Array.isArray(ad.dns) ? ad.dns : ad.dns ? [ad.dns] : []
      },
      bytes: typeof data.bytes === "number" && Number.isFinite(data.bytes) ? data.bytes : null,
      macToIp,
      ipToMac
    };
  } catch {
    return { isAdmin: false, fwEnabled: true, hotspotActive: false, adapter: { name: null, ip: null, mac: null, gateway: null, dns: [] }, bytes: null, macToIp: new Map(), ipToMac: new Map() };
  }
}

async function runCheck() {
  const snap = readWindowsSnapshot();
  console.log("=== StudyShield Windows Gateway Diagnostic (--check) ===");
  console.log(`Admin      : ${snap.isAdmin ? "YES" : "NO (Right-click PowerShell -> Run as administrator)"}`);
  console.log(`Firewall   : ${snap.fwEnabled ? "ENABLED" : "DISABLED (Turn ON Windows Defender Firewall for NAC blocking)"}`);
  console.log(`Adapter    : ${snap.adapter.name || "not detected"}`);
  console.log(`Local IP   : ${snap.adapter.ip || "none"} (GW: ${snap.adapter.gateway || "none"})`);
  console.log(`MAC Addr   : ${snap.adapter.mac || "none"}`);
  console.log(`Hotspot    : ${snap.hotspotActive ? `ACTIVE (${HOTSPOT_GATEWAY_IP}, ${snap.macToIp.size} ARP clients)` : "OFF (turn ON Mobile Hotspot after starting agent)"}`);
  console.log(`OpenSSL    : ${findOpenSslBinary() || "not found (install Git for Windows for HTTPS :443 redirect)"}`);
  console.log(`Supabase   : ${supabaseUrl}`);

  try {
    const res = await fetch(`${supabaseUrl}/rest/v1/registered_devices?select=id,student_id,mac_address,status`, {
      headers: SB_HEADERS
    });
    if (!res.ok) {
      console.error(`Supabase   : ERROR HTTP ${res.status} (${await res.text()})`);
      process.exit(1);
    }
    const rows = await res.json();
    console.log(`Supabase   : CONNECTED (${rows.length} registered devices in DB)`);
  } catch (err) {
    console.error(`Supabase   : CONNECTION FAILED (${err.message})`);
    process.exit(1);
  }
  console.log(`Status     : ${snap.isAdmin ? "READY" : "NEEDS ADMIN POWERSHELL"}`);
  process.exit(snap.isAdmin ? 0 : 1);
}

if (isCheckMode) {
  await runCheck();
}

function applyInboundHotspotRules() {
  try {
    runPs(`
      Remove-NetFirewallRule -DisplayName '${FW_INBOUND_PREFIX}*' -ErrorAction SilentlyContinue
      New-NetFirewallRule -DisplayName '${FW_INBOUND_PREFIX}DNS' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 53 -Profile Any | Out-Null
      New-NetFirewallRule -DisplayName '${FW_INBOUND_PREFIX}HTTP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 80,443,8787 -Profile Any | Out-Null
    `);
  } catch (err) {
    console.warn(`[Firewall Inbound Warning] ${err.message}`);
  }
}

function configureUpstreamDnsProxy(adapterName, lanIp, existingDns = []) {
  if (!adapterName || !lanIp) return false;
  if (configuredDnsAdapter === adapterName && configuredDnsIp === lanIp) return true;
  try {
    if (!fs.existsSync(DNS_BACKUP_PATH)) {
      const cleanOrig = existingDns.filter((ip) => ip && ip !== lanIp && ip !== "127.0.0.1");
      fs.writeFileSync(
        DNS_BACKUP_PATH,
        JSON.stringify({ adapterName, originalServers: cleanOrig, wasAutomatic: true }, null, 2),
        "utf8"
      );
    }
    const alias = psEscape(adapterName);
    runPs(`
      Set-DnsClientServerAddress -InterfaceAlias '${alias}' -ServerAddresses @('${psEscape(lanIp)}') -ErrorAction Stop
      Clear-DnsClientCache -ErrorAction SilentlyContinue
    `);
    configuredDnsAdapter = adapterName;
    configuredDnsIp = lanIp;
    console.log(`[Hotspot DNS] Routed "${adapterName}" DNS -> ${lanIp}:53 (Windows ICS will forward all hotspot phone DNS automatically)`);
    return true;
  } catch (err) {
    console.warn(`[Hotspot DNS Warning] Could not set DNS on "${adapterName}" (${err.message})`);
    return false;
  }
}

const walledGarden = createWalledGardenResolver({
  supabaseUrl,
  portalUrl: PORTAL_URL,
  initialEntries: [
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "45.90.28.0/24",
    "45.90.30.0/24",
    "2a07:a8c0::/32",
    "2a07:a8c1::/32"
  ]
});

function applySelfBlockRule(v4Cidrs, v6Cidrs) {
  const v4Array = v4Cidrs.map((c) => `'${c}'`).join(",");
  const v6Array = v6Cidrs.map((c) => `'${c}'`).join(",");
  runPs(`
    Remove-NetFirewallRule -DisplayName '${FW_RULE_PREFIX}*' -ErrorAction SilentlyContinue
    if (@(${v4Array}).Count -gt 0) {
      New-NetFirewallRule -DisplayName '${FW_RULE_V4}' -Direction Outbound -Action Block -Enabled True -Profile Any -RemoteAddress @(${v4Array}) | Out-Null
    }
    if (@(${v6Array}).Count -gt 0) {
      New-NetFirewallRule -DisplayName '${FW_RULE_V6}' -Direction Outbound -Action Block -Enabled True -Profile Any -RemoteAddress @(${v6Array}) | Out-Null
    }
  `);
}

let qosWarned = false;

function applySelfQosPolicy(speedMbps) {
  try {
    const bps = Math.max(131072, Math.round(speedMbps * 1000000));
    runPs(`
      Remove-NetQosPolicy -Name '${QOS_POLICY_NAME}' -Confirm:$false -ErrorAction SilentlyContinue
      New-NetQosPolicy -Name '${QOS_POLICY_NAME}' -Default -ThrottleRateActionBitsPerSecond ${bps} -ErrorAction Stop | Out-Null
    `);
  } catch {
    if (!qosWarned) {
      qosWarned = true;
      console.log("[QoS Note] New-NetQosPolicy requires Windows Pro/Enterprise (upload-only). Use Mac gateway for full bidirectional shaping on Windows Home.");
    }
  }
}

let isSyncing = false;
let lastSeenAdapterBytes = null;
let lastBlockSig = "";
let lastQosRate = null;
const lastHeartbeatById = new Map();
let lastApprovedDomainsKey = null;

async function syncPolicyDomains(approvedUnblockRows, rulesPromise) {
  const now = Date.now();
  if (now - lastNextDnsFetchAt >= 60000) {
    try {
      let ndJson = null;
      if (process.env.NEXTDNS_API_KEY) {
        process.env.NEXTDNS_PROFILE_ID = process.env.NEXTDNS_PROFILE_ID || DEFAULT_NEXTDNS_PROFILE_ID;
        const res = await policyHandler({ httpMethod: "GET", headers: {} });
        ndJson = JSON.parse(res.body || "{}");
      } else {
        const res = await fetch(`${PORTAL_URL}/.netlify/functions/policy?t=${now}`, { signal: AbortSignal.timeout(4000) });
        if (res.ok) ndJson = await res.json();
      }
      if (ndJson && ndJson.ok) {
        cachedNextDnsDenylist = (ndJson.denylist || []).map(cleanHost).filter(Boolean);
        cachedNextDnsAllowlist = (ndJson.allowlist || []).map(cleanHost).filter(Boolean);
        lastNextDnsFetchAt = now;
        hasLiveNextDns = true;
      }
    } catch {}
  }

  let policyRules = [];
  let hasLivePolicyRules = false;
  try {
    const rRes = await rulesPromise;
    if (rRes && rRes.ok) {
      const parsed = await rRes.json();
      if (Array.isArray(parsed)) {
        policyRules = parsed;
        hasLivePolicyRules = true;
      }
    }
  } catch {}

  const blocked = new Set();
  for (const d of cachedNextDnsDenylist) blocked.add(d);
  for (const rule of policyRules) {
    if (hasLiveNextDns && rule.rule_key === "custom_nextdns") continue;
    if (rule.is_blocked && Array.isArray(rule.domains)) {
      for (const d of rule.domains) {
        const cleaned = cleanHost(d);
        if (cleaned) blocked.add(cleaned);
      }
    }
  }
  if (!hasLiveNextDns && !hasLivePolicyRules && blocked.size === 0) {
    for (const d of DEFAULT_BLOCKED_DOMAINS) blocked.add(cleanHost(d));
  }

  const allowed = new Set(SAFETY_ALLOWED_SET);
  for (const d of cachedNextDnsAllowlist) allowed.add(d);
  for (const row of approvedUnblockRows) {
    if (!row.expires_at || new Date(row.expires_at).getTime() > now) {
      const cleaned = cleanHost(row.domain);
      if (cleaned) allowed.add(cleaned);
    }
  }

  activeBlockedDomains = blocked;
  activeAllowedDomains = allowed;
}

async function syncDnsCacheIfUnblocksChanged(unblocksPromise) {
  try {
    const reqRes = await unblocksPromise;
    if (!reqRes || !reqRes.ok) return [];
    const rows = await reqRes.json();
    if (!Array.isArray(rows)) return [];
    const now = Date.now();
    const activeDomains = rows
      .filter((r) => !r.expires_at || new Date(r.expires_at).getTime() > now)
      .map((r) => String(r.domain || "").toLowerCase().trim())
      .filter(Boolean)
      .sort();
    const key = [...new Set(activeDomains)].join(",");
    if (lastApprovedDomainsKey !== null && key !== lastApprovedDomainsKey) {
      try {
        execSync("ipconfig /flushdns", { stdio: "ignore", windowsHide: true });
        console.log(`[DNS Flush] Active unblocks changed -> flushed Windows DNS cache (${key || "none"})`);
      } catch {}
    }
    lastApprovedDomainsKey = key;
    return rows;
  } catch {
    return [];
  }
}

async function syncGateway() {
  if (isSyncing) return;
  isSyncing = true;
  try {
    const snap = readWindowsSnapshot();
    const selfInfo = snap.adapter;
    const currentBytes = snap.bytes;
    const macToIp = snap.macToIp;
    hotspotActiveNow = snap.hotspotActive;
    liveHotspotIpToMac = snap.ipToMac;

    if (selfInfo.ip && selfInfo.ip !== currentUpstreamIp) {
      currentUpstreamIp = selfInfo.ip;
      dnsProxy.bindExtraSocket(selfInfo.ip, 53);
      if (selfInfo.name) {
        configureUpstreamDnsProxy(selfInfo.name, selfInfo.ip, selfInfo.dns);
      }
    }
    if (hotspotActiveNow) {
      dnsProxy.bindExtraSocket(HOTSPOT_GATEWAY_IP, 53, { quiet: true });
    }

    const unblocksPromise = fetch(
      `${supabaseUrl}/rest/v1/unblock_requests?select=domain,status,expires_at&status=eq.approved`,
      { headers: SB_HEADERS }
    ).catch(() => null);
    const rulesPromise = fetch(
      `${supabaseUrl}/rest/v1/policy_rules?select=rule_key,domains,is_blocked`,
      { headers: SB_HEADERS }
    ).catch(() => null);

    const res = await fetch(`${supabaseUrl}/rest/v1/registered_devices?select=*`, { headers: SB_HEADERS });
    if (!res.ok) {
      const errText = await res.text().catch(() => "");
      console.error(`[Supabase Auth Error] HTTP ${res.status}: ${errText || res.statusText} — check SUPABASE_SERVICE_KEY!`);
      return;
    }
    const devices = await res.json();
    const approvedUnblockRows = await syncDnsCacheIfUnblocksChanged(unblocksPromise);
    await syncPolicyDomains(approvedUnblockRows, rulesPromise);
    if (!Array.isArray(devices)) {
      console.error("[Supabase Error] Unexpected registered_devices response:", devices);
      return;
    }

    let selfPolicy = null;
    const nextApprovedHotspotIps = new Set();

    for (const dev of devices) {
      const mac = normalizeMac(dev.mac_address);
      const isSelfDevice = Boolean(selfInfo.mac && selfInfo.ip && mac === selfInfo.mac);
      const liveIp = isSelfDevice ? selfInfo.ip : (macToIp.get(mac) || null);
      let usedMb = Number(dev.used_mb || 0);
      const quotaMb = Number(dev.quota_mb || 3072);
      let isThrottled = Boolean(dev.is_throttled);
      let needsPatch = false;
      const patch = {};

      if (liveIp && dev.last_ip !== liveIp) {
        patch.last_ip = liveIp;
        needsPatch = true;
      } else if (!liveIp && dev.last_ip !== null) {
        patch.last_ip = null;
        needsPatch = true;
      }

      if (isSelfDevice && currentBytes !== null) {
        if (lastSeenAdapterBytes !== null) {
          const deltaBytes = currentBytes >= lastSeenAdapterBytes ? currentBytes - lastSeenAdapterBytes : currentBytes;
          if (deltaBytes > 0) {
            usedMb = Number((usedMb + deltaBytes / (1024 * 1024)).toFixed(3));
            patch.used_mb = usedMb;
            needsPatch = true;
          }
        }
        lastSeenAdapterBytes = currentBytes;
      }

      if (usedMb >= quotaMb && !isThrottled) {
        isThrottled = true;
        patch.is_throttled = true;
        needsPatch = true;
      } else if (usedMb < quotaMb && isThrottled) {
        isThrottled = false;
        patch.is_throttled = false;
        needsPatch = true;
      }

      if (liveIp && Date.now() - (lastHeartbeatById.get(dev.id) || 0) >= 10000) {
        needsPatch = true;
      }

      if (needsPatch) {
        const nowIso = new Date().toISOString();
        if (liveIp) {
          patch.last_seen = nowIso;
          lastHeartbeatById.set(dev.id, Date.now());
        }
        patch.updated_at = nowIso;
        await fetch(`${supabaseUrl}/rest/v1/registered_devices?id=eq.${dev.id}`, {
          method: "PATCH",
          headers: SB_HEADERS,
          body: JSON.stringify(patch)
        });
      }

      const blockedByTether = Boolean(dev.tether_suspected) && dev.tether_policy === "block";

      if (isSelfDevice) {
        selfPolicy = {
          mac,
          ip: selfInfo.ip,
          adapter: selfInfo.name,
          status: dev.status,
          blockedByTether,
          speedMbps: isThrottled ? 0.5 : Number(dev.speed_limit_mbps || 5),
          usedMb,
          quotaMb
        };
      } else if (liveIp && isHotspotClientIp(liveIp) && dev.status === "approved" && !blockedByTether) {
        nextApprovedHotspotIps.add(liveIp);
      }
    }

    liveApprovedHotspotIps = nextApprovedHotspotIps;

    if (selfPolicy) {
      const selfAllowedNow = selfPolicy.status === "approved" && !selfPolicy.blockedByTether;
      if (selfAllowedNow) {
        if (lastBlockSig !== "") {
          removeSelfBlockRule();
          lastBlockSig = "";
        }
        if (lastQosRate !== selfPolicy.speedMbps) {
          applySelfQosPolicy(selfPolicy.speedMbps);
          lastQosRate = selfPolicy.speedMbps;
        }
      } else {
        const wgList = await walledGarden.resolveIps(selfInfo.gateway);
        const { cidrs: v4Cidrs } = buildIpv4ComplementCidrs(wgList);
        const { cidrs: v6Cidrs } = buildIpv6ComplementCidrs(wgList);
        const sig = `${v4Cidrs.join(",")}|${v6Cidrs.join(",")}`;
        if (sig !== lastBlockSig) {
          applySelfBlockRule(v4Cidrs, v6Cidrs);
          lastBlockSig = sig;
        }
      }
    } else if (lastBlockSig !== "") {
      removeSelfBlockRule();
      lastBlockSig = "";
    }

    const hsSummary = hotspotActiveNow
      ? `HOTSPOT(${HOTSPOT_GATEWAY_IP}): ${macToIp.size} clients (${liveApprovedHotspotIps.size} approved) | DNS blocks:${activeBlockedDomains.size} hits:${counters.dnsSinkholeHits} popups:${counters.captiveRedirects}`
      : `HOTSPOT: OFF | DNS blocks:${activeBlockedDomains.size}`;

    if (selfPolicy) {
      const allowed = selfPolicy.status === "approved" && !selfPolicy.blockedByTether;
      console.log(
        `[${new Date().toLocaleTimeString()}] WIN(${selfPolicy.adapter}): ${selfPolicy.ip} -> ${
          allowed ? `${selfPolicy.speedMbps} Mbps` : `BLOCKED (${selfPolicy.status})`
        } [${selfPolicy.usedMb.toFixed(1)}/${selfPolicy.quotaMb} MB] | ${hsSummary}`
      );
    } else {
      console.log(
        `[${new Date().toLocaleTimeString()}] WIN(${selfInfo.name || "?"}): ${selfInfo.ip || "?"} (${selfInfo.mac || "no MAC"}) | ${hsSummary}`
      );
    }
  } finally {
    isSyncing = false;
  }
}

let portalServer = null;
let httpRedirectServer = null;
let httpsRedirectServer = null;

function cleanup() {
  console.log("\n[Shutdown] Restoring Windows DNS, Firewall, and QoS rules...");
  try { if (portalServer) portalServer.close(); } catch {}
  try { if (httpRedirectServer) httpRedirectServer.close(); } catch {}
  try { if (httpsRedirectServer) httpsRedirectServer.close(); } catch {}
  dnsProxy.closeAll();
  restoreHostDnsFromBackup({ verbose: true });
  removeInboundHotspotRules();
  removeSelfBlockRule();
  removeSelfQosPolicy();
  process.exit(0);
}

process.on("SIGINT", cleanup);
process.on("SIGTERM", cleanup);

console.log(`=== StudyShield Real-Time Windows Gateway Agent (${isDnsOnlyMode ? "DNS-ONLY" : "FULL HOTSPOT + NAC"}) ===`);
restoreHostDnsFromBackup({ verbose: true });
const initSnap = readWindowsSnapshot();
if (!initSnap.isAdmin) {
  console.error("ERROR: Must run PowerShell as Administrator so Windows Firewall, DNS, and port 80/443 rules can be enforced.");
  console.error("Right-click Windows PowerShell -> Run as administrator, then run again.");
  process.exit(1);
}
if (!initSnap.fwEnabled) {
  console.warn("WARNING: Windows Defender Firewall is currently OFF. Turn it ON for MAC NAC blocking to take effect.");
}
removeSelfBlockRule();
applyInboundHotspotRules();

hotspotActiveNow = initSnap.hotspotActive;
currentUpstreamIp = initSnap.adapter.ip;
console.log(`Detected Adapter : ${initSnap.adapter.name || "unknown"} | IP: ${initSnap.adapter.ip || "none"} | MAC: ${initSnap.adapter.mac || "unknown"}`);

// Bind DNS proxy on 127.0.0.1:53 and <upstreamLanIp>:53 BEFORE updating upstream DNS
dnsProxy.bindExtraSocket("127.0.0.1", 53);
if (initSnap.adapter.ip) {
  dnsProxy.bindExtraSocket(initSnap.adapter.ip, 53);
  configureUpstreamDnsProxy(initSnap.adapter.name, initSnap.adapter.ip, initSnap.adapter.dns);
}
if (initSnap.hotspotActive) {
  dnsProxy.bindExtraSocket(HOTSPOT_GATEWAY_IP, 53, { quiet: true });
  console.log("");
  console.log(">>> IMPORTANT: Mobile Hotspot was already ON before starting StudyShield!");
  console.log(`>>> Toggle Windows Mobile Hotspot OFF and back ON once so phones route DNS -> ${initSnap.adapter.ip}:53 automatically.`);
  console.log("");
} else {
  console.log(">>> Now turn ON Windows Mobile Hotspot — connected phones will automatically get the StudyShield popup & blocking with ZERO DNS setup on the phone!");
}

portalServer = startLocalPortalServer();
httpRedirectServer = startHttpRedirectServer({ port: 80, bindHost: "0.0.0.0" });

if (enableHttpsRedirect && findOpenSslBinary()) {
  ensureWindowsSystemTrustCa();
  httpsRedirectServer = startHttpsRedirectServer({
    port: 443,
    bindHost: "0.0.0.0",
    portalUrl: PORTAL_URL,
    getGatewayIp: getSinkholeIp,
    isDnsOnlyMode,
    getClientMac: (ip) => liveHotspotIpToMac.get(ip) || null,
    isUnapprovedClient: isUnapprovedHotspotClient,
    counters
  });
} else if (enableHttpsRedirect) {
  console.log("[HTTPS Note] OpenSSL not found (install Git for Windows to enable :443 HTTPS redirects). HTTP :80 captive popup & DNS blocking remain active.");
}

setInterval(() => syncGateway().catch((err) => console.error("[Sync Error]", err.message)), POLL_INTERVAL_MS);
syncGateway().catch((err) => console.error("[Startup Sync Error]", err.message));
