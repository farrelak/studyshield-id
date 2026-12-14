#!/usr/bin/env node
import { execFile, execFileSync, execSync, spawn } from "node:child_process";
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
  expandWithCompanionDomains,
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
import { DOH_BLOCK_IPS } from "../mac/pf-firewall.mjs";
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
const DIVERT_SCRIPT_PATH = path.join(__dirname, "hotspot-divert.py");
const require = createRequire(import.meta.url);
const { handler: policyHandler } = require("../../netlify/functions/policy.js");

const POLL_INTERVAL_MS = 1000;
const HOTSPOT_GATEWAY_IP = "192.168.137.1";
const HOTSPOT_PREFIX = "192.168.137.";
const FW_RULE_PREFIX = "StudyShield_Block_Self_";
const FW_RULE_V4 = `${FW_RULE_PREFIX}V4`;
const FW_RULE_V6 = `${FW_RULE_PREFIX}V6`;
const FW_INBOUND_PREFIX = "StudyShield_Inbound_Hotspot_";
const QOS_POLICY_NAME = "StudyShield_Self_QoS";
const DNS_BACKUP_PATH = path.join(os.tmpdir(), "studyshield-win-dns-backup.json");
const DIVERT_STATE_PATH = path.join(os.tmpdir(), "studyshield-win-divert-state.json");
const WIN_HOSTS_PATH = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "drivers", "etc", "hosts");
const HOSTS_BEGIN_MARKER = "# BEGIN STUDYSHIELD-SELF";
const HOSTS_END_MARKER = "# END STUDYSHIELD-SELF";

loadEnvLocalFile();

const supabaseUrl = (process.env.SUPABASE_URL || DEFAULT_SUPABASE_URL).replace(/\/+$/, "");
const supabaseKey = (process.env.SUPABASE_SERVICE_KEY || "").trim();
const isCheckMode = process.argv.includes("--check");
const isTestCidr = process.argv.includes("--test-cidr");
const isTestHotspot = process.argv.includes("--test-hotspot");
const isDnsOnlyMode = process.argv.includes("--dns-only");
const isRestoreDnsMode = process.argv.includes("--restore-dns");
const enableSelfHostBlock = !process.argv.includes("--no-self");
// Default to ZERO-certificate mode for hotspot phones on Windows so phones never see untrusted cert warnings;
// loopback 127.0.0.1:443 is still enabled automatically for the Windows laptop's own browser when OpenSSL is present.
// Pass --https-redirect to opt into Campus CA HTTPS redirects for hotspot phones as well.
const enableHttpsRedirect = process.argv.includes("--https-redirect");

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

function pemCertToDer(pemText) {
  const b64 = String(pemText || "")
    .replace(/-----BEGIN CERTIFICATE-----/g, "")
    .replace(/-----END CERTIFICATE-----/g, "")
    .replace(/\s+/g, "");
  return Buffer.from(b64, "base64");
}

let cachedPythonPydivert = undefined;
function findPythonWithPydivert() {
  if (cachedPythonPydivert !== undefined) return cachedPythonPydivert;
  const candidates = process.platform === "win32"
    ? [["python", []], ["py", ["-3"]], ["python3", []]]
    : [["python3", []], ["python", []]];
  for (const [cmd, prefix] of candidates) {
    try {
      execFileSync(cmd, [...prefix, "-c", "import pydivert"], { stdio: "ignore", windowsHide: true });
      cachedPythonPydivert = { cmd, prefix };
      return cachedPythonPydivert;
    } catch {}
  }
  cachedPythonPydivert = null;
  return null;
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

function flushWinDnsAsync() {
  if (process.platform !== "win32") return;
  execFile("ipconfig", ["/flushdns"], { windowsHide: true }, () => {});
}

function buildWinHostsBlock(blockedDomains, allowedDomains) {
  const lines = [];
  for (const raw of [...blockedDomains].sort()) {
    const d = cleanHost(raw);
    if (!d) continue;
    if (matchesDomainSet(d, SAFETY_ALLOWED_SET) || matchesDomainSet(d, allowedDomains)) continue;
    const names = [d, `www.${d}`];
    if (d === "steampowered.com") names.push("store.steampowered.com");
    if (d === "tiktok.com") names.push("m.tiktok.com");
    if (d === "youtube.com") names.push("m.youtube.com");
    if (d === "facebook.com") names.push("m.facebook.com");
    if (d === "instagram.com") names.push("m.instagram.com");
    const uniqueNames = [...new Set(names)].join(" ");
    lines.push(`127.0.0.1 ${uniqueNames}`);
    lines.push(`::1 ${uniqueNames}`);
  }
  if (lines.length === 0) return "";
  return `${HOSTS_BEGIN_MARKER}\r\n${lines.join("\r\n")}\r\n${HOSTS_END_MARKER}\r\n`;
}

function stripWinHostsSection(content) {
  return String(content || "").replace(/# BEGIN STUDYSHIELD-SELF[\s\S]*?# END STUDYSHIELD-SELF\r?\n?/g, "");
}

function applyWinHostsBlock(hostsFilePath, blockText) {
  try {
    const current = fs.existsSync(hostsFilePath) ? fs.readFileSync(hostsFilePath, "utf8") : "";
    const cleaned = stripWinHostsSection(current);
    const sep = blockText && cleaned && !cleaned.endsWith("\n") ? "\r\n" : "";
    const next = cleaned + sep + (blockText || "");
    if (next === current) return false;
    fs.writeFileSync(hostsFilePath, next, "utf8");
    return true;
  } catch (err) {
    console.warn(`[Hosts Warning] Could not update ${hostsFilePath} (${err.message})`);
    return false;
  }
}

function removeWinHostsBlock(hostsFilePath) {
  try {
    if (!fs.existsSync(hostsFilePath)) return false;
    const current = fs.readFileSync(hostsFilePath, "utf8");
    const next = stripWinHostsSection(current);
    if (next === current) return false;
    fs.writeFileSync(hostsFilePath, next, "utf8");
    return true;
  } catch (err) {
    console.warn(`[Hosts Warning] Could not restore ${hostsFilePath} (${err.message})`);
    return false;
  }
}

if (isRestoreDnsMode) {
  console.log("=== StudyShield Windows DNS & Firewall Recovery (--restore-dns) ===");
  const restored = restoreHostDnsFromBackup({ verbose: true });
  if (!restored) {
    console.log("No saved DNS backup found; resetting hosts, firewall & QoS rules.");
  }
  if (removeWinHostsBlock(WIN_HOSTS_PATH)) {
    console.log("[Hosts Restore] Removed StudyShield block entries from Windows hosts file.");
  }
  try { execSync("ipconfig /flushdns", { stdio: "ignore", windowsHide: true }); } catch {}
  removeInboundHotspotRules();
  removeSelfBlockRule();
  removeSelfQosPolicy();
  try { if (fs.existsSync(DIVERT_STATE_PATH)) fs.unlinkSync(DIVERT_STATE_PATH); } catch {}
  console.log("Recovery complete.");
  process.exit(0);
}

const SAFETY_ALLOWED_SET = new Set(SAFETY_ALLOWED_DOMAINS.map(cleanHost));
let activeBlockedDomains = expandWithCompanionDomains(DEFAULT_BLOCKED_DOMAINS);
let activeAllowedDomains = new Set(SAFETY_ALLOWED_SET);
let cachedNextDnsDenylist = [];
let cachedNextDnsAllowlist = [];
let lastNextDnsFetchAt = 0;
let lastPolicyRulesSig = "";
let hasLiveNextDns = false;
let liveApprovedHotspotIps = new Set();
let liveHotspotIpToMac = new Map();
let liveHotspotMacToIp = new Map();
const recentHotspotLeases = new Map();
let cachedAdapterMeta = { name: null, ip: null, mac: null, gateway: null, dns: [] };
let cachedAdapterBytes = null;
let lastBgStatsRefreshAt = 0;
let bgStatsInFlight = false;
let lastConsoleSummary = "";
let lastConsoleLogAt = 0;
let hotspotActiveNow = false;
let currentUpstreamIp = null;
let configuredDnsAdapter = null;
let configuredDnsIp = null;
let usingWinDivert = false;
let divertProc = null;
let lastDivertStateJson = "";
let port80Listening = false;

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

function buildCaptivePortalTarget(clientMac) {
  const macParam = clientMac ? `&mac=${encodeURIComponent(clientMac)}` : "";
  // Prefer standard port 80 so iOS/Android Captive Portal WebViews never reject non-standard ports
  const base = port80Listening ? `http://${HOTSPOT_GATEWAY_IP}/portal` : `http://${HOTSPOT_GATEWAY_IP}:8787/portal`;
  return `${base}?tab=mac&captive=1${macParam}`;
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

function readCachedHttpSnapshot() {
  return {
    adapter: cachedAdapterMeta,
    ipToMac: liveHotspotIpToMac,
    macToIp: liveHotspotMacToIp
  };
}

function createStudyShieldHttpServer({
  port,
  bindHost = "0.0.0.0",
  isPort80 = false,
  quiet = false,
  readSnapshot = readCachedHttpSnapshot,
  getClientIpOverride = null
}) {
  const server = http.createServer(async (req, res) => {
    try {
      const rawHost = String(req.headers.host || "").split(":")[0].toLowerCase().trim();
      const rawIp = (getClientIpOverride ? getClientIpOverride(req) : req.socket.remoteAddress || "").replace(/^::ffff:/, "");
      const reqUrlPath = String(req.url || "/");
      const isLocalHost =
        !rawHost ||
        rawHost === HOTSPOT_GATEWAY_IP ||
        rawHost === currentUpstreamIp ||
        rawHost === "localhost" ||
        rawHost === "127.0.0.1";

      if (!isLocalHost) {
        const clientMac = liveHotspotIpToMac.get(rawIp) || null;

        if (CAPTIVE_PROBE_HOSTS.has(rawHost)) {
          if (isUnapprovedHotspotClient(rawIp)) {
            const target = buildCaptivePortalTarget(clientMac);
            counters.captiveRedirects += 1;
            console.log(`[Captive Popup] ${rawIp} (${clientMac || "no-mac"}) http://${rawHost}${reqUrlPath} -> ${target}`);
            sendRedirectResponse(res, target);
            return;
          }
          sendCaptiveSuccessResponse(res, rawHost, reqUrlPath);
          return;
        }

        if (isUnapprovedHotspotClient(rawIp)) {
          const target = buildCaptivePortalTarget(clientMac);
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
        return;
      }

      const reqUrl = new URL(reqUrlPath, `http://${req.headers.host || `localhost:${port}`}`);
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
        const snap = readSnapshot();
        const isLocal = rawIp === "127.0.0.1" || rawIp === "::1" || rawIp === snap.adapter.ip;
        const detectedMac = isLocal
          ? snap.adapter.mac || "Unable to read adapter MAC"
          : snap.ipToMac.get(rawIp) || liveHotspotIpToMac.get(rawIp) || "Not found in Neighbor cache (turn off Private Wi-Fi Address)";
        const displayIp = isLocal ? snap.adapter.ip || rawIp : rawIp;
        const hasCa = Boolean(findOpenSslBinary()) && enableHttpsRedirect;
        const caBlock = hasCa
          ? `<div style="margin-top:16px;padding-top:14px;border-top:1px solid #e5e7eb;font-size:13px;line-height:1.45;">
  <strong>Optional HTTPS Redirect Certificate (1-time setup):</strong><br/>
  <a href="/ca.crt" style="background:#047857;margin-top:8px;">iPhone / macOS / Windows (/ca.crt)</a>
  <a href="/ca.cer" style="background:#0369a1;margin-top:8px;">Android DER (/ca.cer)</a>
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
<a href="/portal" class="sec">Local Portal</a>
${caBlock}
</div></body></html>`);
        return;
      }

      if (req.method === "GET" && (pathname === "/ca.crt" || pathname === "/studyshield-ca.crt" || pathname === "/ca.cer")) {
        if (!findOpenSslBinary()) {
          res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Campus CA unavailable: install Git for Windows (includes OpenSSL).");
          return;
        }
        ensureCampusCa();
        const certPem = fs.readFileSync(CA_CERT_PATH, "utf8");
        if (pathname === "/ca.cer") {
          res.writeHead(200, {
            "Content-Type": "application/pkix-cert",
            "Cache-Control": "no-store, no-cache, must-revalidate"
          });
          res.end(pemCertToDer(certPem));
          return;
        }
        // Serve inline without Content-Disposition: attachment so iPhone Safari triggers Profile Installer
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
        if (isHotspotClientIp(rawIp) && !liveHotspotIpToMac.has(rawIp) && readSnapshot === readCachedHttpSnapshot) {
          await refreshFastHotspotArp(true).catch(() => {});
        }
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
    if (isPort80) port80Listening = false;
    console.warn(`[HTTP :${port} Warning] Could not bind ${bindHost}:${port} (${err.message})`);
    if (isPort80) {
      console.warn("  Check what process uses port 80 with: netstat -ano | findstr :80");
    }
  });

  server.listen(port, bindHost, () => {
    if (port === 0 || quiet) return;
    if (isPort80) {
      port80Listening = true;
      console.log(`Captive :80: http://${HOTSPOT_GATEWAY_IP}/portal (Native iOS/Android popup + blocked-site 302)`);
    } else {
      console.log(`MAC Helper : http://${HOTSPOT_GATEWAY_IP}:${port}/ (and http://localhost:${port}/)`);
      console.log(`Portal     : http://${HOTSPOT_GATEWAY_IP}:${port}/portal`);
      console.log(`Admin      : http://localhost:${port}/admin`);
    }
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
  port80Listening = true;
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

  // 2. Test Unified HTTP Server (captive popup on port 80, /portal, /ca.crt inline, /ca.cer DER, blocked site 302)
  const rawHttp = (port, reqPath, hostHeader, clientIp = "192.168.137.50") =>
    new Promise((resolve, reject) => {
      const req = http.request(
        { host: "127.0.0.1", port, path: reqPath, method: "GET", headers: { Host: hostHeader, "X-Test-Ip": clientIp } },
        (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () =>
            resolve({
              status: res.statusCode,
              headers: res.headers,
              location: res.headers.location || "",
              buf: Buffer.concat(chunks),
              body: Buffer.concat(chunks).toString("utf8")
            })
          );
        }
      );
      req.on("error", reject);
      req.end();
    });

  const httpSrv = createStudyShieldHttpServer({
    port: 0,
    bindHost: "127.0.0.1",
    isPort80: true,
    readSnapshot: () => ({ adapter: { name: "Wi-Fi", ip: "192.168.1.7", mac: "B0:6B:11:53:56:BD", gateway: "192.168.1.1" }, ipToMac: liveHotspotIpToMac }),
    getClientIpOverride: (req) => String(req.headers["x-test-ip"] || "192.168.137.50")
  });
  await new Promise((resolve) => httpSrv.once("listening", resolve));
  const httpPort = httpSrv.address().port;
  try {
    // Unapproved phone -> native captive portal popup 302 pointing to standard port 80
    const iosUnapproved = await rawHttp(httpPort, "/hotspot-detect.html", "captive.apple.com", "192.168.137.50");
    assert.equal(iosUnapproved.status, 302);
    assert.equal(iosUnapproved.location, "http://192.168.137.1/portal?tab=mac&captive=1&mac=04%3A5E%3A0A%3A01%3A03%3A68");

    const androidUnapproved = await rawHttp(httpPort, "/generate_204", "connectivitycheck.gstatic.com", "192.168.137.50");
    assert.equal(androidUnapproved.status, 302);
    assert.equal(androidUnapproved.location, "http://192.168.137.1/portal?tab=mac&captive=1&mac=04%3A5E%3A0A%3A01%3A03%3A68");

    // Portal page directly served on port 80
    const portalRes = await rawHttp(httpPort, "/portal", "192.168.137.1", "192.168.137.50");
    assert.equal(portalRes.status, 200);
    assert.ok(portalRes.body.includes("StudyShield NAC"));

    // Approved phone -> OS captive check succeeds, blocked domain -> StudyShield portal 302
    liveApprovedHotspotIps.add("192.168.137.50");
    const iosApproved = await rawHttp(httpPort, "/hotspot-detect.html", "captive.apple.com", "192.168.137.50");
    assert.equal(iosApproved.status, 200);
    assert.ok(iosApproved.body.includes("Success"));

    const androidApproved = await rawHttp(httpPort, "/generate_204", "connectivitycheck.gstatic.com", "192.168.137.50");
    assert.equal(androidApproved.status, 204);

    const blockedRes = await rawHttp(httpPort, "/", "www.tiktok.com", "192.168.137.50");
    assert.equal(blockedRes.status, 302);
    assert.equal(blockedRes.location, `${PORTAL_URL}/?domain=tiktok.com`);

    if (findOpenSslBinary()) {
      const caRes = await rawHttp(httpPort, "/ca.crt", "127.0.0.1");
      assert.equal(caRes.status, 200);
      assert.ok(caRes.body.includes("-----BEGIN CERTIFICATE-----"));
      assert.equal(caRes.headers["content-disposition"], undefined, "/ca.crt must be inline for iOS Safari");

      const cerRes = await rawHttp(httpPort, "/ca.cer", "127.0.0.1");
      assert.equal(cerRes.status, 200);
      assert.equal(cerRes.buf[0], 0x30, "/ca.cer must be valid DER ASN.1 SEQUENCE");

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
    await new Promise((resolve) => httpSrv.close(resolve));
  }

  // 3. Test Windows hosts self-block apply & clean restore
  const tmpHosts = path.join(os.tmpdir(), `studyshield-test-win-hosts-${process.pid}`);
  const origHosts = "127.0.0.1 localhost\r\n::1 localhost\r\n";
  fs.writeFileSync(tmpHosts, origHosts, "utf8");
  try {
    const testBlock = buildWinHostsBlock(
      new Set(["netflix.com", "tiktok.com", "studyshield-id.netlify.app"]),
      new Set(["tiktok.com"])
    );
    assert.equal(applyWinHostsBlock(tmpHosts, testBlock), true);
    const updatedHosts = fs.readFileSync(tmpHosts, "utf8");
    assert.ok(updatedHosts.startsWith(origHosts), "Original Windows hosts lines not preserved");
    assert.ok(updatedHosts.includes("127.0.0.1 netflix.com www.netflix.com"), "Missing IPv4 netflix.com hosts line");
    assert.ok(updatedHosts.includes("::1 netflix.com www.netflix.com"), "Missing IPv6 netflix.com hosts line");
    assert.ok(!updatedHosts.includes("tiktok.com"), "Allowed exception leaked into Windows hosts block");
    assert.ok(!updatedHosts.includes("studyshield-id.netlify.app"), "Portal domain leaked into Windows hosts block");
    assert.equal(removeWinHostsBlock(tmpHosts), true);
    assert.equal(fs.readFileSync(tmpHosts, "utf8"), origHosts, "removeWinHostsBlock did not restore original content");
  } finally {
    try { if (fs.existsSync(tmpHosts)) fs.unlinkSync(tmpHosts); } catch {}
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
  const pyInfo = findPythonWithPydivert();
  console.log("=== StudyShield Windows Gateway Diagnostic (--check) ===");
  console.log(`Admin      : ${snap.isAdmin ? "YES" : "NO (Right-click PowerShell -> Run as administrator)"}`);
  console.log(`Firewall   : ${snap.fwEnabled ? "ENABLED" : "DISABLED (Turn ON Windows Defender Firewall for NAC blocking)"}`);
  console.log(`Adapter    : ${snap.adapter.name || "not detected"}`);
  console.log(`Local IP   : ${snap.adapter.ip || "none"} (GW: ${snap.adapter.gateway || "none"})`);
  console.log(`MAC Addr   : ${snap.adapter.mac || "none"}`);
  console.log(`Hotspot    : ${snap.hotspotActive ? `ACTIVE (${HOTSPOT_GATEWAY_IP}, ${snap.macToIp.size} ARP clients)` : "OFF (turn ON Windows Mobile Hotspot)"}`);
  console.log(`WinDivert  : ${pyInfo ? `READY (${pyInfo.cmd} + pydivert — kernel captive popup & DNS active)` : "NOT INSTALLED (run: pip install pydivert for guaranteed phone popup!)"}`);
  console.log(`OpenSSL    : ${findOpenSslBinary() || "not found (optional — only needed with --https-redirect)"}`);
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
    console.log(`[Fallback DNS] Routed "${adapterName}" DNS -> ${lanIp}:53`);
    return true;
  } catch (err) {
    console.warn(`[Fallback DNS Warning] Could not set DNS on "${adapterName}" (${err.message})`);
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

function readOsInterfacesFast() {
  const nets = os.networkInterfaces() || {};
  let hotspotActive = false;
  let matchedIp = cachedAdapterMeta.ip;
  let matchedMac = cachedAdapterMeta.mac;

  for (const [ifName, entries] of Object.entries(nets)) {
    if (!Array.isArray(entries)) continue;
    for (const e of entries) {
      if (!e || e.family !== "IPv4" && e.family !== 4) continue;
      if (e.address === HOTSPOT_GATEWAY_IP) {
        hotspotActive = true;
      } else if (cachedAdapterMeta.name && ifName === cachedAdapterMeta.name && !e.internal) {
        matchedIp = e.address || matchedIp;
        const norm = normalizeMac(e.mac);
        if (norm && norm !== "00:00:00:00:00:00") matchedMac = norm;
      }
    }
  }
  cachedAdapterMeta = { ...cachedAdapterMeta, ip: matchedIp, mac: matchedMac };
  return { hotspotActive, adapter: cachedAdapterMeta };
}

function refreshFastHotspotArp(hotspotActive) {
  return new Promise((resolve) => {
    if (!hotspotActive) {
      recentHotspotLeases.clear();
      liveHotspotIpToMac = new Map();
      liveHotspotMacToIp = new Map();
      resolve({ macToIp: liveHotspotMacToIp, ipToMac: liveHotspotIpToMac });
      return;
    }
    execFile("arp", ["-a"], { encoding: "utf8", timeout: 1500, windowsHide: true }, (err, stdout) => {
      const now = Date.now();
      if (!err && stdout) {
        for (const line of stdout.split(/\r?\n/)) {
          const m = line.match(/^\s*(192\.168\.137\.\d{1,3})\s+([0-9a-f]{2}(?:[:-][0-9a-f]{2}){5})\b/i);
          if (!m) continue;
          const ip = m[1];
          if (ip === HOTSPOT_GATEWAY_IP || ip.endsWith(".255")) continue;
          const mac = normalizeMac(m[2]);
          if (!mac || mac === "FF:FF:FF:FF:FF:FF" || mac === "00:00:00:00:00:00") continue;
          recentHotspotLeases.set(ip, { mac, seenAt: now });
        }
      }
      const macToIp = new Map();
      const ipToMac = new Map();
      for (const [ip, entry] of recentHotspotLeases.entries()) {
        if (now - entry.seenAt > 120000) {
          recentHotspotLeases.delete(ip);
          continue;
        }
        ipToMac.set(ip, entry.mac);
        macToIp.set(entry.mac, ip);
      }
      liveHotspotIpToMac = ipToMac;
      liveHotspotMacToIp = macToIp;
      resolve({ macToIp, ipToMac });
    });
  });
}

function triggerBackgroundStatsRefresh() {
  const now = Date.now();
  if (bgStatsInFlight || now - lastBgStatsRefreshAt < 10000) return;
  bgStatsInFlight = true;
  lastBgStatsRefreshAt = now;
  const psScript = [
    "$ProgressPreference = 'SilentlyContinue'",
    "$routes = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue",
    "$best = $null; $bestScore = [int]::MaxValue",
    "foreach ($r in $routes) {",
    "  $a = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1",
    "  if (-not $a) { continue }",
    "  $score = [int]$r.RouteMetric + [int]$r.InterfaceMetric",
    "  if ($score -lt $bestScore) { $bestScore = $score; $best = @{ r = $r; a = $a } }",
    "}",
    "if ($best) {",
    "  $ip = Get-NetIPAddress -InterfaceIndex $best.a.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1",
    "  $stats = Get-NetAdapterStatistics -Name $best.a.Name -ErrorAction SilentlyContinue",
    "  $bytes = if ($stats) { [double]$stats.ReceivedBytes + [double]$stats.SentBytes } else { $null }",
    "  [PSCustomObject]@{ name = $best.a.Name; mac = $best.a.MacAddress; ip = $ip.IPAddress; gw = $best.r.NextHop; bytes = $bytes } | ConvertTo-Json -Compress",
    "}"
  ].join("; ");
  execFile(
    "powershell",
    ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", psScript],
    { encoding: "utf8", timeout: 8000, windowsHide: true },
    (err, stdout) => {
      bgStatsInFlight = false;
      if (err || !stdout) return;
      try {
        const d = JSON.parse(stdout.trim());
        if (d && d.name) {
          cachedAdapterMeta = {
            ...cachedAdapterMeta,
            name: d.name,
            ip: d.ip || cachedAdapterMeta.ip,
            mac: d.mac ? normalizeMac(d.mac) : cachedAdapterMeta.mac,
            gateway: d.gw || cachedAdapterMeta.gateway
          };
        }
        if (typeof d.bytes === "number" && Number.isFinite(d.bytes)) {
          cachedAdapterBytes = d.bytes;
        }
      } catch {}
    }
  );
}

function writeDivertState(wgList) {
  const payload = JSON.stringify({
    hotspotGatewayIp: HOTSPOT_GATEWAY_IP,
    portalUrl: PORTAL_URL,
    port80Listening,
    dnsOnly: isDnsOnlyMode,
    approvedIps: [...liveApprovedHotspotIps].sort(),
    ipToMac: Object.fromEntries(liveHotspotIpToMac),
    blockedDomains: [...activeBlockedDomains].sort(),
    allowedDomains: [...activeAllowedDomains].sort(),
    walledGardenIps: [...new Set([HOTSPOT_GATEWAY_IP, ...(wgList || [])])].sort(),
    dohBlockIps: DOH_BLOCK_IPS
  });
  if (payload === lastDivertStateJson) return;
  const tmpPath = `${DIVERT_STATE_PATH}.tmp`;
  fs.writeFileSync(tmpPath, payload, "utf8");
  try {
    fs.renameSync(tmpPath, DIVERT_STATE_PATH);
  } catch {
    fs.writeFileSync(DIVERT_STATE_PATH, payload, "utf8");
    try { fs.unlinkSync(tmpPath); } catch {}
  }
  lastDivertStateJson = payload;
}

function startWinDivertHelper(pyInfo) {
  if (!pyInfo || !fs.existsSync(DIVERT_SCRIPT_PATH)) return false;
  try {
    writeDivertState([...walledGarden.cached]);
    divertProc = spawn(pyInfo.cmd, [...pyInfo.prefix, "-u", DIVERT_SCRIPT_PATH, DIVERT_STATE_PATH], {
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true
    });
    divertProc.stdout.on("data", (d) => process.stdout.write(d));
    divertProc.stderr.on("data", (d) => process.stderr.write(d));
    divertProc.on("exit", (code) => {
      if (code !== 0 && code !== null) {
        console.warn(`[WinDivert Warning] Helper exited with code ${code}`);
      }
      divertProc = null;
    });
    usingWinDivert = true;
    return true;
  } catch (err) {
    console.warn(`[WinDivert Warning] Could not launch helper (${err.message})`);
    return false;
  }
}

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

  const rulesSig = JSON.stringify({
    r: policyRules.map((r) => [r.rule_key, Boolean(r.is_blocked), r.domains]),
    u: approvedUnblockRows
      .filter((r) => !r.expires_at || new Date(r.expires_at).getTime() > now)
      .map((r) => cleanHost(r.domain))
      .sort()
  });
  if (lastPolicyRulesSig && rulesSig !== lastPolicyRulesSig) {
    lastNextDnsFetchAt = 0;
  }
  lastPolicyRulesSig = rulesSig;

  if (now - lastNextDnsFetchAt >= 15000) {
    try {
      let ndJson = null;
      if (process.env.NEXTDNS_API_KEY) {
        process.env.NEXTDNS_PROFILE_ID = process.env.NEXTDNS_PROFILE_ID || DEFAULT_NEXTDNS_PROFILE_ID;
        const res = await policyHandler({ httpMethod: "GET", headers: {} });
        ndJson = JSON.parse(res.body || "{}");
      } else {
        const res = await fetch(`${PORTAL_URL}/.netlify/functions/policy?t=${now}`, { signal: AbortSignal.timeout(3000) });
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

  const ruleBlockedRaw = new Set();
  const rawBlocked = new Set();
  for (const d of cachedNextDnsDenylist) rawBlocked.add(d);
  for (const rule of policyRules) {
    if (rule.is_blocked && Array.isArray(rule.domains)) {
      for (const d of rule.domains) {
        const cleaned = cleanHost(d);
        if (!cleaned) continue;
        ruleBlockedRaw.add(cleaned);
        if (!(hasLiveNextDns && rule.rule_key === "custom_nextdns")) {
          rawBlocked.add(cleaned);
        }
      }
    }
  }
  if (!hasLiveNextDns && !hasLivePolicyRules && rawBlocked.size === 0) {
    for (const d of DEFAULT_BLOCKED_DOMAINS) rawBlocked.add(cleanHost(d));
  }

  const ruleBlockedExpanded = expandWithCompanionDomains(ruleBlockedRaw);
  const blocked = expandWithCompanionDomains(rawBlocked);

  const liveUnblockRaw = new Set();
  for (const row of approvedUnblockRows) {
    if (!row.expires_at || new Date(row.expires_at).getTime() > now) {
      const cleaned = cleanHost(row.domain);
      if (cleaned) liveUnblockRaw.add(cleaned);
    }
  }
  const liveUnblockExpanded = expandWithCompanionDomains(liveUnblockRaw);

  const allowed = new Set(SAFETY_ALLOWED_SET);
  for (const d of liveUnblockExpanded) allowed.add(d);
  // Never let a cached NextDNS allowlist override an enforced Supabase policy_rules block
  // once an unblock ticket has been revoked or expired!
  for (const d of cachedNextDnsAllowlist) {
    const cleaned = cleanHost(d);
    if (!cleaned) continue;
    if (matchesDomainSet(cleaned, ruleBlockedExpanded) && !matchesDomainSet(cleaned, liveUnblockExpanded)) {
      continue;
    }
    allowed.add(cleaned);
  }

  activeBlockedDomains = blocked;
  activeAllowedDomains = allowed;
}

async function syncDnsCacheIfUnblocksChanged(unblocksPromise) {
  try {
    const reqRes = await unblocksPromise;
    if (!reqRes || !reqRes.ok) return { rows: [], flushed: false };
    const rows = await reqRes.json();
    if (!Array.isArray(rows)) return { rows: [], flushed: false };
    const now = Date.now();
    const activeDomains = rows
      .filter((r) => !r.expires_at || new Date(r.expires_at).getTime() > now)
      .map((r) => String(r.domain || "").toLowerCase().trim())
      .filter(Boolean)
      .sort();
    const key = [...new Set(activeDomains)].join(",");
    let flushed = false;
    if (lastApprovedDomainsKey !== null && key !== lastApprovedDomainsKey) {
      flushWinDnsAsync();
      flushed = true;
      console.log(`[DNS Flush] Active unblocks changed -> flushed Windows DNS cache (${key || "none"})`);
    }
    lastApprovedDomainsKey = key;
    return { rows, flushed };
  } catch {
    return { rows: [], flushed: false };
  }
}

async function syncGateway() {
  if (isSyncing) return;
  isSyncing = true;
  try {
    const fastIf = readOsInterfacesFast();
    hotspotActiveNow = fastIf.hotspotActive;
    const selfInfo = fastIf.adapter;
    const { macToIp } = await refreshFastHotspotArp(hotspotActiveNow);
    triggerBackgroundStatsRefresh();
    const currentBytes = cachedAdapterBytes;

    if (!usingWinDivert) {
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
    } else if (selfInfo.ip) {
      currentUpstreamIp = selfInfo.ip;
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
    const { rows: approvedUnblockRows, flushed } = await syncDnsCacheIfUnblocksChanged(unblocksPromise);
    await syncPolicyDomains(approvedUnblockRows, rulesPromise);
    if (enableSelfHostBlock) {
      const hostsText = buildWinHostsBlock(activeBlockedDomains, activeAllowedDomains);
      const hostsChanged = applyWinHostsBlock(WIN_HOSTS_PATH, hostsText);
      if (hostsChanged && !flushed) flushWinDnsAsync();
    }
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
        const ownedByThisWin = isHotspotClientIp(dev.last_ip) || (selfInfo.ip && dev.last_ip === selfInfo.ip);
        const staleAcrossAllGateways = !dev.last_seen || Date.now() - new Date(dev.last_seen).getTime() > 30000;
        if (ownedByThisWin || staleAcrossAllGateways) {
          patch.last_ip = null;
          needsPatch = true;
        }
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

    const wgList = await walledGarden.resolveIps(selfInfo.gateway);
    if (usingWinDivert) {
      writeDivertState(wgList);
    }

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

    const modeTag = usingWinDivert ? "WinDivert" : "DNS-Fallback";
    const selfTag = enableSelfHostBlock ? " + WIN-BROWSER" : "";
    const hsSummary = hotspotActiveNow
      ? `HOTSPOT(${modeTag}${selfTag}): ${macToIp.size} clients (${liveApprovedHotspotIps.size} approved) | blocks:${activeBlockedDomains.size} popups:${counters.captiveRedirects}`
      : `HOTSPOT: OFF (${modeTag}${selfTag}) | blocks:${activeBlockedDomains.size}`;

    let summaryLine;
    if (selfPolicy) {
      const allowed = selfPolicy.status === "approved" && !selfPolicy.blockedByTether;
      summaryLine = `WIN(${selfPolicy.adapter}): ${selfPolicy.ip} -> ${
        allowed ? `${selfPolicy.speedMbps} Mbps` : `BLOCKED (${selfPolicy.status})`
      } [${selfPolicy.usedMb.toFixed(1)}/${selfPolicy.quotaMb} MB] | ${hsSummary}`;
    } else {
      summaryLine = `WIN(${selfInfo.name || "?"}): ${selfInfo.ip || "?"} (${selfInfo.mac || "no MAC"}) | ${hsSummary}`;
    }
    const nowLogMs = Date.now();
    if (summaryLine !== lastConsoleSummary || nowLogMs - lastConsoleLogAt >= 3000) {
      lastConsoleSummary = summaryLine;
      lastConsoleLogAt = nowLogMs;
      console.log(`[${new Date().toLocaleTimeString()}] ${summaryLine}`);
    }
  } finally {
    isSyncing = false;
  }
}

let portalServer = null;
let httpRedirectServer = null;
let httpRedirectV6Server = null;
let httpsRedirectServer = null;
let selfHttpsRedirectV6Server = null;

function cleanup() {
  console.log("\n[Shutdown] Stopping WinDivert and restoring Windows hosts/Firewall/DNS/QoS rules...");
  try { if (divertProc) divertProc.kill("SIGTERM"); } catch {}
  try { if (portalServer) portalServer.close(); } catch {}
  try { if (httpRedirectServer) httpRedirectServer.close(); } catch {}
  try { if (httpRedirectV6Server) httpRedirectV6Server.close(); } catch {}
  try { if (httpsRedirectServer) httpsRedirectServer.close(); } catch {}
  try { if (selfHttpsRedirectV6Server) selfHttpsRedirectV6Server.close(); } catch {}
  dnsProxy.closeAll();
  if (removeWinHostsBlock(WIN_HOSTS_PATH)) {
    try { execSync("ipconfig /flushdns", { stdio: "ignore", windowsHide: true }); } catch {}
    console.log("[Shutdown] Restored Windows hosts file.");
  }
  restoreHostDnsFromBackup({ verbose: true });
  removeInboundHotspotRules();
  removeSelfBlockRule();
  removeSelfQosPolicy();
  try { if (fs.existsSync(DIVERT_STATE_PATH)) fs.unlinkSync(DIVERT_STATE_PATH); } catch {}
  process.exit(0);
}

process.on("SIGINT", cleanup);
process.on("SIGTERM", cleanup);

console.log(`=== StudyShield Unified Windows Gateway (${isDnsOnlyMode ? "DNS-ONLY" : "FULL HOTSPOT + NAC"}${enableSelfHostBlock ? " + WINDOWS BROWSER" : ""}) ===`);
restoreHostDnsFromBackup({ verbose: true });
const initSnap = readWindowsSnapshot();
if (!initSnap.isAdmin) {
  console.error("ERROR: Must run PowerShell as Administrator so Windows Firewall, WinDivert, and port 80 rules can be enforced.");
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
cachedAdapterMeta = { ...initSnap.adapter };
cachedAdapterBytes = initSnap.bytes;
liveHotspotIpToMac = initSnap.ipToMac;
liveHotspotMacToIp = initSnap.macToIp;
for (const [ip, mac] of initSnap.ipToMac.entries()) {
  recentHotspotLeases.set(ip, { mac, seenAt: Date.now() });
}
console.log(`Detected Adapter : ${initSnap.adapter.name || "unknown"} | IP: ${initSnap.adapter.ip || "none"} | MAC: ${initSnap.adapter.mac || "unknown"}`);

const pyInfo = findPythonWithPydivert();
if (pyInfo && startWinDivertHelper(pyInfo)) {
  console.log(">>> WinDivert KERNEL MODE ACTIVE: Hotspot phones automatically pop up StudyShield & block sites with ZERO phone DNS and ZERO certificate!");
} else {
  console.warn("");
  console.warn(">>> WARNING: Python + pydivert not detected — running in limited DNS fallback mode.");
  console.warn(">>> For GUARANTEED phone captive portal popups on Windows Mobile Hotspot, install Python 3 (x64) and run:");
  console.warn(">>>   pip install pydivert");
  console.warn("");
  dnsProxy.bindExtraSocket("127.0.0.1", 53);
  if (initSnap.adapter.ip) {
    dnsProxy.bindExtraSocket(initSnap.adapter.ip, 53);
    configureUpstreamDnsProxy(initSnap.adapter.name, initSnap.adapter.ip, initSnap.adapter.dns);
  }
  if (initSnap.hotspotActive) {
    dnsProxy.bindExtraSocket(HOTSPOT_GATEWAY_IP, 53, { quiet: true });
    console.warn(">>> Toggle Windows Mobile Hotspot OFF -> ON once so Windows ICS reloads DNS.");
  }
}

httpRedirectServer = createStudyShieldHttpServer({ port: 80, bindHost: "0.0.0.0", isPort80: true });
if (enableSelfHostBlock) {
  httpRedirectV6Server = createStudyShieldHttpServer({ port: 80, bindHost: "::1", isPort80: false, quiet: true });
}
portalServer = createStudyShieldHttpServer({ port: 8787, bindHost: "0.0.0.0", isPort80: false });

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
  if (enableSelfHostBlock) {
    selfHttpsRedirectV6Server = startHttpsRedirectServer({
      port: 443,
      bindHost: "::1",
      alwaysRedirectToPortal: true,
      portalUrl: PORTAL_URL,
      getGatewayIp: () => "127.0.0.1",
      isDnsOnlyMode: true,
      counters
    });
  }
} else if (enableSelfHostBlock && findOpenSslBinary()) {
  // Trust Campus CA locally for Windows laptop's own browser (127.0.0.1 & ::1 ONLY)
  // while keeping hotspot phones on 192.168.137.1 in zero-certificate mode!
  ensureWindowsSystemTrustCa();
  httpsRedirectServer = startHttpsRedirectServer({
    port: 443,
    bindHost: "127.0.0.1",
    alwaysRedirectToPortal: true,
    portalUrl: PORTAL_URL,
    getGatewayIp: () => "127.0.0.1",
    isDnsOnlyMode: true,
    counters
  });
  selfHttpsRedirectV6Server = startHttpsRedirectServer({
    port: 443,
    bindHost: "::1",
    alwaysRedirectToPortal: true,
    portalUrl: PORTAL_URL,
    getGatewayIp: () => "127.0.0.1",
    isDnsOnlyMode: true,
    counters
  });
  console.log("HTTPS Mode : Windows browser auto-redirect (127.0.0.1:443) + Hotspot phones zero-cert mode");
} else {
  console.log("HTTPS Mode : Zero-certificate mode (clean block for blocked https:// sites; install Git for Windows for automatic Windows browser https:// redirects)");
}

setInterval(() => syncGateway().catch((err) => console.error("[Sync Error]", err.message)), POLL_INTERVAL_MS);
syncGateway().catch((err) => console.error("[Startup Sync Error]", err.message));
