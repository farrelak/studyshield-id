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

import { applyHostsBlock, buildHostsBlock, removeHostsBlock } from "../hosts.mjs";
import {
  CAPTIVE_PROBE_HOSTS,
  DOH_BLOCK_IPS,
  cleanHost,
  computePolicySets,
  createPolicySyncController,
  getCanonicalServiceDomain
} from "../policy.mjs";
import {
  DEFAULT_NEXTDNS_PROFILE_ID,
  DEFAULT_SUPABASE_URL,
  ENV_LOCAL_PATH,
  NO_CACHE_HEADERS,
  PORTAL_URL,
  createWalledGardenResolver,
  handlePolicyProxy,
  isPlaceholderKey,
  loadEnvLocalFile,
  normalizeMac,
  pemCertToDer,
  proxyUnblockedHttp,
  sendCaptiveSuccessResponse,
  sendRedirectResponse,
  serveStaticWebFile
} from "../shared.mjs";
import {
  buildDnsSinkholeResponse,
  createDnsProxyController,
  encodeDnsQueryPacket,
  extractIpv4AnswersFromDns,
  parseDnsQuery
} from "../mac/dns-proxy.mjs";
import {
  CA_CERT_PATH,
  ensureCampusCa,
  ensureWindowsSystemTrustCa,
  findOpenSslBinary,
  getDomainSecureContext,
  startHttpsRedirectServer
} from "../mac/https-redirector.mjs";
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

function flushWinDnsSync() {
  if (process.platform !== "win32") return;
  try {
    execFileSync("ipconfig", ["/flushdns"], { stdio: "ignore", windowsHide: true, timeout: 3000 });
  } catch {}
}

if (isRestoreDnsMode) {
  console.log("=== StudyShield Windows DNS & Firewall Recovery (--restore-dns) ===");
  const restored = restoreHostDnsFromBackup({ verbose: true });
  if (!restored) {
    console.log("No saved DNS backup found; resetting hosts, firewall & QoS rules.");
  }
  if (removeHostsBlock(WIN_HOSTS_PATH, { warnOnError: true })) {
    console.log("[Hosts Restore] Removed StudyShield block entries from Windows hosts file.");
  }
  flushWinDnsSync();
  removeInboundHotspotRules();
  removeSelfBlockRule();
  removeSelfQosPolicy();
  try { if (fs.existsSync(DIVERT_STATE_PATH)) fs.unlinkSync(DIVERT_STATE_PATH); } catch {}
  console.log("Recovery complete.");
  process.exit(0);
}

const SB_HEADERS = {
  apikey: supabaseKey,
  Authorization: `Bearer ${supabaseKey}`,
  "Content-Type": "application/json"
};

const policySync = createPolicySyncController({
  supabaseUrl,
  sbHeaders: SB_HEADERS,
  policyHandler,
  portalUrl: PORTAL_URL,
  nextDnsProfileId: DEFAULT_NEXTDNS_PROFILE_ID
});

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
let isShuttingDown = false;
let dnsFallbackStarted = false;
let lastDivertStateJson = "";
let port80Listening = false;

const counters = {
  dnsQueriesTotal: 0,
  dnsSinkholeHits: 0,
  dnsUpstreamForwards: 0,
  captiveRedirects: 0,
  dnsHttpRedirects: 0,
  httpsRedirects: 0,
  httpsPassthroughs: 0
};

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
  getClientIpOverride = null,
  isDomainBlocked = policySync.isDomainBlocked,
  resolvePassthroughTarget = null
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

        // If the domain was unblocked while the browser still had a cached DNS entry pointing
        // to our loopback/gateway IP, forward the HTTP request cleanly instead of re-blocking!
        if (isDomainBlocked && !isDomainBlocked(rawHost)) {
          console.log(`[HTTP Passthrough] ${rawIp} http://${rawHost}${reqUrlPath} (unblocked)`);
          await proxyUnblockedHttp(req, res, rawHost, {
            excludedIps: [HOTSPOT_GATEWAY_IP, currentUpstreamIp],
            resolvePassthroughTarget
          });
          return;
        }

        const blockedDomain = getCanonicalServiceDomain(rawHost) || cleanHost(rawHost) || rawHost;
        const target = `${PORTAL_URL}/?domain=${encodeURIComponent(blockedDomain)}`;
        counters.dnsHttpRedirects += 1;
        console.log(`[HTTP Redirect] ${rawIp} http://${rawHost}${reqUrlPath} -> ${target}`);
        sendRedirectResponse(res, target);
        return;
      }

      const reqUrl = new URL(reqUrlPath, `http://${req.headers.host || `localhost:${port}`}`);
      const pathname = reqUrl.pathname;

      if (pathname === "/portal/" || pathname === "/admin/") {
        res.writeHead(302, { Location: pathname.slice(0, -1) + reqUrl.search, ...NO_CACHE_HEADERS });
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
      if (!res.headersSent) {
        res.writeHead(500, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ ok: false, error: err.message }));
      }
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
  isDomainBlocked: policySync.isDomainBlocked,
  isDomainAllowed: policySync.isDomainAllowed,
  shouldInterceptCaptiveProbe: () => hotspotActiveNow,
  counters
});

async function runHotspotSelfTest() {
  const { strict: assert } = await import("node:assert");
  hotspotActiveNow = true;
  port80Listening = true;
  liveHotspotIpToMac.set("192.168.137.50", "04:5E:0A:01:03:68");

  // 1. Test DNS sinkhole for captive probe, blocked domain, Netflix CDNs, unfiltered bypass on unblock, and DoH canary NXDOMAIN
  const mockPublicDns = createDnsProxyController({
    getGatewayIp: getSinkholeIp,
    isHotspotActive: () => hotspotActiveNow,
    isDomainBlocked: policySync.isDomainBlocked,
    isDomainAllowed: policySync.isDomainAllowed,
    shouldInterceptCaptiveProbe: () => hotspotActiveNow,
    forwardUpstream: async (queryBuf) => {
      // Simulate NextDNS returning 0.0.0.0 due to propagation lag or Parental Control!
      const p = parseDnsQuery(queryBuf);
      return buildDnsSinkholeResponse(queryBuf, p, "0.0.0.0", 300);
    },
    forwardPublicUnfiltered: async (queryBuf) => {
      const p = parseDnsQuery(queryBuf);
      return buildDnsSinkholeResponse(queryBuf, p, "3.230.129.93", 300);
    },
    counters
  });

  const udpSrv = dgram.createSocket("udp4");
  udpSrv.on("message", (msg, rinfo) => mockPublicDns.handleMessage(udpSrv, msg, rinfo));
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
    for (const host of ["captive.apple.com", "connectivitycheck.gstatic.com", "www.tiktok.com", "www.netflix.com", "assets.nflxext.com", "cdn-0.nflximg.com", "ipv4-c001.nflxvideo.net"]) {
      const rep = await queryDns(host, 1);
      const parsed = parseDnsQuery(rep);
      assert.deepEqual(extractIpv4AnswersFromDns(rep, parsed.questionEnd), [HOTSPOT_GATEWAY_IP], `Expected ${host} -> ${HOTSPOT_GATEWAY_IP}`);
    }
    const canaryRep = await queryDns("mask.icloud.com", 1);
    assert.equal(canaryRep.readUInt16BE(2) & 0x000f, 3, "Expected NXDOMAIN for mask.icloud.com");

    // Netflix unblock -> MUST bypass NextDNS 0.0.0.0 lag and return real IP (3.230.129.93, TTL clamped to 5s)
    await policySync.allowDomainTemporarily("netflix.com", async () => {
      for (const host of ["netflix.com", "www.netflix.com", "assets.nflxext.com", "codex.nflxext.com", "cdn-0.nflximg.com", "ipv4-c001.nflxvideo.net", "occ-0.nflxso.net"]) {
        const rep = await queryDns(host, 1);
        const parsed = parseDnsQuery(rep);
        assert.deepEqual(extractIpv4AnswersFromDns(rep, parsed.questionEnd), ["3.230.129.93"], `Unblocked ${host} must bypass NextDNS 0.0.0.0`);
        assert.equal(rep.readUInt32BE(parsed.questionEnd + 6), 5, `Unblocked ${host} TTL must be clamped to 5s`);
      }
    });

    // After re-block -> Netflix & CDNs must sinkhole again immediately
    const reblockedRep = await queryDns("www.netflix.com", 1);
    assert.deepEqual(extractIpv4AnswersFromDns(reblockedRep, parseDnsQuery(reblockedRep).questionEnd), [HOTSPOT_GATEWAY_IP]);
  } finally {
    try { udpClient.close(); } catch {}
    await new Promise((resolve) => udpSrv.close(resolve));
  }

  // 2. Test Unified HTTP Server (captive popup, /portal, /ca.crt inline, /ca.cer DER, blocked 302 with no-cache, unblocked passthrough!)
  const mockOriginHttp = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end(`ORIGIN_HTTP_OK:${req.headers.host}:${req.url}`);
  });
  await new Promise((resolve) => mockOriginHttp.listen(0, "127.0.0.1", resolve));
  const mockOriginHttpPort = mockOriginHttp.address().port;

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
    getClientIpOverride: (req) => String(req.headers["x-test-ip"] || "192.168.137.50"),
    isDomainBlocked: policySync.isDomainBlocked,
    resolvePassthroughTarget: async () => ({ host: "127.0.0.1", port: mockOriginHttpPort })
  });
  await new Promise((resolve) => httpSrv.once("listening", resolve));
  const httpPort = httpSrv.address().port;
  try {
    // Unapproved phone -> native captive portal popup 302 pointing to standard port 80
    const iosUnapproved = await rawHttp(httpPort, "/hotspot-detect.html", "captive.apple.com", "192.168.137.50");
    assert.equal(iosUnapproved.status, 302);
    assert.equal(iosUnapproved.location, "http://192.168.137.1/portal?tab=mac&captive=1&mac=04%3A5E%3A0A%3A01%3A03%3A68");
    assert.ok(iosUnapproved.headers["cache-control"].includes("max-age=0"));
    assert.equal(iosUnapproved.headers.pragma, "no-cache");
    assert.equal(iosUnapproved.headers.expires, "0");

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

    const blockedRes = await rawHttp(httpPort, "/", "www.netflix.com", "192.168.137.50");
    assert.equal(blockedRes.status, 302);
    assert.equal(blockedRes.location, `${PORTAL_URL}/?domain=netflix.com`);

    // Unblocked Netflix hitting HTTP redirector via stale browser DNS -> transparently proxies to origin!
    await policySync.allowDomainTemporarily("netflix.com", async () => {
      const unblockedHttp = await rawHttp(httpPort, "/browse", "www.netflix.com", "192.168.137.50");
      assert.equal(unblockedHttp.status, 200);
      assert.equal(unblockedHttp.body, "ORIGIN_HTTP_OK:www.netflix.com:/browse");
    });

    // Re-blocked Netflix -> redirects to StudyShield portal again
    const reblockedHttp = await rawHttp(httpPort, "/browse", "www.netflix.com", "192.168.137.50");
    assert.equal(reblockedHttp.status, 302);
    assert.equal(reblockedHttp.location, `${PORTAL_URL}/?domain=netflix.com`);

    if (findOpenSslBinary()) {
      const caRes = await rawHttp(httpPort, "/ca.crt", "127.0.0.1");
      assert.equal(caRes.status, 200);
      assert.ok(caRes.body.includes("-----BEGIN CERTIFICATE-----"));
      assert.equal(caRes.headers["content-disposition"], undefined, "/ca.crt must be inline for iOS Safari");

      const cerRes = await rawHttp(httpPort, "/ca.cer", "127.0.0.1");
      assert.equal(cerRes.status, 200);
      assert.equal(cerRes.buf[0], 0x30, "/ca.cer must be valid DER ASN.1 SEQUENCE");

      // Mock real Netflix TLS origin to verify stale-DNS SNI passthrough after unblock!
      ensureCampusCa();
      const caPem = fs.readFileSync(CA_CERT_PATH, "utf8");
      const mockOriginTls = https.createServer(
        {
          SNICallback(servername, cb) {
            cb(null, getDomainSecureContext(servername));
          }
        },
        (req, res) => {
          res.writeHead(200, { "Content-Type": "text/plain", Connection: "close" });
          res.end(`ORIGIN_HTTPS_OK:${req.headers.host}:${req.url}`);
        }
      );
      await new Promise((resolve) => mockOriginTls.listen(0, "127.0.0.1", resolve));
      const mockOriginTlsPort = mockOriginTls.address().port;

      const httpsSrv = startHttpsRedirectServer({
        port: 0,
        bindHost: "127.0.0.1",
        portalUrl: PORTAL_URL,
        getGatewayIp: () => HOTSPOT_GATEWAY_IP,
        isDnsOnlyMode: true,
        getClientMac: (ip) => liveHotspotIpToMac.get(ip) || null,
        isUnapprovedClient: () => false,
        isDomainBlocked: policySync.isDomainBlocked,
        resolvePassthroughTarget: async () => ({ host: "127.0.0.1", port: mockOriginTlsPort, ca: caPem }),
        counters
      });
      await new Promise((resolve) => httpsSrv.once("listening", resolve));
      const httpsPort = httpsSrv.address().port;

      const rawHttps = (reqPath, servername) =>
        new Promise((resolve, reject) => {
          const req = https.request(
            {
              host: "127.0.0.1",
              port: httpsPort,
              path: reqPath,
              method: "GET",
              servername,
              headers: { Host: servername },
              ca: caPem,
              rejectUnauthorized: true
            },
            (res) => {
              const chunks = [];
              res.on("data", (c) => chunks.push(c));
              res.on("end", () =>
                resolve({
                  status: res.statusCode,
                  headers: res.headers,
                  location: res.headers.location || "",
                  body: Buffer.concat(chunks).toString("utf8")
                })
              );
            }
          );
          req.on("error", reject);
          req.end();
        });

      try {
        // 2a. Blocked Netflix -> 302 to StudyShield portal with strict no-cache headers
        const blockedTls = await rawHttps("/browse", "www.netflix.com");
        assert.equal(blockedTls.status, 302);
        assert.equal(blockedTls.location, `${PORTAL_URL}/?domain=netflix.com`);
        assert.ok(blockedTls.headers["cache-control"].includes("max-age=0"));
        assert.equal(blockedTls.headers.pragma, "no-cache");

        // 2b. Unblocked Netflix hitting redirector via stale browser DNS -> passes through to real origin!
        await policySync.allowDomainTemporarily("netflix.com", async () => {
          const unblockedTls = await rawHttps("/browse?_ss_unblock=1", "www.netflix.com");
          assert.equal(unblockedTls.status, 200, "Stale-DNS HTTPS request after unblock must NOT redirect back to block portal");
          assert.equal(unblockedTls.body, "ORIGIN_HTTPS_OK:www.netflix.com:/browse?_ss_unblock=1");
        });

        // 2c. Re-blocked Netflix -> redirects back to StudyShield portal immediately!
        const reblockedTls = await rawHttps("/browse", "www.netflix.com");
        assert.equal(reblockedTls.status, 302);
        assert.equal(reblockedTls.location, `${PORTAL_URL}/?domain=netflix.com`);
      } finally {
        await new Promise((resolve) => httpsSrv.close(resolve));
        await new Promise((resolve) => mockOriginTls.close(resolve));
      }
    }
  } finally {
    await new Promise((resolve) => httpSrv.close(resolve));
    await new Promise((resolve) => mockOriginHttp.close(resolve));
  }

  // 3. Test Windows hosts self-block full Netflix lifecycle (block -> unblock -> re-block -> restore)
  const tmpHosts = path.join(os.tmpdir(), `studyshield-test-win-hosts-${process.pid}`);
  const origHosts = "127.0.0.1 localhost\r\n::1 localhost\r\n";
  fs.writeFileSync(tmpHosts, origHosts, "utf8");
  try {
    const blockedState = computePolicySets({
      approvedUnblockRows: [],
      policyRules: [{ rule_key: "streaming", domains: ["netflix.com", "tiktok.com"], is_blocked: true }],
      hasLiveNextDns: true,
      hasLivePolicyRules: true,
      ndDenylist: ["netflix.com", "tiktok.com"],
      ndAllowlist: []
    });
    const blockedText = buildHostsBlock(blockedState.blocked, blockedState.allowed, { eol: "\r\n" });
    assert.equal(applyHostsBlock(tmpHosts, blockedText, { eol: "\r\n" }), true);
    let updatedHosts = fs.readFileSync(tmpHosts, "utf8");
    assert.ok(updatedHosts.startsWith(origHosts), "Original Windows hosts lines not preserved");
    assert.ok(updatedHosts.includes("127.0.0.1 netflix.com www.netflix.com"), "Missing IPv4 netflix.com hosts line");
    assert.ok(updatedHosts.includes("::1 netflix.com www.netflix.com"), "Missing IPv6 netflix.com hosts line");
    assert.ok(updatedHosts.includes("assets.nflxext.com"), "Missing assets.nflxext.com in Windows hosts block");
    assert.ok(updatedHosts.includes("cdn-0.nflximg.com"), "Missing cdn-0.nflximg.com in Windows hosts block");

    // Unblock netflix.com -> ALL Netflix + CDN entries removed while tiktok.com stays blocked
    const unblockedState = computePolicySets({
      approvedUnblockRows: [{ domain: "netflix.com", status: "approved", expires_at: new Date(Date.now() + 60000).toISOString() }],
      policyRules: [{ rule_key: "streaming", domains: ["netflix.com", "tiktok.com"], is_blocked: true }],
      hasLiveNextDns: true,
      hasLivePolicyRules: true,
      ndDenylist: ["netflix.com", "tiktok.com"],
      ndAllowlist: []
    });
    const unblockedText = buildHostsBlock(unblockedState.blocked, unblockedState.allowed, { eol: "\r\n" });
    assert.equal(applyHostsBlock(tmpHosts, unblockedText, { eol: "\r\n" }), true);
    updatedHosts = fs.readFileSync(tmpHosts, "utf8");
    assert.ok(!updatedHosts.includes("netflix.com"), "Unblocked netflix.com leaked into Windows hosts");
    assert.ok(!updatedHosts.includes("nflx"), "Unblocked Netflix CDN leaked into Windows hosts");
    assert.ok(updatedHosts.includes("127.0.0.1 tiktok.com"), "Still-blocked tiktok.com disappeared from Windows hosts");

    // Re-block netflix.com (ticket expired) -> restored cleanly
    const reblockedState = computePolicySets({
      approvedUnblockRows: [{ domain: "netflix.com", status: "approved", expires_at: new Date(Date.now() - 1000).toISOString() }],
      policyRules: [{ rule_key: "streaming", domains: ["netflix.com", "tiktok.com"], is_blocked: true }],
      hasLiveNextDns: true,
      hasLivePolicyRules: true,
      ndDenylist: ["tiktok.com"],
      ndAllowlist: ["netflix.com", "nflxext.com"] // stale NextDNS allowlist must NOT override expired ticket!
    });
    const reblockedText = buildHostsBlock(reblockedState.blocked, reblockedState.allowed, { eol: "\r\n" });
    assert.equal(applyHostsBlock(tmpHosts, reblockedText, { eol: "\r\n" }), true);
    updatedHosts = fs.readFileSync(tmpHosts, "utf8");
    assert.ok(updatedHosts.includes("127.0.0.1 netflix.com www.netflix.com"), "Re-blocked netflix.com missing from Windows hosts");
    assert.ok(updatedHosts.includes("assets.nflxext.com"), "Re-blocked assets.nflxext.com missing from Windows hosts");

    assert.equal(removeHostsBlock(tmpHosts), true);
    assert.equal(fs.readFileSync(tmpHosts, "utf8"), origHosts, "removeHostsBlock did not restore original content");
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
      if (!e || (e.family !== "IPv4" && e.family !== 4)) continue;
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
    blockedDomains: [...policySync.getBlockedDomains()].sort(),
    allowedDomains: [...policySync.getAllowedDomains()].sort(),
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

function startDnsFallbackMode(adapterInfo = null, hotspotActive = false) {
  if (dnsFallbackStarted) return;
  dnsFallbackStarted = true;
  dnsProxy.bindExtraSocket("127.0.0.1", 53);
  if (adapterInfo && adapterInfo.ip) {
    currentUpstreamIp = adapterInfo.ip;
    dnsProxy.bindExtraSocket(adapterInfo.ip, 53);
    configureUpstreamDnsProxy(adapterInfo.name, adapterInfo.ip, adapterInfo.dns);
  }
  if (hotspotActive) {
    dnsProxy.bindExtraSocket(HOTSPOT_GATEWAY_IP, 53, { quiet: true });
    console.warn(">>> Toggle Windows Mobile Hotspot OFF -> ON once so Windows ICS reloads DNS.");
  }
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
      divertProc = null;
      if (isShuttingDown) return;
      usingWinDivert = false;
      console.error(
        `[WinDivert ERROR] Kernel helper stopped (exit code ${code ?? "null"}). Check antivirus/HVCI or Windows Driver Signature Enforcement. Starting DNS fallback mode...`
      );
      startDnsFallbackMode(cachedAdapterMeta, hotspotActiveNow);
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

let portalServer = null;
let httpRedirectServer = null;
let httpRedirectV6Server = null;
let httpsRedirectServer = null;
let selfHttpsRedirectV6Server = null;

function closeBlockedPassthroughs() {
  for (const srv of [httpsRedirectServer, selfHttpsRedirectV6Server]) {
    if (srv && typeof srv.closeBlockedPassthroughs === "function") {
      srv.closeBlockedPassthroughs(policySync.isDomainBlocked);
    }
  }
}

let isSyncing = false;
let lastSeenAdapterBytes = null;
let lastBlockSig = "";
let lastQosRate = null;
const lastHeartbeatById = new Map();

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
    const syncResult = await policySync.sync({ unblocksPromise, rulesPromise });

    let hostsChanged = false;
    if (enableSelfHostBlock) {
      const hostsText = buildHostsBlock(syncResult.blocked, syncResult.allowed, { eol: "\r\n" });
      hostsChanged = applyHostsBlock(WIN_HOSTS_PATH, hostsText, { eol: "\r\n", warnOnError: true });
    }
    // CRITICAL ORDERING: ALWAYS flush Windows DNS cache AFTER Windows hosts has been written to disk!
    if (hostsChanged || syncResult.unblocksChanged || syncResult.policyChanged) {
      flushWinDnsSync();
      closeBlockedPassthroughs();
      if (syncResult.unblocksChanged) {
        console.log(
          `[DNS Flush] Active unblocks changed -> updated hosts & flushed Windows DNS cache (${syncResult.activeUnblocks.join(", ") || "none"})`
        );
      }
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
    const blockCount = policySync.getBlockedDomains().size;
    const hsSummary = hotspotActiveNow
      ? `HOTSPOT(${modeTag}${selfTag}): ${macToIp.size} clients (${liveApprovedHotspotIps.size} approved) | blocks:${blockCount} popups:${counters.captiveRedirects}`
      : `HOTSPOT: OFF (${modeTag}${selfTag}) | blocks:${blockCount}`;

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

function cleanup() {
  isShuttingDown = true;
  console.log("\n[Shutdown] Stopping WinDivert and restoring Windows hosts/Firewall/DNS/QoS rules...");
  try { if (divertProc) divertProc.kill("SIGTERM"); } catch {}
  try { if (portalServer) portalServer.close(); } catch {}
  try { if (httpRedirectServer) httpRedirectServer.close(); } catch {}
  try { if (httpRedirectV6Server) httpRedirectV6Server.close(); } catch {}
  try { if (httpsRedirectServer) httpsRedirectServer.close(); } catch {}
  try { if (selfHttpsRedirectV6Server) selfHttpsRedirectV6Server.close(); } catch {}
  dnsProxy.closeAll();
  if (removeHostsBlock(WIN_HOSTS_PATH, { warnOnError: true })) {
    flushWinDnsSync();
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
  startDnsFallbackMode(initSnap.adapter, initSnap.hotspotActive);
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
    isDomainBlocked: policySync.isDomainBlocked,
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
      isDomainBlocked: policySync.isDomainBlocked,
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
    isDomainBlocked: policySync.isDomainBlocked,
    counters
  });
  selfHttpsRedirectV6Server = startHttpsRedirectServer({
    port: 443,
    bindHost: "::1",
    alwaysRedirectToPortal: true,
    portalUrl: PORTAL_URL,
    getGatewayIp: () => "127.0.0.1",
    isDnsOnlyMode: true,
    isDomainBlocked: policySync.isDomainBlocked,
    counters
  });
  console.log("HTTPS Mode : Windows browser auto-redirect (127.0.0.1:443) + Hotspot phones zero-cert mode");
} else {
  console.log("HTTPS Mode : Zero-certificate mode (clean block for blocked https:// sites; install Git for Windows for automatic Windows browser https:// redirects)");
}

setInterval(() => syncGateway().catch((err) => console.error("[Sync Error]", err.message)), POLL_INTERVAL_MS);
syncGateway().catch((err) => console.error("[Startup Sync Error]", err.message));
