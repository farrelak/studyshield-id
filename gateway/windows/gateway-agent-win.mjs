#!/usr/bin/env node
import { execSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

import {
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
const FW_RULE_PREFIX = "StudyShield_Block_Self_";
const FW_RULE_V4 = `${FW_RULE_PREFIX}V4`;
const FW_RULE_V6 = `${FW_RULE_PREFIX}V6`;
const QOS_POLICY_NAME = "StudyShield_Self_QoS";

loadEnvLocalFile();

const supabaseUrl = (process.env.SUPABASE_URL || DEFAULT_SUPABASE_URL).replace(/\/+$/, "");
const supabaseKey = (process.env.SUPABASE_SERVICE_KEY || "").trim();
const isCheckMode = process.argv.includes("--check");
const isTestCidr = process.argv.includes("--test-cidr");

if (isTestCidr) {
  runCidrSelfTest();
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

function readWindowsSnapshot() {
  try {
    const raw = runPs(`
      $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
      $fwEnabled = (@(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { $_.Enabled }).Count -gt 0)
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
        $adapterObj = @{ name = $best.a.Name; mac = $best.a.MacAddress; ip = $ip.IPAddress; gw = $best.r.NextHop }
      }
      $hotspot = @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -like '192.168.137.*' -and $_.IPAddress -ne '192.168.137.1' -and $_.State -ne 'Unreachable' -and $_.State -ne 'Incomplete' } |
        ForEach-Object { @{ ip = $_.IPAddress; mac = $_.LinkLayerAddress } })
      [PSCustomObject]@{ isAdmin = $isAdmin; fwEnabled = $fwEnabled; adapter = $adapterObj; bytes = $bytes; hotspot = $hotspot } | ConvertTo-Json -Depth 4 -Compress
    `);
    if (!raw) {
      return { isAdmin: false, fwEnabled: true, adapter: { name: null, ip: null, mac: null, gateway: null }, bytes: null, macToIp: new Map(), ipToMac: new Map() };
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
      adapter: {
        name: ad.name || null,
        ip: ad.ip || null,
        mac: ad.mac ? normalizeMac(ad.mac) : null,
        gateway: ad.gw || null
      },
      bytes: typeof data.bytes === "number" && Number.isFinite(data.bytes) ? data.bytes : null,
      macToIp,
      ipToMac
    };
  } catch {
    return { isAdmin: false, fwEnabled: true, adapter: { name: null, ip: null, mac: null, gateway: null }, bytes: null, macToIp: new Map(), ipToMac: new Map() };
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
  console.log(`Hotspot ARP: ${snap.macToIp.size}`);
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

function startLocalPortalServer() {
  const server = http.createServer(async (req, res) => {
    try {
      const reqUrl = new URL(req.url || "/", `http://${req.headers.host || "localhost:8787"}`);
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
        const snap = readWindowsSnapshot();
        const isLocal = rawIp === "127.0.0.1" || rawIp === "::1" || rawIp === snap.adapter.ip;
        const detectedMac = isLocal
          ? snap.adapter.mac || "Unable to read adapter MAC"
          : snap.ipToMac.get(rawIp) || "Not found in Neighbor cache (turn off Random hardware addresses)";
        const displayIp = isLocal ? snap.adapter.ip || rawIp : rawIp;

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
<h2>Your Windows Hardware Info</h2>
<p>Local IP: <strong>${displayIp}</strong></p>
<p>Detected MAC Address:</p>
<code>${detectedMac}</code>
<a href="${PORTAL_URL}" target="_blank">Open StudyShield Portal (HTTPS)</a>
<a href="/portal" class="sec">Local Fallback</a>
</div></body></html>`);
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
        const snap = readWindowsSnapshot();
        const isLocal = rawIp === "127.0.0.1" || rawIp === "::1" || rawIp === snap.adapter.ip;
        const clientIp = isLocal ? snap.adapter.ip || rawIp : rawIp;
        const clientMac = isLocal ? snap.adapter.mac || null : snap.ipToMac.get(rawIp) || null;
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
            gatewayIp: snap.adapter.gateway || "192.168.137.1"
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

  server.listen(8787, "0.0.0.0", () => {
    console.log("MAC Helper : http://localhost:8787/");
    console.log("Portal     : http://localhost:8787/portal");
    console.log("Admin      : http://localhost:8787/admin");
  });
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

function removeSelfBlockRule() {
  try {
    runPs(`Remove-NetFirewallRule -DisplayName '${FW_RULE_PREFIX}*' -ErrorAction SilentlyContinue`);
  } catch {}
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

function removeSelfQosPolicy() {
  try {
    runPs(`Remove-NetQosPolicy -Name '${QOS_POLICY_NAME}' -Confirm:$false -ErrorAction SilentlyContinue`);
  } catch {}
}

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
      console.log("[QoS Note] New-NetQosPolicy requires Windows Pro/Enterprise (upload-only). Use Mac gateway or NetLimiter for download shaping on Windows Home.");
    }
  }
}

let isSyncing = false;
let lastSeenAdapterBytes = null;
let lastBlockSig = "";
let lastQosRate = null;
const lastHeartbeatById = new Map();
let lastApprovedDomainsKey = null;

async function syncDnsCacheIfUnblocksChanged(unblocksPromise) {
  try {
    const reqRes = await unblocksPromise;
    if (!reqRes || !reqRes.ok) return;
    const rows = await reqRes.json();
    if (!Array.isArray(rows)) return;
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
  } catch {}
}

async function syncGateway() {
  if (isSyncing) return;
  isSyncing = true;
  try {
    const snap = readWindowsSnapshot();
    const selfInfo = snap.adapter;
    const currentBytes = snap.bytes;
    const macToIp = snap.macToIp;

    const unblocksPromise = fetch(
      `${supabaseUrl}/rest/v1/unblock_requests?select=domain,status,expires_at&status=eq.approved`,
      { headers: SB_HEADERS }
    ).catch(() => null);

    const res = await fetch(`${supabaseUrl}/rest/v1/registered_devices?select=*`, { headers: SB_HEADERS });
    if (!res.ok) {
      const errText = await res.text().catch(() => "");
      console.error(`[Supabase Auth Error] HTTP ${res.status}: ${errText || res.statusText} — check SUPABASE_SERVICE_KEY!`);
      return;
    }
    const devices = await res.json();
    await syncDnsCacheIfUnblocksChanged(unblocksPromise);
    if (!Array.isArray(devices)) {
      console.error("[Supabase Error] Unexpected registered_devices response:", devices);
      return;
    }

    let selfPolicy = null;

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

      if (isSelfDevice) {
        const blockedByTether = Boolean(dev.tether_suspected) && dev.tether_policy === "block";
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
      }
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

    if (selfPolicy) {
      const allowed = selfPolicy.status === "approved" && !selfPolicy.blockedByTether;
      console.log(
        `[${new Date().toLocaleTimeString()}] WIN(${selfPolicy.adapter}): ${selfPolicy.ip} (${selfPolicy.mac}) -> ${
          allowed ? `${selfPolicy.speedMbps} Mbps` : `BLOCKED (${selfPolicy.status})`
        } [${selfPolicy.usedMb.toFixed(1)}/${selfPolicy.quotaMb} MB]`
      );
    } else {
      console.log(
        `[${new Date().toLocaleTimeString()}] WIN(${selfInfo.name || "?"}): ${selfInfo.ip || "?"} (${selfInfo.mac || "no MAC"}) — NOT REGISTERED YET (register at ${PORTAL_URL})`
      );
    }
  } finally {
    isSyncing = false;
  }
}

function cleanup() {
  removeSelfBlockRule();
  removeSelfQosPolicy();
  process.exit(0);
}

process.on("SIGINT", cleanup);
process.on("SIGTERM", cleanup);

console.log("=== StudyShield Real-Time Windows Gateway Agent ===");
const initSnap = readWindowsSnapshot();
if (!initSnap.isAdmin) {
  console.error("ERROR: Must run PowerShell as Administrator so Windows Firewall rules can be enforced.");
  console.error("Right-click Windows PowerShell -> Run as administrator, then run again.");
  process.exit(1);
}
if (!initSnap.fwEnabled) {
  console.warn("WARNING: Windows Defender Firewall is currently OFF. Turn it ON for MAC NAC blocking to take effect.");
}
removeSelfBlockRule();
console.log(`Detected Adapter : ${initSnap.adapter.name || "unknown"} | IP: ${initSnap.adapter.ip || "none"} | MAC: ${initSnap.adapter.mac || "unknown"}`);
startLocalPortalServer();
setInterval(() => syncGateway().catch((err) => console.error("[Sync Error]", err.message)), POLL_INTERVAL_MS);
syncGateway().catch((err) => console.error("[Startup Sync Error]", err.message));
