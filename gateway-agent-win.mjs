#!/usr/bin/env node
import { execSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import dns from "node:dns/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const { handler: policyHandler } = require("./netlify/functions/policy.js");

const POLL_INTERVAL_MS = 3000;
const WALLED_GARDEN_TTL_MS = 60000;
const PORTAL_URL = "https://studyshield-id.netlify.app";
const FW_RULE_NAME = "StudyShield_Block_Self";
const QOS_POLICY_NAME = "StudyShield_Self_QoS";

const supabaseUrl = (process.env.SUPABASE_URL || "https://szcrgwpuxbbsaejtucvi.supabase.co").replace(/\/+$/, "");
const supabaseKey = process.env.SUPABASE_SERVICE_KEY || "";
const isCheckMode = process.argv.includes("--check");
const isServeOnly = process.argv.includes("--serve-only");
const isTestCidr = process.argv.includes("--test-cidr");

function normalizeMac(mac) {
  return String(mac || "")
    .trim()
    .replace(/-/g, ":")
    .split(":")
    .filter(Boolean)
    .map((part) => part.padStart(2, "0").toUpperCase())
    .join(":");
}

// --- Pure JS IPv4 CIDR Complement Builder (for Windows Firewall Walled Garden) ---
function ipv4ToUint32(ip) {
  const parts = String(ip || "").trim().split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    val = val * 256 + n;
  }
  return val;
}

function uint32ToIpv4(num) {
  const n = num >>> 0;
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
}

function parseCidrRange(entry) {
  const raw = String(entry || "").trim();
  if (!raw || raw.includes(":")) return null;
  const [ipPart, prefixPart] = raw.split("/");
  const ipNum = ipv4ToUint32(ipPart);
  if (ipNum === null) return null;
  const prefix = prefixPart === undefined ? 32 : Number(prefixPart);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  if (prefix === 0) return [0, 0xffffffff];
  const blockSize = 2 ** (32 - prefix);
  const start = Math.floor(ipNum / blockSize) * blockSize;
  const end = start + blockSize - 1;
  return [start, end];
}

function buildIpv4ComplementCidrs(excludeList) {
  const ranges = [];
  for (const entry of excludeList) {
    const r = parseCidrRange(entry);
    if (r) ranges.push(r);
  }
  ranges.sort((a, b) => a[0] - b[0] || a[1] - b[1]);

  const merged = [];
  for (const r of ranges) {
    if (!merged.length || r[0] > merged[merged.length - 1][1] + 1) {
      merged.push([r[0], r[1]]);
    } else {
      merged[merged.length - 1][1] = Math.max(merged[merged.length - 1][1], r[1]);
    }
  }

  const allowedGaps = [];
  let cursor = 0;
  for (const [exStart, exEnd] of merged) {
    if (cursor < exStart) {
      allowedGaps.push([cursor, exStart - 1]);
    }
    cursor = Math.max(cursor, exEnd + 1);
  }
  if (cursor <= 0xffffffff) {
    allowedGaps.push([cursor, 0xffffffff]);
  }

  const cidrs = [];
  for (const [gapStart, gapEnd] of allowedGaps) {
    let lo = gapStart;
    while (lo <= gapEnd) {
      let maxK = 0;
      for (let k = 32; k >= 0; k--) {
        const size = 2 ** k;
        if (lo % size === 0 && lo + size - 1 <= gapEnd) {
          maxK = k;
          break;
        }
      }
      const size = 2 ** maxK;
      const prefix = 32 - maxK;
      cidrs.push(`${uint32ToIpv4(lo)}/${prefix}`);
      lo += size;
    }
  }
  return { cidrs, mergedExcludes: merged };
}

function runCidrSelfTest() {
  const excludes = [
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "45.90.28.0/24",
    "45.90.30.0/24",
    "192.168.1.1",
    "104.18.0.1"
  ];
  const { cidrs, mergedExcludes } = buildIpv4ComplementCidrs(excludes);
  const compRanges = cidrs.map(parseCidrRange);
  let totalComp = 0;
  for (let i = 0; i < compRanges.length; i++) {
    const [s, e] = compRanges[i];
    totalComp += e - s + 1;
    if (i > 0 && compRanges[i - 1][1] >= s) {
      throw new Error(`Overlapping complement ranges at index ${i}`);
    }
  }
  let totalEx = 0;
  for (const [s, e] of mergedExcludes) totalEx += e - s + 1;
  if (totalComp + totalEx !== 2 ** 32) {
    throw new Error(`IPv4 space mismatch: ${totalComp} + ${totalEx} != ${2 ** 32}`);
  }
  const inRanges = (ip, list) => {
    const n = ipv4ToUint32(ip);
    return list.some(([s, e]) => n >= s && n <= e);
  };
  for (const shouldExclude of ["127.0.0.1", "45.90.28.5", "192.168.1.1", "104.18.0.1", "224.0.0.251"]) {
    if (inRanges(shouldExclude, compRanges)) {
      throw new Error(`Excluded IP ${shouldExclude} leaked into block list`);
    }
  }
  for (const shouldBlock of ["1.1.1.1", "8.8.8.8", "93.184.216.34", "192.168.1.50"]) {
    if (!inRanges(shouldBlock, compRanges)) {
      throw new Error(`Regular IP ${shouldBlock} missing from block list`);
    }
  }
  console.log(`CIDR_SELF_TEST_OK (${cidrs.length} complement CIDRs covering ${totalComp} IPs)`);
  process.exit(0);
}

if (isTestCidr) {
  runCidrSelfTest();
}

if (!isServeOnly && !supabaseKey) {
  console.error("ERROR: Missing SUPABASE_SERVICE_KEY environment variable.");
  console.error('PowerShell: $env:SUPABASE_SERVICE_KEY="sb_secret_..."; node gateway-agent-win.mjs --check');
  process.exit(1);
}

const SB_HEADERS = {
  apikey: supabaseKey,
  Authorization: `Bearer ${supabaseKey}`,
  "Content-Type": "application/json"
};

function runPs(script) {
  const encoded = Buffer.from(script, "utf16le").toString("base64");
  return execSync(`powershell -NoProfile -NonInteractive -EncodedCommand ${encoded}`, {
    encoding: "utf8",
    windowsHide: true
  }).trim();
}

function detectWindowsSelfAdapter() {
  try {
    const raw = runPs(`
      $r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1
      if ($r) {
        $a = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex -ErrorAction SilentlyContinue
        $ip = Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
        [PSCustomObject]@{ name=$a.Name; mac=$a.MacAddress; ip=$ip.IPAddress; gw=$r.NextHop } | ConvertTo-Json -Compress
      }
    `);
    if (!raw) return { name: null, ip: null, mac: null, gateway: null };
    const parsed = JSON.parse(raw);
    return {
      name: parsed.name || null,
      ip: parsed.ip || null,
      mac: parsed.mac ? normalizeMac(parsed.mac) : null,
      gateway: parsed.gw || null
    };
  } catch {
    return { name: null, ip: null, mac: null, gateway: null };
  }
}

function readAdapterBytes(adapterName) {
  if (!adapterName) return null;
  try {
    const safeName = adapterName.replace(/'/g, "''");
    const raw = runPs(`
      $s = Get-NetAdapterStatistics -Name '${safeName}' -ErrorAction SilentlyContinue
      if ($s) { [Console]::WriteLine([string]([double]$s.ReceivedBytes + [double]$s.SentBytes)) }
    `);
    const n = Number(raw);
    return Number.isFinite(n) ? n : null;
  } catch {
    return null;
  }
}

function readHotspotClientsWin() {
  const macToIp = new Map();
  const ipToMac = new Map();
  try {
    const raw = runPs(`
      $rows = Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -like '192.168.137.*' -and $_.IPAddress -ne '192.168.137.1' -and $_.State -ne 'Unreachable' -and $_.State -ne 'Incomplete' } |
        Select-Object IPAddress, LinkLayerAddress
      if ($rows) { $rows | ConvertTo-Json -Compress }
    `);
    if (!raw) return { macToIp, ipToMac };
    const parsed = JSON.parse(raw);
    const list = Array.isArray(parsed) ? parsed : [parsed];
    for (const item of list) {
      if (item && item.IPAddress && item.LinkLayerAddress) {
        const ip = String(item.IPAddress).trim();
        const mac = normalizeMac(item.LinkLayerAddress);
        if (mac) {
          macToIp.set(mac, ip);
          ipToMac.set(ip, mac);
        }
      }
    }
  } catch {}
  return { macToIp, ipToMac };
}

async function runCheck() {
  const selfInfo = detectWindowsSelfAdapter();
  const { macToIp } = readHotspotClientsWin();
  console.log("=== StudyShield Windows Gateway Diagnostic (--check) ===");
  console.log(`Adapter    : ${selfInfo.name || "not detected"}`);
  console.log(`Local IP   : ${selfInfo.ip || "none"} (GW: ${selfInfo.gateway || "none"})`);
  console.log(`MAC Addr   : ${selfInfo.mac || "none"}`);
  console.log(`Hotspot ARP: ${macToIp.size}`);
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
  console.log("Status     : READY");
  process.exit(0);
}

if (isCheckMode) {
  await runCheck();
}

function readRequestBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function serveLocalFile(res, filename, contentType) {
  const filePath = path.join(__dirname, filename);
  const content = fs.readFileSync(filePath, "utf8");
  res.writeHead(200, { "Content-Type": contentType });
  res.end(content);
}

function startLocalPortalServer() {
  const server = http.createServer(async (req, res) => {
    try {
      const reqUrl = new URL(req.url || "/", `http://${req.headers.host || "localhost:8787"}`);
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

      if (req.method === "GET" && pathname === "/") {
        const rawIp = (req.socket.remoteAddress || "").replace(/^::ffff:/, "");
        const selfInfo = detectWindowsSelfAdapter();
        const { ipToMac } = readHotspotClientsWin();
        const isLocal = rawIp === "127.0.0.1" || rawIp === "::1" || rawIp === selfInfo.ip;
        const detectedMac = isLocal
          ? selfInfo.mac || "Unable to read adapter MAC"
          : ipToMac.get(rawIp) || "Not found in Neighbor cache (turn off Random hardware addresses)";
        const displayIp = isLocal ? selfInfo.ip || rawIp : rawIp;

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

      if (req.method === "GET" && (pathname === "/portal" || pathname === "/index.html")) {
        serveLocalFile(res, "index.html", "text/html; charset=utf-8");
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
        const upstream = await fetch(`${PORTAL_URL}/.netlify/functions/policy`, {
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

  server.listen(8787, "0.0.0.0", () => {
    console.log("MAC Helper : http://localhost:8787/");
    console.log("Portal     : http://localhost:8787/portal");
    console.log("Admin      : http://localhost:8787/admin");
  });
}

const cachedWalledGardenIps = new Set([
  "127.0.0.0/8",
  "169.254.0.0/16",
  "224.0.0.0/4",
  "255.255.255.255/32",
  "45.90.28.0/24",
  "45.90.30.0/24"
]);
let lastWalledGardenResolveAt = 0;

async function resolveWalledGardenIps(selfGateway = null) {
  if (selfGateway) cachedWalledGardenIps.add(selfGateway);
  const now = Date.now();
  if (now - lastWalledGardenResolveAt < WALLED_GARDEN_TTL_MS && cachedWalledGardenIps.size > 6) {
    return [...cachedWalledGardenIps].sort();
  }

  const hosts = [
    new URL(PORTAL_URL).hostname,
    new URL(supabaseUrl).hostname,
    "cdn.jsdelivr.net",
    "dns.nextdns.io",
    "api.nextdns.io"
  ];
  for (const h of hosts) {
    try {
      const records4 = await dns.resolve4(h);
      records4.forEach((ip) => cachedWalledGardenIps.add(ip));
    } catch {}
  }
  lastWalledGardenResolveAt = now;
  return [...cachedWalledGardenIps].sort();
}

function removeSelfBlockRule() {
  try {
    execSync(`netsh advfirewall firewall delete rule name="${FW_RULE_NAME}"`, { stdio: "ignore", windowsHide: true });
  } catch {}
}

function applySelfBlockRule(cidrs) {
  removeSelfBlockRule();
  execSync(
    `netsh advfirewall firewall add rule name="${FW_RULE_NAME}" dir=out action=block enable=yes profile=any remoteip=${cidrs.join(",")}`,
    { stdio: "ignore", windowsHide: true }
  );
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
  const selfInfo = detectWindowsSelfAdapter();
  const currentBytes = readAdapterBytes(selfInfo.name);
  const { macToIp } = readHotspotClientsWin();

  const unblocksPromise = fetch(
    `${supabaseUrl}/rest/v1/unblock_requests?select=domain,status,expires_at&status=eq.approved`,
    { headers: SB_HEADERS }
  ).catch(() => null);

  const res = await fetch(`${supabaseUrl}/rest/v1/registered_devices?select=*`, { headers: SB_HEADERS });
  const devices = await res.json();
  await syncDnsCacheIfUnblocksChanged(unblocksPromise);
  if (!Array.isArray(devices)) return;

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
      const wgList = await resolveWalledGardenIps(selfInfo.gateway);
      const { cidrs } = buildIpv4ComplementCidrs(wgList);
      const sig = cidrs.join(",");
      if (sig !== lastBlockSig) {
        applySelfBlockRule(cidrs);
        lastBlockSig = sig;
      }
    }
  } else {
    if (lastBlockSig !== "") {
      removeSelfBlockRule();
      lastBlockSig = "";
    }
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
}

function cleanup() {
  removeSelfBlockRule();
  removeSelfQosPolicy();
  process.exit(0);
}

process.on("SIGINT", cleanup);
process.on("SIGTERM", cleanup);

if (isServeOnly) {
  console.log("=== StudyShield Windows Local Portal Server (--serve-only) ===");
  startLocalPortalServer();
} else {
  console.log("=== StudyShield Real-Time Windows Gateway Agent ===");
  const initInfo = detectWindowsSelfAdapter();
  console.log(`Detected Adapter : ${initInfo.name || "unknown"} | IP: ${initInfo.ip || "none"} | MAC: ${initInfo.mac || "unknown"}`);
  startLocalPortalServer();
  setInterval(() => syncGateway().catch((err) => console.error("[Sync Error]", err.message)), POLL_INTERVAL_MS);
  syncGateway().catch((err) => console.error("[Startup Sync Error]", err.message));
}
