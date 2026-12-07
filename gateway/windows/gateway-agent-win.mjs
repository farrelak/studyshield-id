#!/usr/bin/env node
import { execSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import dns from "node:dns/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, "../../web");
const require = createRequire(import.meta.url);
const { handler: policyHandler } = require("../../netlify/functions/policy.js");

const POLL_INTERVAL_MS = 3000;
const WALLED_GARDEN_TTL_MS = 60000;
const PORTAL_URL = "https://studyshield-id.netlify.app";
const FW_RULE_PREFIX = "StudyShield_Block_Self_";
const FW_RULE_V4 = `${FW_RULE_PREFIX}V4`;
const FW_RULE_V6 = `${FW_RULE_PREFIX}V6`;
const QOS_POLICY_NAME = "StudyShield_Self_QoS";

const GLOBAL_V6_START = 0x2000n << 112n;
const GLOBAL_V6_END = (0x4000n << 112n) - 1n;
const ENV_LOCAL_PATH = path.resolve(__dirname, "../../.env.local");

function loadEnvLocalFile() {
  if (!fs.existsSync(ENV_LOCAL_PATH)) return;
  try {
    const raw = fs.readFileSync(ENV_LOCAL_PATH, "utf8");
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const eqIdx = trimmed.indexOf("=");
      if (eqIdx <= 0) continue;
      const key = trimmed.slice(0, eqIdx).trim();
      let val = trimmed.slice(eqIdx + 1).trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1);
      }
      if (key && !(key in process.env)) {
        process.env[key] = val;
      }
    }
  } catch {}
}

function isPlaceholderKey(val) {
  if (!val) return true;
  if (/^<.*>$/.test(val)) return true;
  if (val.includes("YOUR_SUPABASE_SERVICE_KEY")) return true;
  return false;
}

loadEnvLocalFile();

const supabaseUrl = (process.env.SUPABASE_URL || "https://szcrgwpuxbbsaejtucvi.supabase.co").replace(/\/+$/, "");
const supabaseKey = (process.env.SUPABASE_SERVICE_KEY || "").trim();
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

// --- Pure JS IPv4 CIDR Complement Builder ---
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

// --- Pure JS IPv6 CIDR Complement Builder (over global unicast 2000::/3) ---
function ipv6ToBigInt(ip) {
  const clean = String(ip || "").trim().split("%")[0];
  if (!clean || !clean.includes(":")) return null;
  const parts = clean.split("::");
  if (parts.length > 2) return null;

  let groups;
  if (parts.length === 2) {
    const left = parts[0] ? parts[0].split(":") : [];
    const right = parts[1] ? parts[1].split(":") : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill("0"), ...right];
  } else {
    groups = clean.split(":");
    if (groups.length !== 8) return null;
  }

  let res = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    res = (res << 16n) | BigInt(parseInt(g, 16));
  }
  return res;
}

function bigIntToIpv6(num) {
  const groups = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(((num >> BigInt(i * 16)) & 0xffffn).toString(16));
  }
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === "0") {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) return groups.join(":");
  const left = groups.slice(0, bestStart).join(":");
  const right = groups.slice(bestStart + bestLen).join(":");
  return `${left}::${right}`;
}

function parseIpv6CidrRange(entry) {
  const raw = String(entry || "").trim();
  if (!raw || !raw.includes(":")) return null;
  const [ipPart, prefixPart] = raw.split("/");
  const ipBig = ipv6ToBigInt(ipPart);
  if (ipBig === null) return null;
  const prefix = prefixPart === undefined ? 128 : Number(prefixPart);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return null;
  const shift = BigInt(128 - prefix);
  const blockSize = 1n << shift;
  const start = (ipBig >> shift) << shift;
  const end = start + blockSize - 1n;
  if (end < GLOBAL_V6_START || start > GLOBAL_V6_END) return null;
  return [start < GLOBAL_V6_START ? GLOBAL_V6_START : start, end > GLOBAL_V6_END ? GLOBAL_V6_END : end];
}

function buildIpv6ComplementCidrs(excludeList) {
  const ranges = [];
  for (const entry of excludeList) {
    const r = parseIpv6CidrRange(entry);
    if (r) ranges.push(r);
  }
  ranges.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));

  const merged = [];
  for (const r of ranges) {
    if (!merged.length || r[0] > merged[merged.length - 1][1] + 1n) {
      merged.push([r[0], r[1]]);
    } else if (r[1] > merged[merged.length - 1][1]) {
      merged[merged.length - 1][1] = r[1];
    }
  }

  const allowedGaps = [];
  let cursor = GLOBAL_V6_START;
  for (const [exStart, exEnd] of merged) {
    if (cursor < exStart) {
      allowedGaps.push([cursor, exStart - 1n]);
    }
    if (exEnd + 1n > cursor) cursor = exEnd + 1n;
  }
  if (cursor <= GLOBAL_V6_END) {
    allowedGaps.push([cursor, GLOBAL_V6_END]);
  }

  const cidrs = [];
  for (const [gapStart, gapEnd] of allowedGaps) {
    let lo = gapStart;
    while (lo <= gapEnd) {
      let maxK = 0;
      for (let k = 125; k >= 0; k--) {
        const size = 1n << BigInt(k);
        if ((lo & (size - 1n)) === 0n && lo + size - 1n <= gapEnd) {
          maxK = k;
          break;
        }
      }
      const size = 1n << BigInt(maxK);
      cidrs.push(`${bigIntToIpv6(lo)}/${128 - maxK}`);
      lo += size;
    }
  }
  return { cidrs, mergedExcludes: merged };
}

function runCidrSelfTest() {
  // 1. IPv4 test
  const v4Excludes = [
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "45.90.28.0/24",
    "45.90.30.0/24",
    "192.168.1.1",
    "104.18.0.1"
  ];
  const { cidrs: v4Cidrs, mergedExcludes: v4Ex } = buildIpv4ComplementCidrs(v4Excludes);
  const v4CompRanges = v4Cidrs.map(parseCidrRange);
  let totalV4Comp = 0;
  for (let i = 0; i < v4CompRanges.length; i++) {
    const [s, e] = v4CompRanges[i];
    totalV4Comp += e - s + 1;
    if (i > 0 && v4CompRanges[i - 1][1] >= s) throw new Error(`Overlapping IPv4 complement at ${i}`);
  }
  let totalV4Ex = 0;
  for (const [s, e] of v4Ex) totalV4Ex += e - s + 1;
  if (totalV4Comp + totalV4Ex !== 2 ** 32) throw new Error("IPv4 space coverage mismatch");
  const inV4 = (ip) => {
    const n = ipv4ToUint32(ip);
    return v4CompRanges.some(([s, e]) => n >= s && n <= e);
  };
  for (const ex of ["127.0.0.1", "45.90.28.5", "192.168.1.1", "104.18.0.1", "224.0.0.251"]) {
    if (inV4(ex)) throw new Error(`Excluded IPv4 ${ex} leaked`);
  }
  for (const blk of ["1.1.1.1", "8.8.8.8", "93.184.216.34", "192.168.1.50"]) {
    if (!inV4(blk)) throw new Error(`Regular IPv4 ${blk} missing`);
  }
  console.log(`IPV4_CIDR_OK (${v4Cidrs.length} CIDRs covering ${totalV4Comp} IPs)`);

  // 2. IPv6 test
  const v6Excludes = ["2a07:a8c0::/32", "2a07:a8c1::/32", "2606:4700::6812:1234"];
  const { cidrs: v6Cidrs, mergedExcludes: v6Ex } = buildIpv6ComplementCidrs(v6Excludes);
  const v6CompRanges = v6Cidrs.map(parseIpv6CidrRange);
  let totalV6Comp = 0n;
  for (let i = 0; i < v6CompRanges.length; i++) {
    const [s, e] = v6CompRanges[i];
    totalV6Comp += e - s + 1n;
    if (i > 0 && v6CompRanges[i - 1][1] >= s) throw new Error(`Overlapping IPv6 complement at ${i}`);
  }
  let totalV6Ex = 0n;
  for (const [s, e] of v6Ex) totalV6Ex += e - s + 1n;
  if (totalV6Comp + totalV6Ex !== 1n << 125n) throw new Error("IPv6 2000::/3 coverage mismatch");
  const inV6 = (ip) => {
    const n = ipv6ToBigInt(ip);
    return v6CompRanges.some(([s, e]) => n >= s && n <= e);
  };
  for (const ex of ["2a07:a8c0::1", "2a07:a8c1::ff", "2606:4700::6812:1234"]) {
    if (inV6(ex)) throw new Error(`Excluded IPv6 ${ex} leaked`);
  }
  for (const blk of ["2001:4860:4860::8888", "2607:f8b0:4005:80b::200e"]) {
    if (!inV6(blk)) throw new Error(`Regular IPv6 ${blk} missing`);
  }
  console.log(`IPV6_CIDR_OK (${v6Cidrs.length} CIDRs over 2000::/3)`);
  process.exit(0);
}

if (isTestCidr) {
  runCidrSelfTest();
}

if (!isServeOnly && isPlaceholderKey(supabaseKey)) {
  console.error("ERROR: Missing or placeholder SUPABASE_SERVICE_KEY environment variable.");
  console.error(`Save it in ${ENV_LOCAL_PATH} or run in PowerShell:`);
  console.error('  $env:SUPABASE_SERVICE_KEY="sb_secret_..."; node gateway-agent-win.mjs --check');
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

function readRequestBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function serveLocalFile(res, filename, contentType) {
  const filePath = path.join(WEB_DIR, filename);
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
  "45.90.30.0/24",
  "2a07:a8c0::/32",
  "2a07:a8c1::/32"
]);
let lastWalledGardenResolveAt = 0;

async function resolveWalledGardenIps(selfGateway = null) {
  if (selfGateway) cachedWalledGardenIps.add(selfGateway);
  const now = Date.now();
  if (now - lastWalledGardenResolveAt < WALLED_GARDEN_TTL_MS && cachedWalledGardenIps.size > 8) {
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
    try {
      const records6 = await dns.resolve6(h);
      records6.forEach((ip) => cachedWalledGardenIps.add(ip));
    } catch {}
  }
  lastWalledGardenResolveAt = now;
  return [...cachedWalledGardenIps].sort();
}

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
        const wgList = await resolveWalledGardenIps(selfInfo.gateway);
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

if (isServeOnly) {
  console.log("=== StudyShield Windows Local Portal Server (--serve-only) ===");
  startLocalPortalServer();
} else {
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
}
