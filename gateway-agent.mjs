#!/usr/bin/env node
import { execSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import dns from "node:dns/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const { handler: policyHandler } = require("./netlify/functions/policy.js");

const PF_ANCHOR_NAME = "studyshield";
const MAIN_PF_CONF_PATH = "/tmp/studyshield_main_pf.conf";
const ANCHOR_PF_CONF_PATH = "/tmp/studyshield_anchor_pf.conf";
const POLL_INTERVAL_MS = 3000;
const WALLED_GARDEN_TTL_MS = 60000;
const PORTAL_URL = "https://studyshield-id.netlify.app";

const supabaseUrl = (process.env.SUPABASE_URL || "https://szcrgwpuxbbsaejtucvi.supabase.co").replace(/\/+$/, "");
const supabaseKey = process.env.SUPABASE_SERVICE_KEY || "";
const isCheckMode = process.argv.includes("--check");
const isServeOnly = process.argv.includes("--serve-only");

if (!isServeOnly && !supabaseKey) {
  console.error("ERROR: Missing SUPABASE_SERVICE_KEY environment variable.");
  console.error("Run with: sudo SUPABASE_SERVICE_KEY='sb_secret_...' node gateway-agent.mjs --check");
  process.exit(1);
}

const SB_HEADERS = {
  apikey: supabaseKey,
  Authorization: `Bearer ${supabaseKey}`,
  "Content-Type": "application/json"
};

function detectHotspotInterface() {
  const argIface = process.argv.slice(2).find((a) => !a.startsWith("-"));
  if (argIface) return argIface;
  const out = execSync("ifconfig", { encoding: "utf8" });
  const blocks = out.split(/\n(?=[a-z0-9]+:)/i);
  for (const block of blocks) {
    const ifaceMatch = block.match(/^(bridge\d+):/i);
    if (ifaceMatch && block.includes("status: active") && block.includes("inet ")) {
      return ifaceMatch[1];
    }
  }
  return "bridge100";
}

function getGatewayIp(iface) {
  try {
    const out = execSync(`ifconfig ${iface}`, { encoding: "utf8" });
    const m = out.match(/inet\s+([\d.]+)/);
    return m ? m[1] : "192.168.2.1";
  } catch {
    return "192.168.2.1";
  }
}

function isInterfaceActive(iface) {
  try {
    const out = execSync(`ifconfig ${iface}`, { encoding: "utf8" });
    return out.includes("status: active") && /\binet\s+[\d.]+/.test(out);
  } catch {
    return false;
  }
}

function detectSelfInterface() {
  let iface = "en0";
  let gateway = null;
  try {
    const routeOut = execSync("route -n get default 2>/dev/null || true", { encoding: "utf8" });
    const ifM = routeOut.match(/interface:\s*(\S+)/);
    const gwM = routeOut.match(/gateway:\s*([\d.]+)/);
    if (ifM) iface = ifM[1];
    if (gwM) gateway = gwM[1];
  } catch {}

  let ip = null;
  let activeMac = null;
  try {
    const ifOut = execSync(`ifconfig ${iface}`, { encoding: "utf8" });
    const ipM = ifOut.match(/\binet\s+([\d.]+)/);
    const macM = ifOut.match(/\bether\s+([0-9a-f:]+)/i);
    if (ipM) ip = ipM[1];
    if (macM) activeMac = normalizeMac(macM[1]);
  } catch {}

  let hwMac = null;
  try {
    const nsOut = execSync(`networksetup -getmacaddress ${iface} 2>/dev/null || true`, { encoding: "utf8" });
    const nsM = nsOut.match(/([0-9a-f]{2}(?::[0-9a-f]{2}){5})/i);
    if (nsM) hwMac = normalizeMac(nsM[1]);
  } catch {}

  return {
    iface,
    ip,
    gateway,
    macs: [...new Set([hwMac, activeMac].filter(Boolean))]
  };
}

const HOTSPOT_IFACE = detectHotspotInterface();
const GATEWAY_IP = getGatewayIp(HOTSPOT_IFACE);

function normalizeMac(mac) {
  return String(mac || "")
    .trim()
    .split(":")
    .map((part) => part.padStart(2, "0").toUpperCase())
    .join(":");
}

function readHotspotClients(iface) {
  const macToIp = new Map();
  const ipToMac = new Map();
  try {
    const out = execSync("arp -an", { encoding: "utf8" });
    for (const line of out.split("\n")) {
      if (!line.includes(` on ${iface} `)) continue;
      const match = line.match(/\(([\d.]+)\)\s+at\s+([0-9a-f:]+)/i);
      if (match && match[2] !== "(incomplete)") {
        const ip = match[1];
        const mac = normalizeMac(match[2]);
        if (ip !== GATEWAY_IP && !ip.endsWith(".255")) {
          macToIp.set(mac, ip);
          ipToMac.set(ip, mac);
        }
      }
    }
  } catch (e) {
    console.error("[ARP Error]", e.message);
  }
  return { macToIp, ipToMac };
}

async function runCheck() {
  const selfInfo = detectSelfInterface();
  console.log("=== StudyShield Gateway Diagnostic (--check) ===");
  console.log(`Self IFace : ${selfInfo.iface} (IP: ${selfInfo.ip || "none"}, GW: ${selfInfo.gateway || "none"})`);
  console.log(`Self MACs  : ${selfInfo.macs.join(", ") || "none"}`);
  console.log(`Hotspot IF : ${HOTSPOT_IFACE}`);
  console.log(`Gateway IP : ${GATEWAY_IP}`);
  console.log(`Supabase   : ${supabaseUrl}`);

  const { macToIp } = readHotspotClients(HOTSPOT_IFACE);
  console.log(`ARP Clients: ${macToIp.size}`);
  for (const [mac, ip] of macToIp.entries()) {
    console.log(`  - ${ip} -> ${mac}`);
  }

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

function ensurePfAnchorInstalled() {
  const mainConf = [
    `scrub-anchor "com.apple/*"`,
    `nat-anchor "com.apple/*"`,
    `rdr-anchor "com.apple/*"`,
    `dummynet-anchor "com.apple/*"`,
    `dummynet-anchor "${PF_ANCHOR_NAME}"`,
    `anchor "com.apple/*"`,
    `anchor "${PF_ANCHOR_NAME}"`,
    `load anchor "com.apple" from "/etc/pf.anchors/com.apple"`
  ].join("\n") + "\n";

  fs.writeFileSync(MAIN_PF_CONF_PATH, mainConf, "utf8");
  execSync("pfctl -e 2>/dev/null || true");
  const currentRules = execSync("pfctl -sr 2>/dev/null || true", { encoding: "utf8" });
  if (!currentRules.includes(`anchor "${PF_ANCHOR_NAME}"`)) {
    execSync(`pfctl -f ${MAIN_PF_CONF_PATH} 2>/dev/null`);
  }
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
      const reqUrl = new URL(req.url || "/", `http://${req.headers.host || `${GATEWAY_IP}:8787`}`);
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
        const { ipToMac } = readHotspotClients(HOTSPOT_IFACE);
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
    console.log(`MAC Helper : http://${GATEWAY_IP}:8787/`);
    console.log(`Portal     : http://${GATEWAY_IP}:8787/portal`);
    console.log(`Admin      : http://localhost:8787/admin`);
    console.log(
      `Policy API : ${
        process.env.NEXTDNS_API_KEY
          ? "Local patched netlify/functions/policy.js"
          : `Proxied to ${PORTAL_URL}/.netlify/functions/policy`
      }`
    );
  });
}

const tetherHitsByIp = new Map();
const tetherSuspectedIps = new Set();
let tcpdumpProc = null;

function startTetherWatcher() {
  try {
    tcpdumpProc = spawn(
      "tcpdump",
      ["-i", HOTSPOT_IFACE, "-n", "-l", "-v", "ip and not dst net 224.0.0.0/4 and not broadcast"],
      { stdio: ["ignore", "pipe", "ignore"] }
    );
  } catch {
    tcpdumpProc = null;
    return;
  }

  let buffer = "";
  let pendingTtl = null;

  tcpdumpProc.stdout.on("data", (chunk) => {
    buffer += chunk.toString("utf8");
    const lines = buffer.split("\n");
    buffer = lines.pop() || "";

    for (const line of lines) {
      const ttlMatch = line.match(/\bttl\s+(\d+)\b/i);
      if (ttlMatch) {
        pendingTtl = Number(ttlMatch[1]);
        continue;
      }

      const pktMatch = line.match(/^\s+(\d+\.\d+\.\d+\.\d+)(?:\.\d+)?\s+>/);
      if (pktMatch) {
        const srcIp = pktMatch[1];
        if (pendingTtl !== null && srcIp !== GATEWAY_IP && [62, 63, 126, 127].includes(pendingTtl)) {
          const hits = (tetherHitsByIp.get(srcIp) || 0) + 1;
          tetherHitsByIp.set(srcIp, hits);
          if (hits >= 3) {
            tetherSuspectedIps.add(srcIp);
          }
        }
        pendingTtl = null;
      }
    }
  });

  tcpdumpProc.on("error", () => {
    tcpdumpProc = null;
  });
}

const cachedWalledGardenIps = new Set([
  "45.90.28.0/24",
  "45.90.30.0/24",
  "2a07:a8c0::/32",
  "2a07:a8c1::/32"
]);
let lastWalledGardenResolveAt = 0;

async function resolveWalledGardenIps(selfGateway = null) {
  if (selfGateway) cachedWalledGardenIps.add(selfGateway);
  const now = Date.now();
  if (now - lastWalledGardenResolveAt < WALLED_GARDEN_TTL_MS && cachedWalledGardenIps.size > 4) {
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

function readPfLabelBytes() {
  const usageByIp = new Map();
  try {
    const out = execSync(`pfctl -a ${PF_ANCHOR_NAME} -sl 2>/dev/null || true`, { encoding: "utf8" });
    for (const line of out.split("\n")) {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 4) continue;
      const m = parts[0].match(/^ss_(?:down|up)_([\d.]+)$/);
      if (m) usageByIp.set(m[1], (usageByIp.get(m[1]) || 0) + (Number(parts[3]) || 0));
    }
  } catch {}
  return usageByIp;
}

const lastSeenKernelBytes = new Map();
const lastPipeRates = new Map();
const lastHeartbeatById = new Map();
let previousApprovedIps = new Set();
let selfWasApproved = false;
let lastAnchorConf = "";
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
      execSync("dscacheutil -flushcache 2>/dev/null || true; killall -HUP mDNSResponder 2>/dev/null || true; killall mDNSResponder 2>/dev/null || true", { stdio: "ignore" });
      console.log(`[DNS Flush] Active unblocks changed -> flushed macOS DNS cache (${key || "none"})`);
    }
    lastApprovedDomainsKey = key;
  } catch {}
}

async function syncGateway() {
  const selfInfo = detectSelfInterface();
  const hotspotActive = isInterfaceActive(HOTSPOT_IFACE);
  const { macToIp } = hotspotActive ? readHotspotClients(HOTSPOT_IFACE) : { macToIp: new Map() };
  const kernelBytesMap = readPfLabelBytes();

  const unblocksPromise = fetch(
    `${supabaseUrl}/rest/v1/unblock_requests?select=domain,status,expires_at&status=eq.approved`,
    { headers: SB_HEADERS }
  ).catch(() => null);

  const res = await fetch(`${supabaseUrl}/rest/v1/registered_devices?select=*`, { headers: SB_HEADERS });
  const devices = await res.json();
  await syncDnsCacheIfUnblocksChanged(unblocksPromise);
  if (!Array.isArray(devices)) return;

  const approvedClients = [];
  const tetherBlockedDevices = [];
  let selfPolicy = null;

  for (const dev of devices) {
    const mac = normalizeMac(dev.mac_address);
    const isSelfDevice = Boolean(selfInfo.ip && selfInfo.macs.includes(mac));
    const liveIp = isSelfDevice ? selfInfo.ip : (hotspotActive ? macToIp.get(mac) || null : null);
    let usedMb = Number(dev.used_mb || 0);
    const quotaMb = Number(dev.quota_mb || 3072);
    let isThrottled = Boolean(dev.is_throttled);
    let needsPatch = false;
    const patch = {};

    if (liveIp && dev.last_ip !== liveIp) {
      patch.last_ip = liveIp;
      patch.last_seen = new Date().toISOString();
      needsPatch = true;
    } else if (!liveIp && dev.last_ip !== null) {
      patch.last_ip = null;
      needsPatch = true;
    }

    if (liveIp && tetherSuspectedIps.has(liveIp) && !dev.tether_suspected) {
      patch.tether_suspected = true;
      needsPatch = true;
    }

    if (liveIp && kernelBytesMap.has(liveIp)) {
      const currentTotal = kernelBytesMap.get(liveIp);
      const prevTotal = lastSeenKernelBytes.get(liveIp) || 0;
      const deltaBytes = currentTotal >= prevTotal ? currentTotal - prevTotal : currentTotal;
      lastSeenKernelBytes.set(liveIp, currentTotal);

      if (deltaBytes > 0) {
        usedMb = Number((usedMb + deltaBytes / (1024 * 1024)).toFixed(3));
        patch.used_mb = usedMb;
        needsPatch = true;
      }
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

    const isTetherSuspected = Boolean(dev.tether_suspected) || Boolean(liveIp && tetherSuspectedIps.has(liveIp));
    const blockedByTether = isTetherSuspected && dev.tether_policy === "block";

    if (isSelfDevice) {
      selfPolicy = {
        mac,
        ip: selfInfo.ip,
        iface: selfInfo.iface,
        status: dev.status,
        blockedByTether,
        speedMbps: isThrottled ? 0.5 : Number(dev.speed_limit_mbps || 5),
        usedMb,
        quotaMb
      };
    } else if (dev.status === "approved" && liveIp) {
      if (blockedByTether) {
        tetherBlockedDevices.push(`${liveIp} (${mac})`);
      } else {
        approvedClients.push({
          mac,
          ip: liveIp,
          speedMbps: isThrottled ? 0.5 : Number(dev.speed_limit_mbps || 5),
          usedMb,
          quotaMb
        });
      }
    }
  }

  approvedClients.sort((a, b) => a.ip.localeCompare(b.ip));

  const currentApprovedIps = new Set(approvedClients.map((c) => c.ip));
  for (const oldIp of previousApprovedIps) {
    if (!currentApprovedIps.has(oldIp)) {
      try {
        execSync(`pfctl -k ${oldIp} 2>/dev/null || true`, { stdio: "ignore" });
      } catch {}
    }
  }
  previousApprovedIps = currentApprovedIps;

  const walledGardenEntries = await resolveWalledGardenIps(selfInfo.gateway);
  const tableLines = [`table <ss_wg> const { ${walledGardenEntries.join(", ")} }`];
  const dummynetLines = [];
  const filterLines = [];

  if (selfPolicy) {
    const selfAllowedNow = selfPolicy.status === "approved" && !selfPolicy.blockedByTether;
    if (selfWasApproved && !selfAllowedNow) {
      try {
        execSync(`pfctl -k ${selfPolicy.ip} 2>/dev/null || true`, { stdio: "ignore" });
      } catch {}
    }
    selfWasApproved = selfAllowedNow;

    filterLines.push(
      `pass quick on ${selfPolicy.iface} proto udp from any port 67:68 to any port 67:68`,
      `pass quick on ${selfPolicy.iface} proto { tcp udp } from any to any port 53`,
      `pass quick on ${selfPolicy.iface} from any to <ss_wg>`,
      `pass quick on ${selfPolicy.iface} from <ss_wg> to any`
    );

    if (selfAllowedNow) {
      const kbitRate = Math.max(128, Math.round(selfPolicy.speedMbps * 1000));
      if (lastPipeRates.get(100) !== kbitRate) {
        execSync(`dnctl pipe 100 config bw ${kbitRate}Kbit/s`, { stdio: "ignore" });
        lastPipeRates.set(100, kbitRate);
      }
      if (lastPipeRates.get(200) !== kbitRate) {
        execSync(`dnctl pipe 200 config bw ${kbitRate}Kbit/s`, { stdio: "ignore" });
        lastPipeRates.set(200, kbitRate);
      }
      dummynetLines.push(
        `dummynet out quick on ${selfPolicy.iface} from any to !<ss_wg> pipe 200`,
        `dummynet in quick on ${selfPolicy.iface} from !<ss_wg> to any pipe 100`
      );
      filterLines.push(
        `pass out quick on ${selfPolicy.iface} from any to !<ss_wg> label "ss_up_${selfPolicy.ip}"`,
        `pass in quick on ${selfPolicy.iface} from !<ss_wg> to any label "ss_down_${selfPolicy.ip}"`
      );
    } else {
      filterLines.push(
        `block drop out quick on ${selfPolicy.iface} from any to !<ss_wg>`,
        `block drop in quick on ${selfPolicy.iface} from !<ss_wg> to any`
      );
    }
  } else {
    selfWasApproved = false;
  }

  filterLines.push(
    `pass quick on ${HOTSPOT_IFACE} proto udp from any port 67:68 to any port 67:68`,
    `pass quick on ${HOTSPOT_IFACE} proto { tcp udp } from any to any port 53`,
    `pass quick on ${HOTSPOT_IFACE} proto tcp from any to ${GATEWAY_IP} port 8787`,
    `pass quick on ${HOTSPOT_IFACE} proto tcp from ${GATEWAY_IP} port 8787 to any`,
    `pass quick on ${HOTSPOT_IFACE} from any to <ss_wg>`,
    `pass quick on ${HOTSPOT_IFACE} from <ss_wg> to any`
  );

  approvedClients.forEach((client, idx) => {
    const downPipe = 101 + idx;
    const upPipe = 201 + idx;
    const kbitRate = Math.max(128, Math.round(client.speedMbps * 1000));

    if (lastPipeRates.get(downPipe) !== kbitRate) {
      execSync(`dnctl pipe ${downPipe} config bw ${kbitRate}Kbit/s`, { stdio: "ignore" });
      lastPipeRates.set(downPipe, kbitRate);
    }
    if (lastPipeRates.get(upPipe) !== kbitRate) {
      execSync(`dnctl pipe ${upPipe} config bw ${kbitRate}Kbit/s`, { stdio: "ignore" });
      lastPipeRates.set(upPipe, kbitRate);
    }

    dummynetLines.push(
      `dummynet in quick on ${HOTSPOT_IFACE} from ${client.ip} to any pipe ${upPipe}`,
      `dummynet out quick on ${HOTSPOT_IFACE} from any to ${client.ip} pipe ${downPipe}`
    );
    filterLines.push(
      `pass in quick on ${HOTSPOT_IFACE} from ${client.ip} to any label "ss_up_${client.ip}"`,
      `pass out quick on ${HOTSPOT_IFACE} from any to ${client.ip} label "ss_down_${client.ip}"`
    );
  });

  filterLines.push(`block drop in quick on ${HOTSPOT_IFACE} from any to any`);

  const anchorConf = [...tableLines, ...dummynetLines, ...filterLines].join("\n") + "\n";
  if (anchorConf !== lastAnchorConf) {
    fs.writeFileSync(ANCHOR_PF_CONF_PATH, anchorConf, "utf8");
    execSync(`pfctl -a ${PF_ANCHOR_NAME} -f ${ANCHOR_PF_CONF_PATH} 2>/dev/null`);
    lastSeenKernelBytes.clear();
    lastAnchorConf = anchorConf;
  }

  const parts = [];
  if (selfPolicy) {
    const selfAllowedNow = selfPolicy.status === "approved" && !selfPolicy.blockedByTether;
    parts.push(
      selfAllowedNow
        ? `SELF(${selfPolicy.iface}): ${selfPolicy.ip} -> ${selfPolicy.speedMbps} Mbps [${selfPolicy.usedMb.toFixed(1)}/${selfPolicy.quotaMb} MB]`
        : `SELF(${selfPolicy.iface}): ${selfPolicy.ip} BLOCKED (${selfPolicy.status})`
    );
  }
  if (approvedClients.length) {
    parts.push(
      approvedClients.map((c) => `${c.ip} (${c.mac}) -> ${c.speedMbps} Mbps [${c.usedMb.toFixed(1)}/${c.quotaMb} MB]`).join(" | ")
    );
  } else {
    parts.push(`[${HOTSPOT_IFACE}] ARP:${macToIp.size}`);
  }
  if (tetherBlockedDevices.length) {
    parts.push(`TETHER BLOCKED: ${tetherBlockedDevices.join(", ")}`);
  }
  console.log(`[${new Date().toLocaleTimeString()}] ${parts.join(" | ")}`);
}

function cleanup() {
  try {
    if (tcpdumpProc) tcpdumpProc.kill("SIGTERM");
  } catch {}
  try {
    execSync("dnctl -q flush 2>/dev/null || true");
    execSync(`pfctl -a ${PF_ANCHOR_NAME} -F all 2>/dev/null || true`);
    if (fs.existsSync(ANCHOR_PF_CONF_PATH)) fs.unlinkSync(ANCHOR_PF_CONF_PATH);
    if (fs.existsSync(MAIN_PF_CONF_PATH)) fs.unlinkSync(MAIN_PF_CONF_PATH);
  } catch {}
  process.exit(0);
}

process.on("SIGINT", cleanup);
process.on("SIGTERM", cleanup);

if (isServeOnly) {
  console.log("=== StudyShield Local Portal Server (--serve-only) ===");
  startLocalPortalServer();
} else {
  console.log("=== StudyShield Real-Time Gateway Agent ===");
  ensurePfAnchorInstalled();
  startLocalPortalServer();
  startTetherWatcher();
  setInterval(() => syncGateway().catch((err) => console.error("[Sync Error]", err.message)), POLL_INTERVAL_MS);
  syncGateway().catch((err) => console.error("[Startup Sync Error]", err.message));
}
