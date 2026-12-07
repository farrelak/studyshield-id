#!/usr/bin/env node
import { execSync, spawn } from "node:child_process";
import dgram from "node:dgram";
import dns from "node:dns/promises";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_BLOCKED_DOMAINS,
  SAFETY_ALLOWED_DOMAINS,
  buildDnsNxdomainResponse,
  buildDnsSinkholeResponse,
  cleanHost,
  createDnsProxyController,
  encodeDnsQueryPacket,
  extractIpv4AnswersFromDns,
  hasZeroIpv4Answer,
  matchesDomainSet,
  parseDnsQuery
} from "./dns-proxy.mjs";
import { CA_CERT_PATH, ensureMacSystemTrustCa, startHttpsRedirectServer } from "./https-redirector.mjs";
import {
  addWalledGardenIpToPf,
  applyPfAnchor,
  buildMainPfConf,
  buildPfAnchorConf,
  ensurePfAnchorInstalled,
  flushAllPf,
  getBridgeMembers,
  killPfStates,
  readPfDiagnostics,
  readPfLabelBytes
} from "./pf-firewall.mjs";
import { startLocalPortalServer } from "./portal-server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENV_LOCAL_PATH = path.resolve(__dirname, "../../.env.local");
const require = createRequire(import.meta.url);
const { handler: policyHandler } = require("../../netlify/functions/policy.js");

const STATUS_JSON_PATH = "/tmp/studyshield_status.json";
const POLL_INTERVAL_MS = 3000;
const WALLED_GARDEN_TTL_MS = 60000;
const PORTAL_URL = "https://studyshield-id.netlify.app";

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

loadEnvLocalFile();

const supabaseUrl = (process.env.SUPABASE_URL || "https://szcrgwpuxbbsaejtucvi.supabase.co").replace(/\/+$/, "");
const supabaseKey = (process.env.SUPABASE_SERVICE_KEY || "").trim();
const isCheckMode = process.argv.includes("--check");
const isServeOnly = process.argv.includes("--serve-only");
const isTestDnsMode = process.argv.includes("--test-dns");
const isDnsOnlyMode = process.argv.includes("--dns-only");
const isSelfMode = process.argv.includes("--self");
const enableHttpsRedirect = !process.argv.includes("--no-https-redirect");
const HOSTS_FILE_PATH = "/etc/hosts";
const HOSTS_BEGIN_MARKER = "# BEGIN STUDYSHIELD-SELF";
const HOSTS_END_MARKER = "# END STUDYSHIELD-SELF";

function isPlaceholderKey(val) {
  if (!val) return true;
  if (/^<.*>$/.test(val)) return true;
  if (val.includes("YOUR_SUPABASE_SERVICE_KEY")) return true;
  return false;
}

if (!isServeOnly && !isTestDnsMode && isPlaceholderKey(supabaseKey)) {
  console.error("ERROR: Missing or placeholder SUPABASE_SERVICE_KEY.");
  console.error("Get your real 'sb_secret_...' Service Role key from Supabase Dashboard -> Project Settings -> API Keys.");
  console.error(`Save it once in ${ENV_LOCAL_PATH} as:`);
  console.error("  SUPABASE_SERVICE_KEY=sb_secret_...");
  console.error(`Or run: sudo SUPABASE_SERVICE_KEY='sb_secret_...' node ${path.join(__dirname, "gateway-agent.mjs")}`);
  process.exit(1);
}

const SB_HEADERS = {
  apikey: supabaseKey,
  Authorization: `Bearer ${supabaseKey}`,
  "Content-Type": "application/json"
};

function normalizeMac(mac) {
  return String(mac || "")
    .trim()
    .split(":")
    .map((part) => part.padStart(2, "0").toUpperCase())
    .join(":");
}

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
let gatewayIp = getGatewayIp(HOTSPOT_IFACE);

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
        if (ip !== gatewayIp && !ip.endsWith(".255")) {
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
  console.log(`Gateway IP : ${gatewayIp}`);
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

const SAFETY_ALLOWED_SET = new Set(SAFETY_ALLOWED_DOMAINS.map(cleanHost));
let activeBlockedDomains = new Set(DEFAULT_BLOCKED_DOMAINS.map(cleanHost));
let activeAllowedDomains = new Set(SAFETY_ALLOWED_SET);
let cachedNextDnsDenylist = [];
let cachedNextDnsAllowlist = [];
let lastNextDnsFetchAt = 0;
let hasLiveNextDns = false;
let liveApprovedIps = new Set();
let lastHotspotDiagKey = "";

const counters = {
  dnsQueriesTotal: 0,
  dnsSinkholeHits: 0,
  dnsUpstreamForwards: 0,
  captiveRedirects: 0,
  dnsHttpRedirects: 0,
  httpsRedirects: 0
};
let httpPortalServer = null;
let selfHttpRedirectServer = null;
let httpsRedirectServer = null;
const recentEvents = [];

function recordEvent(kind, detail) {
  recentEvents.push({ at: new Date().toISOString(), kind, detail });
  if (recentEvents.length > 25) recentEvents.shift();
}

function isDomainBlocked(hostname) {
  const host = cleanHost(hostname);
  if (!host) return false;
  if (matchesDomainSet(host, SAFETY_ALLOWED_SET)) return false;
  if (matchesDomainSet(host, activeAllowedDomains)) return false;
  return matchesDomainSet(host, activeBlockedDomains);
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

const dnsProxy = createDnsProxyController({
  getGatewayIp: () => gatewayIp,
  isHotspotActive: () => isInterfaceActive(HOTSPOT_IFACE),
  isDomainBlocked,
  onWalledGardenIp: (ip) => {
    if (!cachedWalledGardenIps.has(ip)) {
      cachedWalledGardenIps.add(ip);
      addWalledGardenIpToPf(ip);
    }
  },
  counters,
  recordEvent
});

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
        if (pendingTtl !== null && srcIp !== gatewayIp && [62, 63, 126, 127].includes(pendingTtl)) {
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

const lastSeenKernelBytes = new Map();
const lastPipeRates = new Map();
const lastHeartbeatById = new Map();
let previousApprovedIps = new Set();
let selfWasApproved = false;
let lastAnchorConf = "";
let lastApprovedDomainsKey = null;

async function syncPolicyDomains(approvedUnblockRows, rulesPromise) {
  const now = Date.now();
  if (now - lastNextDnsFetchAt >= 60000) {
    try {
      let ndJson = null;
      if (process.env.NEXTDNS_API_KEY) {
        process.env.NEXTDNS_PROFILE_ID = process.env.NEXTDNS_PROFILE_ID || "7c8b39";
        const res = await policyHandler({ httpMethod: "GET", headers: {} });
        ndJson = JSON.parse(res.body || "{}");
      } else {
        const res = await fetch(`${PORTAL_URL}/.netlify/functions/policy?t=${now}`, {
          signal: AbortSignal.timeout(4000)
        });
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
  try {
    const rRes = await rulesPromise;
    if (rRes && rRes.ok) {
      const parsed = await rRes.json();
      if (Array.isArray(parsed)) policyRules = parsed;
    }
  } catch {}

  const nextBlocked = new Set();
  for (const d of cachedNextDnsDenylist) nextBlocked.add(d);
  for (const rule of policyRules) {
    if (hasLiveNextDns && rule.rule_key === "custom_nextdns") continue;
    if (rule.is_blocked && Array.isArray(rule.domains)) {
      for (const d of rule.domains) {
        const cleaned = cleanHost(d);
        if (cleaned) nextBlocked.add(cleaned);
      }
    }
  }
  if (nextBlocked.size === 0) {
    for (const d of DEFAULT_BLOCKED_DOMAINS) nextBlocked.add(cleanHost(d));
  }

  const nextAllowed = new Set(SAFETY_ALLOWED_SET);
  for (const d of cachedNextDnsAllowlist) nextAllowed.add(d);
  for (const row of approvedUnblockRows) {
    if (!row.expires_at || new Date(row.expires_at).getTime() > now) {
      const cleaned = cleanHost(row.domain);
      if (cleaned) nextAllowed.add(cleaned);
    }
  }

  activeBlockedDomains = nextBlocked;
  activeAllowedDomains = nextAllowed;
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
      execSync("dscacheutil -flushcache 2>/dev/null || true; killall -HUP mDNSResponder 2>/dev/null || true; killall mDNSResponder 2>/dev/null || true", { stdio: "ignore" });
      console.log(`[DNS Flush] Active unblocks changed -> flushed macOS DNS cache (${key || "none"})`);
    }
    lastApprovedDomainsKey = key;
    return rows;
  } catch {
    return [];
  }
}

async function syncGateway() {
  const selfInfo = detectSelfInterface();
  const hotspotActive = isInterfaceActive(HOTSPOT_IFACE);
  let hotspotMembers = [];

  if (hotspotActive) {
    gatewayIp = getGatewayIp(HOTSPOT_IFACE);
    dnsProxy.ensureHotspotSocket(gatewayIp);
    try {
      const fwd = execSync("sysctl -n net.inet.ip.forwarding 2>/dev/null || true", { encoding: "utf8" }).trim();
      if (fwd === "0") {
        execSync("sysctl -w net.inet.ip.forwarding=1 2>/dev/null || true", { stdio: "ignore" });
        console.log(`[Gateway] Enabled net.inet.ip.forwarding=1 for ${HOTSPOT_IFACE}`);
      }
    } catch {}
    hotspotMembers = getBridgeMembers(HOTSPOT_IFACE);
    const diagKey = `${gatewayIp}:${hotspotMembers.join(",")}`;
    if (diagKey !== lastHotspotDiagKey) {
      lastHotspotDiagKey = diagKey;
      console.log(`[Hotspot] ${HOTSPOT_IFACE} (${gatewayIp}) members: ${hotspotMembers.join(", ") || "none"}`);
      if (!hotspotMembers.includes("ap1") && hotspotMembers.length === 0) {
        console.warn(`[Hotspot Warning] ${HOTSPOT_IFACE} has no member interfaces yet.`);
      }
    }
  } else if (dnsProxy.closeHotspotSocket()) {
    lastHotspotDiagKey = "";
  }

  const { macToIp } = hotspotActive ? readHotspotClients(HOTSPOT_IFACE) : { macToIp: new Map() };
  const kernelBytesMap = readPfLabelBytes();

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
      killPfStates(oldIp);
    }
  }
  previousApprovedIps = currentApprovedIps;
  liveApprovedIps = currentApprovedIps;

  const walledGardenEntries = await resolveWalledGardenIps(selfInfo.gateway);

  if (selfPolicy) {
    const selfAllowedNow = selfPolicy.status === "approved" && !selfPolicy.blockedByTether;
    selfPolicy.allowedNow = selfAllowedNow;
    if (selfWasApproved && !selfAllowedNow) {
      killPfStates(selfPolicy.ip);
    }
    selfWasApproved = selfAllowedNow;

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
    }
  } else {
    selfWasApproved = false;
  }

  if (!isDnsOnlyMode) {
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
    });
  }

  const anchorConf = buildPfAnchorConf({
    selfPolicy,
    approvedClients,
    walledGardenEntries,
    hotspotIface: HOTSPOT_IFACE,
    currentGatewayIp: gatewayIp,
    upstreamIface: selfInfo.iface,
    dnsOnly: isDnsOnlyMode,
    httpsRedirect: enableHttpsRedirect
  });
  if (anchorConf !== lastAnchorConf) {
    const isFirstAnchorLoad = !lastAnchorConf;
    applyPfAnchor(anchorConf, { hotspotActive, gatewayIp, flushSubnetOnFirstLoad: isFirstAnchorLoad });
    lastSeenKernelBytes.clear();
    lastAnchorConf = anchorConf;
    console.log(
      `[PF Active] Loaded studyshield anchor (${isDnsOnlyMode ? "DNS-ONLY" : "FULL-NAC"}) on ${HOTSPOT_IFACE} (${gatewayIp}) via NAT ${selfInfo.iface} [${approvedClients.length} approved, ${walledGardenEntries.length} walled-garden entries]`
    );
  }

  try {
    const { pfNatVerbose, pfRulesVerbose, activeClientStates } = readPfDiagnostics(gatewayIp);
    const statusSnapshot = {
      updatedAt: new Date().toISOString(),
      pid: process.pid,
      mode: isDnsOnlyMode ? "dns-only" : "full-nac",
      hotspotActive,
      hotspotIface: HOTSPOT_IFACE,
      gatewayIp,
      upstreamIface: selfInfo.iface || null,
      bridgeMembers: hotspotMembers,
      arpClients: [...macToIp.entries()].map(([mac, ip]) => ({ mac, ip })),
      approvedClients: approvedClients.map((c) => ({ mac: c.mac, ip: c.ip, speedMbps: c.speedMbps, usedMb: c.usedMb, quotaMb: c.quotaMb })),
      activeBlockedDomains: [...activeBlockedDomains].sort(),
      counters,
      recentEvents,
      activeClientStates,
      pfNatVerbose,
      pfRulesVerbose
    };
    fs.writeFileSync(STATUS_JSON_PATH, JSON.stringify(statusSnapshot, null, 2), { encoding: "utf8", mode: 0o644 });
  } catch {}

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

function flushMacDnsCache() {
  try {
    execSync(
      "dscacheutil -flushcache 2>/dev/null || true; killall -HUP mDNSResponder 2>/dev/null || true; killall mDNSResponder 2>/dev/null || true",
      { stdio: "ignore" }
    );
  } catch {}
}

function buildSelfHostsBlock(blockedDomains, allowedDomains) {
  const lines = [];
  for (const raw of [...blockedDomains].sort()) {
    const d = cleanHost(raw);
    if (!d) continue;
    if (matchesDomainSet(d, SAFETY_ALLOWED_SET) || matchesDomainSet(d, allowedDomains)) continue;
    const names = [d, `www.${d}`];
    if (d === "steampowered.com") names.push("store.steampowered.com");
    if (d === "tiktok.com") names.push("m.tiktok.com");
    if (d === "youtube.com") names.push("m.youtube.com");
    lines.push(`127.0.0.1 ${[...new Set(names)].join(" ")}`);
  }
  if (lines.length === 0) return "";
  return `${HOSTS_BEGIN_MARKER}\n${lines.join("\n")}\n${HOSTS_END_MARKER}\n`;
}

function stripHostsStudyShieldSection(content) {
  return String(content || "").replace(/# BEGIN STUDYSHIELD-SELF[\s\S]*?# END STUDYSHIELD-SELF\r?\n?/g, "");
}

function applyHostsBlock(hostsFilePath, blockText) {
  const current = fs.existsSync(hostsFilePath) ? fs.readFileSync(hostsFilePath, "utf8") : "";
  const cleaned = stripHostsStudyShieldSection(current);
  const sep = blockText && cleaned && !cleaned.endsWith("\n") ? "\n" : "";
  const next = cleaned + sep + (blockText || "");
  if (next === current) return false;
  fs.writeFileSync(hostsFilePath, next, "utf8");
  return true;
}

function removeHostsBlock(hostsFilePath) {
  if (!fs.existsSync(hostsFilePath)) return false;
  const current = fs.readFileSync(hostsFilePath, "utf8");
  const next = stripHostsStudyShieldSection(current);
  if (next === current) return false;
  fs.writeFileSync(hostsFilePath, next, "utf8");
  return true;
}

let lastSelfLogKey = "";

async function syncSelfMode() {
  const unblocksPromise = fetch(
    `${supabaseUrl}/rest/v1/unblock_requests?select=domain,status,expires_at&status=eq.approved`,
    { headers: SB_HEADERS }
  ).catch(() => null);
  const rulesPromise = fetch(
    `${supabaseUrl}/rest/v1/policy_rules?select=rule_key,domains,is_blocked`,
    { headers: SB_HEADERS }
  ).catch(() => null);

  const approvedUnblockRows = await syncDnsCacheIfUnblocksChanged(unblocksPromise);
  await syncPolicyDomains(approvedUnblockRows, rulesPromise);

  const blockText = buildSelfHostsBlock(activeBlockedDomains, activeAllowedDomains);
  const changed = applyHostsBlock(HOSTS_FILE_PATH, blockText);
  if (changed) {
    flushMacDnsCache();
  }

  const activeExceptions = approvedUnblockRows
    .filter((r) => !r.expires_at || new Date(r.expires_at).getTime() > Date.now())
    .map((r) => cleanHost(r.domain))
    .filter(Boolean);
  const logKey = `${activeBlockedDomains.size}:${activeExceptions.sort().join(",")}`;
  if (changed || logKey !== lastSelfLogKey) {
    lastSelfLogKey = logKey;
    console.log(
      `[Self Mode] Active blocks: ${[...activeBlockedDomains].sort().join(", ")} | Active unblocks: ${activeExceptions.join(", ") || "none"}`
    );
  }
}

function cleanup() {
  try {
    if (tcpdumpProc) tcpdumpProc.kill("SIGTERM");
  } catch {}
  try {
    if (httpPortalServer) httpPortalServer.close();
  } catch {}
  try {
    if (selfHttpRedirectServer) selfHttpRedirectServer.close();
  } catch {}
  try {
    if (httpsRedirectServer) httpsRedirectServer.close();
  } catch {}
  if (isSelfMode) {
    if (removeHostsBlock(HOSTS_FILE_PATH)) {
      flushMacDnsCache();
    }
    console.log("[Self Mode] Restored /etc/hosts and exited cleanly.");
    process.exit(0);
  }
  dnsProxy.closeAll();
  flushAllPf();
  try {
    if (fs.existsSync(STATUS_JSON_PATH)) fs.unlinkSync(STATUS_JSON_PATH);
  } catch {}
  process.exit(0);
}

process.on("SIGINT", cleanup);
process.on("SIGTERM", cleanup);

async function runTestDns() {
  const { strict: assert } = await import("node:assert");

  // 1. Test A query sinkhole packet encoding
  const aQuery = encodeDnsQueryPacket(0x1234, "www.tiktok.com", 1);
  const parsedA = parseDnsQuery(aQuery);
  assert.ok(parsedA && parsedA.qname === "www.tiktok.com" && parsedA.qtype === 1);
  const aReply = buildDnsSinkholeResponse(aQuery, parsedA, "192.168.2.1", 5);
  assert.equal(aReply.readUInt16BE(0), 0x1234);
  assert.equal(aReply.readUInt16BE(2) & 0x000f, 0);
  assert.equal(aReply.readUInt16BE(6), 1);
  const ansOffset = parsedA.questionEnd;
  assert.equal(aReply.readUInt32BE(ansOffset + 6), 5);
  assert.equal(aReply.readUInt16BE(ansOffset + 10), 4);
  const ipStr = [aReply[ansOffset + 12], aReply[ansOffset + 13], aReply[ansOffset + 14], aReply[ansOffset + 15]].join(".");
  assert.equal(ipStr, "192.168.2.1");
  const zeroReply = buildDnsSinkholeResponse(aQuery, parsedA, "0.0.0.0", 5);
  assert.equal(hasZeroIpv4Answer(zeroReply, parsedA.questionEnd), true);
  assert.equal(hasZeroIpv4Answer(aReply, parsedA.questionEnd), false);

  // 2. Test AAAA (28) and HTTPS (65) produce empty NOERROR, and DoH canaries produce NXDOMAIN
  for (const qtype of [28, 65]) {
    const q = encodeDnsQueryPacket(0x5555, "www.tiktok.com", qtype);
    const p = parseDnsQuery(q);
    const rep = buildDnsSinkholeResponse(q, p, "192.168.2.1", 5);
    assert.equal(rep.readUInt16BE(2) & 0x000f, 0);
    assert.equal(rep.readUInt16BE(6), 0);
  }
  const canaryQuery = encodeDnsQueryPacket(0x7777, "mask.icloud.com", 1);
  const parsedCanary = parseDnsQuery(canaryQuery);
  const canaryReply = buildDnsNxdomainResponse(canaryQuery, parsedCanary);
  assert.equal(canaryReply.readUInt16BE(2) & 0x000f, 3);
  assert.equal(canaryReply.readUInt16BE(6), 0);

  // 3. Test domain block/allow matching
  assert.equal(isDomainBlocked("www.tiktok.com"), true);
  assert.equal(isDomainBlocked("captive.apple.com"), false);
  activeAllowedDomains.add("tiktok.com");
  assert.equal(isDomainBlocked("www.tiktok.com"), false);
  activeAllowedDomains.delete("tiktok.com");

  // 4. Validate main PF conf and PF anchor syntax (3 modes: 0 approved, 1 approved + NAT, dnsOnly + NAT)
  const mainPfText = buildMainPfConf('anchor "com.apple/*" all fragment reassemble', 'nat-anchor "com.apple.internet-sharing/*" all');
  const tmpMainPf = "/tmp/studyshield_test_main_pf.conf";
  fs.writeFileSync(tmpMainPf, mainPfText, "utf8");
  execSync(`pfctl -n -f ${tmpMainPf} 2>/dev/null`);
  fs.unlinkSync(tmpMainPf);

  const baseWg = ["45.90.28.0/24", "192.168.2.1"];
  const pfConfigs = [
    buildPfAnchorConf({ selfPolicy: null, approvedClients: [], walledGardenEntries: baseWg, hotspotIface: "bridge100", currentGatewayIp: "192.168.2.1", upstreamIface: "en0", dnsOnly: false, httpsRedirect: true }),
    buildPfAnchorConf({ selfPolicy: null, approvedClients: [{ ip: "192.168.2.5", mac: "AA:BB:CC:DD:EE:FF", speedMbps: 5 }], walledGardenEntries: baseWg, hotspotIface: "bridge100", currentGatewayIp: "192.168.2.1", upstreamIface: "en0", dnsOnly: false, httpsRedirect: true }),
    buildPfAnchorConf({ selfPolicy: null, approvedClients: [], walledGardenEntries: baseWg, hotspotIface: "bridge100", currentGatewayIp: "192.168.2.1", upstreamIface: "en0", dnsOnly: true, httpsRedirect: true }),
    buildPfAnchorConf({ selfPolicy: null, approvedClients: [], walledGardenEntries: baseWg, hotspotIface: "bridge100", currentGatewayIp: "192.168.2.1", upstreamIface: "en0", dnsOnly: true, httpsRedirect: false })
  ];
  for (let i = 0; i < pfConfigs.length; i++) {
    const tmpPf = `/tmp/studyshield_test_pf_${i}.conf`;
    fs.writeFileSync(tmpPf, pfConfigs[i], "utf8");
    execSync(`pfctl -n -f ${tmpPf} 2>/dev/null`);
    fs.unlinkSync(tmpPf);
  }

  // 5. Test Captive Portal, Approved HTTP Sinkhole 302 redirects, HEAD /portal, GET /ca.crt, and GET /api/whoami
  const rawHttpReq = (targetPort, reqPath, hostHeader, method = "GET") =>
    new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: targetPort,
          path: reqPath,
          method,
          headers: { Host: hostHeader }
        },
        (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () =>
            resolve({
              status: res.statusCode,
              location: res.headers.location || "",
              body: Buffer.concat(chunks).toString("utf8")
            })
          );
        }
      );
      req.on("error", reject);
      req.end();
    });

  const srv = startLocalPortalServer({
    port: 0,
    hotspotIface: HOTSPOT_IFACE,
    portalUrl: PORTAL_URL,
    getGatewayIp: () => gatewayIp,
    isDnsOnlyMode,
    readHotspotClients,
    getLiveApprovedIps: () => liveApprovedIps,
    counters,
    recordEvent
  });
  await new Promise((resolve) => srv.once("listening", resolve));
  const port = srv.address().port;
  try {
    const headPortalRes = await rawHttpReq(port, "/portal", "127.0.0.1", "HEAD");
    assert.equal(headPortalRes.status, 200);

    const caRes = await rawHttpReq(port, "/ca.crt", "127.0.0.1", "GET");
    assert.equal(caRes.status, 200);
    assert.ok(caRes.body.includes("-----BEGIN CERTIFICATE-----"), "Missing PEM certificate in /ca.crt");

    const whoamiRes = await rawHttpReq(port, "/api/whoami", "127.0.0.1", "GET");
    assert.equal(whoamiRes.status, 200);
    const whoamiJson = JSON.parse(whoamiRes.body);
    assert.equal(whoamiJson.ok, true);
    assert.equal(whoamiJson.gatewayIp, gatewayIp);

    const capRes = await rawHttpReq(port, "/hotspot-detect.html", "captive.apple.com");
    assert.equal(capRes.status, 302);
    assert.equal(capRes.location, `http://${gatewayIp}:8787/portal?tab=mac&captive=1`);

    liveApprovedIps.add("127.0.0.1");
    liveApprovedIps.add("::1");
    const sinkRes = await rawHttpReq(port, "/", "tiktok.com");
    assert.equal(sinkRes.status, 302);
    assert.equal(sinkRes.location, `${PORTAL_URL}/?domain=tiktok.com`);
  } finally {
    liveApprovedIps.delete("127.0.0.1");
    liveApprovedIps.delete("::1");
    await new Promise((resolve) => srv.close(resolve));
  }

  // 6. Test Campus Root CA strict TLS SNI handshake + HTTPS 302 redirect (www.netflix.com)
  const httpsTestSrv = startHttpsRedirectServer({
    port: 0,
    hotspotIface: HOTSPOT_IFACE,
    portalUrl: PORTAL_URL,
    getGatewayIp: () => gatewayIp,
    isDnsOnlyMode: true,
    readHotspotClients,
    getLiveApprovedIps: () => liveApprovedIps,
    counters,
    recordEvent
  });
  await new Promise((resolve) => httpsTestSrv.once("listening", resolve));
  const httpsTestPort = httpsTestSrv.address().port;
  try {
    const caPem = fs.readFileSync(CA_CERT_PATH, "utf8");
    const tlsRes = await new Promise((resolve, reject) => {
      const req = https.request(
        {
          host: "127.0.0.1",
          port: httpsTestPort,
          path: "/browse",
          method: "GET",
          servername: "www.netflix.com",
          headers: { Host: "www.netflix.com" },
          ca: caPem,
          rejectUnauthorized: true
        },
        (res) => {
          res.resume();
          resolve({ status: res.statusCode, location: res.headers.location || "" });
        }
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(tlsRes.status, 302);
    assert.equal(tlsRes.location, `${PORTAL_URL}/?domain=netflix.com`);
  } finally {
    await new Promise((resolve) => httpsTestSrv.close(resolve));
  }

  // 6. Test live UDP DNS loopback sinkhole roundtrip
  const udpSrv = dgram.createSocket("udp4");
  udpSrv.on("message", (msg, rinfo) => dnsProxy.handleMessage(udpSrv, msg, rinfo));
  await new Promise((resolve) => udpSrv.bind(0, "127.0.0.1", resolve));
  const dnsPort = udpSrv.address().port;
  const udpClient = dgram.createSocket("udp4");
  try {
    const udpReply = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("UDP DNS test timed out")), 2000);
      udpClient.once("message", (reply) => {
        clearTimeout(timer);
        resolve(reply);
      });
      udpClient.send(encodeDnsQueryPacket(0x2468, "tiktok.com", 1), dnsPort, "127.0.0.1");
    });
    const parsedQ = parseDnsQuery(udpReply);
    assert.ok(parsedQ);
    assert.equal(udpReply.readUInt16BE(0), 0x2468);
    assert.equal(udpReply.readUInt16BE(6), 1);
    const ips = extractIpv4AnswersFromDns(udpReply, parsedQ.questionEnd);
    assert.deepEqual(ips, [gatewayIp]);
  } finally {
    try { udpClient.close(); } catch {}
    await new Promise((resolve) => udpSrv.close(resolve));
  }

  // 7. Test --self /etc/hosts marked-block apply and clean restore
  const tmpHosts = "/tmp/studyshield_test_hosts";
  const origHosts = "127.0.0.1 localhost\n::1 localhost\n";
  fs.writeFileSync(tmpHosts, origHosts, "utf8");
  try {
    const testBlock = buildSelfHostsBlock(
      new Set(["netflix.com", "tiktok.com", "studyshield-id.netlify.app"]),
      new Set(["tiktok.com"])
    );
    assert.equal(applyHostsBlock(tmpHosts, testBlock), true);
    const updatedHosts = fs.readFileSync(tmpHosts, "utf8");
    assert.ok(updatedHosts.startsWith(origHosts), "Original /etc/hosts lines not preserved");
    assert.ok(updatedHosts.includes("127.0.0.1 netflix.com www.netflix.com"), "Missing netflix.com sinkhole line");
    assert.ok(!updatedHosts.includes("tiktok.com"), "Allowed exception leaked into hosts block");
    assert.ok(!updatedHosts.includes("studyshield-id.netlify.app"), "Portal domain leaked into hosts block");
    assert.equal(removeHostsBlock(tmpHosts), true);
    assert.equal(fs.readFileSync(tmpHosts, "utf8"), origHosts, "removeHostsBlock did not restore original content");
  } finally {
    try {
      if (fs.existsSync(tmpHosts)) fs.unlinkSync(tmpHosts);
    } catch {}
  }

  console.log("DNS_SINKHOLE_AND_PF_TESTS_OK");
  process.exit(0);
}

const portalServerOpts = {
  port: 8787,
  hotspotIface: HOTSPOT_IFACE,
  portalUrl: PORTAL_URL,
  getGatewayIp: () => gatewayIp,
  isDnsOnlyMode,
  readHotspotClients,
  getLiveApprovedIps: () => liveApprovedIps,
  counters,
  recordEvent
};

if (isTestDnsMode) {
  await runTestDns();
} else if (isServeOnly) {
  console.log("=== StudyShield Local Portal Server (--serve-only) ===");
  httpPortalServer = startLocalPortalServer(portalServerOpts);
} else if (isSelfMode) {
  console.log("=== StudyShield Self-Laptop Mode (--self, Extensionless HTTP + HTTPS Redirect) ===");
  ensureMacSystemTrustCa();
  const selfOpts = {
    ...portalServerOpts,
    getGatewayIp: () => "127.0.0.1",
    bindHost: "127.0.0.1",
    alwaysRedirectToPortal: true
  };
  httpPortalServer = startLocalPortalServer({ ...selfOpts, port: 8787 });
  selfHttpRedirectServer = startLocalPortalServer({ ...selfOpts, port: 80 });
  httpsRedirectServer = startHttpsRedirectServer({ ...selfOpts, port: 443 });
  setInterval(() => syncSelfMode().catch((err) => console.error("[Self Sync Error]", err.message)), POLL_INTERVAL_MS);
  syncSelfMode().catch((err) => console.error("[Self Startup Error]", err.message));
} else {
  console.log(`=== StudyShield Real-Time Gateway Agent (${isDnsOnlyMode ? "DNS-ONLY" : "FULL NAC"}) ===`);
  ensurePfAnchorInstalled();
  httpPortalServer = startLocalPortalServer(portalServerOpts);
  if (enableHttpsRedirect) {
    httpsRedirectServer = startHttpsRedirectServer(portalServerOpts);
  }
  dnsProxy.start();
  startTetherWatcher();
  setInterval(() => syncGateway().catch((err) => console.error("[Sync Error]", err.message)), POLL_INTERVAL_MS);
  syncGateway().catch((err) => console.error("[Startup Sync Error]", err.message));
}
