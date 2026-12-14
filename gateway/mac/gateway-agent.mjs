#!/usr/bin/env node
import { execSync, spawn } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_BLOCKED_DOMAINS,
  SAFETY_ALLOWED_DOMAINS,
  cleanHost,
  createDnsProxyController,
  expandWithCompanionDomains,
  matchesDomainSet
} from "./dns-proxy.mjs";
import { ensureMacSystemTrustCa, startHttpsRedirectServer } from "./https-redirector.mjs";
import {
  addWalledGardenIpToPf,
  applyPfAnchor,
  buildPfAnchorConf,
  ensurePfAnchorInstalled,
  flushAllPf,
  getBridgeMembers,
  killPfStates,
  readPfDiagnostics,
  readPfLabelBytes
} from "./pf-firewall.mjs";
import { startLocalPortalServer } from "./portal-server.mjs";
import {
  DEFAULT_NEXTDNS_PROFILE_ID,
  DEFAULT_SUPABASE_URL,
  ENV_LOCAL_PATH,
  PORTAL_URL,
  createWalledGardenResolver,
  isPlaceholderKey,
  loadEnvLocalFile,
  normalizeMac
} from "../shared.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const { handler: policyHandler } = require("../../netlify/functions/policy.js");

const STATUS_JSON_PATH = "/tmp/studyshield_status.json";
const POLL_INTERVAL_MS = 1000;
const HOSTS_FILE_PATH = "/etc/hosts";
const HOSTS_BEGIN_MARKER = "# BEGIN STUDYSHIELD-SELF";
const HOSTS_END_MARKER = "# END STUDYSHIELD-SELF";

loadEnvLocalFile();

const supabaseUrl = (process.env.SUPABASE_URL || DEFAULT_SUPABASE_URL).replace(/\/+$/, "");
const supabaseKey = (process.env.SUPABASE_SERVICE_KEY || "").trim();
const isCheckMode = process.argv.includes("--check");
const isTestDnsMode = process.argv.includes("--test-dns");
const isDnsOnlyMode = process.argv.includes("--dns-only");
const isSelfMode = process.argv.includes("--self");
const enableSelfHostBlock = !process.argv.includes("--no-self");
const enableHttpsRedirect = !process.argv.includes("--no-https-redirect");

if (!isTestDnsMode && isPlaceholderKey(supabaseKey)) {
  console.error("ERROR: Missing or placeholder SUPABASE_SERVICE_KEY.");
  console.error("Get your real 'sb_secret_...' Service Role key from Supabase Dashboard -> Project Settings -> API Keys.");
  console.error(`Save it once in ${ENV_LOCAL_PATH} as:\n  SUPABASE_SERVICE_KEY=sb_secret_...`);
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
  for (const block of out.split(/\n(?=[a-z0-9]+:)/i)) {
    const m = block.match(/^(bridge\d+):/i);
    if (m && block.includes("status: active") && block.includes("inet ")) return m[1];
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

  return { iface, ip, gateway, macs: [...new Set([hwMac, activeMac].filter(Boolean))] };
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
let activeBlockedDomains = expandWithCompanionDomains(DEFAULT_BLOCKED_DOMAINS);
let activeAllowedDomains = new Set(SAFETY_ALLOWED_SET);
let cachedNextDnsDenylist = [];
let cachedNextDnsAllowlist = [];
let lastNextDnsFetchAt = 0;
let lastPolicyRulesSig = "";
let hasLiveNextDns = false;
let liveApprovedIps = new Set();
let lastHotspotDiagKey = "";
const resolvedDomainIps = new Map();
let previousBlockedDomainIps = new Set();
let isSyncing = false;
let lastStatusDumpAt = 0;
let lastConsoleSummary = "";
let lastConsoleLogAt = 0;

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
let selfHttpV6RedirectServer = null;
let httpsRedirectServer = null;
let selfHttpsRedirectServer = null;
let selfHttpsV6RedirectServer = null;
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

const walledGarden = createWalledGardenResolver({
  supabaseUrl,
  portalUrl: PORTAL_URL,
  initialEntries: ["45.90.28.0/24", "45.90.30.0/24", "2a07:a8c0::/32", "2a07:a8c1::/32"]
});

const dnsProxy = createDnsProxyController({
  getGatewayIp: () => gatewayIp,
  isHotspotActive: () => isInterfaceActive(HOTSPOT_IFACE),
  isDomainBlocked,
  onWalledGardenIp: (ip) => {
    if (!walledGarden.cached.has(ip)) {
      walledGarden.cached.add(ip);
      addWalledGardenIpToPf(ip);
    }
  },
  onResolvedDomainIps: (qname, ips) => {
    const host = cleanHost(qname);
    if (!host || !ips || !ips.length) return;
    if (resolvedDomainIps.size > 2048) resolvedDomainIps.clear();
    let bucket = resolvedDomainIps.get(host);
    if (!bucket) {
      bucket = new Set();
      resolvedDomainIps.set(host, bucket);
    }
    for (const ip of ips) {
      if (ip && ip !== gatewayIp) bucket.add(ip);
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
          if (hits >= 3) tetherSuspectedIps.add(srcIp);
        }
        pendingTtl = null;
      }
    }
  });

  tcpdumpProc.on("error", () => { tcpdumpProc = null; });
}

const lastSeenKernelBytes = new Map();
const lastPipeRates = new Map();
const lastHeartbeatById = new Map();
let previousApprovedIps = new Set();
let selfWasApproved = false;
let lastAnchorConf = "";
let lastApprovedDomainsKey = null;

function flushMacDnsCache() {
  try {
    execSync(
      "dscacheutil -flushcache 2>/dev/null || true; killall -HUP mDNSResponder 2>/dev/null || true; killall mDNSResponder 2>/dev/null || true",
      { stdio: "ignore" }
    );
  } catch {}
}

export function computePolicySets({
  approvedUnblockRows,
  policyRules,
  hasLiveNextDns: liveNextDns,
  hasLivePolicyRules,
  ndDenylist,
  ndAllowlist,
  now = Date.now()
}) {
  const ruleBlockedRaw = new Set();
  const rawBlocked = new Set();
  for (const d of ndDenylist) {
    const cleaned = cleanHost(d);
    if (cleaned) rawBlocked.add(cleaned);
  }
  for (const rule of policyRules) {
    if (rule.is_blocked && Array.isArray(rule.domains)) {
      for (const d of rule.domains) {
        const cleaned = cleanHost(d);
        if (!cleaned) continue;
        ruleBlockedRaw.add(cleaned);
        if (!(liveNextDns && rule.rule_key === "custom_nextdns")) {
          rawBlocked.add(cleaned);
        }
      }
    }
  }
  if (!liveNextDns && !hasLivePolicyRules && rawBlocked.size === 0) {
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
  // Never let a stale 60s NextDNS allowlist cache override an enforced Supabase policy_rules block
  // after a ticket has been revoked or expired!
  for (const d of ndAllowlist) {
    const cleaned = cleanHost(d);
    if (!cleaned) continue;
    if (matchesDomainSet(cleaned, ruleBlockedExpanded) && !matchesDomainSet(cleaned, liveUnblockExpanded)) {
      continue;
    }
    allowed.add(cleaned);
  }
  return { blocked, allowed };
}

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
        const res = await fetch(`${PORTAL_URL}/.netlify/functions/policy?t=${now}`, {
          signal: AbortSignal.timeout(3000)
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

  const { blocked, allowed } = computePolicySets({
    approvedUnblockRows,
    policyRules,
    hasLiveNextDns,
    hasLivePolicyRules,
    ndDenylist: cachedNextDnsDenylist,
    ndAllowlist: cachedNextDnsAllowlist,
    now
  });
  activeBlockedDomains = blocked;
  activeAllowedDomains = allowed;
}

async function syncUnblockFeed(unblocksPromise) {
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
      flushMacDnsCache();
      flushed = true;
      console.log(`[DNS Flush] Active unblocks changed -> flushed macOS DNS cache (${key || "none"})`);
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
      if (hotspotMembers.length === 0) {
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
  const { rows: approvedUnblockRows, flushed } = await syncUnblockFeed(unblocksPromise);
  await syncPolicyDomains(approvedUnblockRows, rulesPromise);
  if (enableSelfHostBlock) {
    const blockText = buildSelfHostsBlock(activeBlockedDomains, activeAllowedDomains);
    const hostsChanged = applyHostsBlock(HOSTS_FILE_PATH, blockText);
    if (hostsChanged && !flushed) flushMacDnsCache();
  }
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
      const gwPrefix = gatewayIp.split(".").slice(0, 3).join(".") + ".";
      const ownedByThisMac = dev.last_ip.startsWith(gwPrefix) || (selfInfo.ip && dev.last_ip === selfInfo.ip);
      const staleAcrossAllGateways = !dev.last_seen || Date.now() - new Date(dev.last_seen).getTime() > 30000;
      if (ownedByThisMac || staleAcrossAllGateways) {
        patch.last_ip = null;
        needsPatch = true;
      }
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
  const newlyApprovedIps = [];
  for (const oldIp of previousApprovedIps) {
    if (!currentApprovedIps.has(oldIp)) killPfStates(oldIp);
  }
  for (const newIp of currentApprovedIps) {
    if (!previousApprovedIps.has(newIp)) newlyApprovedIps.push(newIp);
  }
  previousApprovedIps = currentApprovedIps;
  liveApprovedIps = currentApprovedIps;

  const walledGardenEntries = await walledGarden.resolveIps(selfInfo.gateway);
  const wgExactSet = new Set(walledGardenEntries);
  const currentBlockedDomainIps = new Set();
  for (const [dom, ipSet] of resolvedDomainIps.entries()) {
    if (isDomainBlocked(dom)) {
      for (const ip of ipSet) {
        if (!wgExactSet.has(ip) && ip !== gatewayIp) currentBlockedDomainIps.add(ip);
      }
    }
  }
  const newlyBlockedDomainIps = [];
  for (const ip of currentBlockedDomainIps) {
    if (!previousBlockedDomainIps.has(ip)) newlyBlockedDomainIps.push(ip);
  }
  previousBlockedDomainIps = currentBlockedDomainIps;

  if (selfPolicy) {
    const selfAllowedNow = selfPolicy.status === "approved" && !selfPolicy.blockedByTether;
    selfPolicy.allowedNow = selfAllowedNow;
    if (selfWasApproved && !selfAllowedNow) killPfStates(selfPolicy.ip);
    selfWasApproved = selfAllowedNow;

    if (selfAllowedNow) {
      const kbitRate = Math.max(128, Math.round(selfPolicy.speedMbps * 1000));
      for (const pipeId of [100, 200]) {
        if (lastPipeRates.get(pipeId) !== kbitRate) {
          execSync(`dnctl pipe ${pipeId} config bw ${kbitRate}Kbit/s`, { stdio: "ignore" });
          lastPipeRates.set(pipeId, kbitRate);
        }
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
      for (const pipeId of [downPipe, upPipe]) {
        if (lastPipeRates.get(pipeId) !== kbitRate) {
          execSync(`dnctl pipe ${pipeId} config bw ${kbitRate}Kbit/s`, { stdio: "ignore" });
          lastPipeRates.set(pipeId, kbitRate);
        }
      }
    });
  }

  const anchorConf = buildPfAnchorConf({
    selfPolicy,
    approvedClients,
    walledGardenEntries,
    blockedDomainIps: [...currentBlockedDomainIps],
    hotspotIface: HOTSPOT_IFACE,
    currentGatewayIp: gatewayIp,
    upstreamIface: selfInfo.iface,
    dnsOnly: isDnsOnlyMode,
    httpsRedirect: enableHttpsRedirect
  });
  if (anchorConf !== lastAnchorConf) {
    const isFirstAnchorLoad = !lastAnchorConf;
    applyPfAnchor(anchorConf, { hotspotActive, gatewayIp, flushSubnetOnFirstLoad: isFirstAnchorLoad });
    for (const newIp of newlyApprovedIps) {
      killPfStates(newIp);
    }
    for (const blkIp of newlyBlockedDomainIps) {
      killPfStates(blkIp);
    }
    lastSeenKernelBytes.clear();
    lastAnchorConf = anchorConf;
    console.log(
      `[PF Active] Loaded studyshield anchor (${isDnsOnlyMode ? "DNS-ONLY" : "FULL-NAC"}) on ${HOTSPOT_IFACE} (${gatewayIp}) via NAT ${selfInfo.iface} [${approvedClients.length} approved, ${walledGardenEntries.length} walled-garden entries]`
    );
  }

  const nowMs = Date.now();
  if (nowMs - lastStatusDumpAt >= 3000) {
    lastStatusDumpAt = nowMs;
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
    parts.push(approvedClients.map((c) => `${c.ip} (${c.mac}) -> ${c.speedMbps} Mbps [${c.usedMb.toFixed(1)}/${c.quotaMb} MB]`).join(" | "));
  } else {
    parts.push(`[${HOTSPOT_IFACE}] ARP:${macToIp.size}`);
  }
  if (enableSelfHostBlock) {
    parts.push(`MAC-BROWSER:${activeBlockedDomains.size} blocks`);
  }
  if (tetherBlockedDevices.length) parts.push(`TETHER BLOCKED: ${tetherBlockedDevices.join(", ")}`);
  const summaryLine = parts.join(" | ");
  if (summaryLine !== lastConsoleSummary || nowMs - lastConsoleLogAt >= 3000) {
    lastConsoleSummary = summaryLine;
    lastConsoleLogAt = nowMs;
    console.log(`[${new Date().toLocaleTimeString()}] ${summaryLine}`);
  }
  } finally {
    isSyncing = false;
  }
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
    if (d === "facebook.com") names.push("m.facebook.com");
    if (d === "instagram.com") names.push("m.instagram.com");
    const uniqueNames = [...new Set(names)].join(" ");
    lines.push(`127.0.0.1 ${uniqueNames}`);
    lines.push(`::1 ${uniqueNames}`);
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

  const { rows: approvedUnblockRows, flushed } = await syncUnblockFeed(unblocksPromise);
  await syncPolicyDomains(approvedUnblockRows, rulesPromise);

  const blockText = buildSelfHostsBlock(activeBlockedDomains, activeAllowedDomains);
  const changed = applyHostsBlock(HOSTS_FILE_PATH, blockText);
  if (changed && !flushed) flushMacDnsCache();

  const activeExceptions = approvedUnblockRows
    .filter((r) => !r.expires_at || new Date(r.expires_at).getTime() > Date.now())
    .map((r) => cleanHost(r.domain))
    .filter(Boolean);
  const logKey = `${[...activeBlockedDomains].sort().join(",")}:${activeExceptions.sort().join(",")}`;
  if (changed || logKey !== lastSelfLogKey) {
    lastSelfLogKey = logKey;
    console.log(
      `[Self Mode] Active blocks: ${[...activeBlockedDomains].sort().join(", ") || "none"} | Active unblocks: ${activeExceptions.join(", ") || "none"}`
    );
  }
}

function cleanup() {
  try { if (tcpdumpProc) tcpdumpProc.kill("SIGTERM"); } catch {}
  try { if (httpPortalServer) httpPortalServer.close(); } catch {}
  try { if (selfHttpRedirectServer) selfHttpRedirectServer.close(); } catch {}
  try { if (selfHttpV6RedirectServer) selfHttpV6RedirectServer.close(); } catch {}
  try { if (httpsRedirectServer) httpsRedirectServer.close(); } catch {}
  try { if (selfHttpsRedirectServer) selfHttpsRedirectServer.close(); } catch {}
  try { if (selfHttpsV6RedirectServer) selfHttpsV6RedirectServer.close(); } catch {}
  if (removeHostsBlock(HOSTS_FILE_PATH)) {
    flushMacDnsCache();
  }
  if (isSelfMode) {
    console.log("[Self Mode] Restored /etc/hosts and exited cleanly.");
    process.exit(0);
  }
  dnsProxy.closeAll();
  flushAllPf();
  try { if (fs.existsSync(STATUS_JSON_PATH)) fs.unlinkSync(STATUS_JSON_PATH); } catch {}
  console.log("[Shutdown] Restored /etc/hosts, PF rules, and exited cleanly.");
  process.exit(0);
}

process.on("SIGINT", cleanup);
process.on("SIGTERM", cleanup);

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
  const { runTestDns } = await import("./self-test.mjs");
  await runTestDns({
    hotspotIface: HOTSPOT_IFACE,
    portalUrl: PORTAL_URL,
    getGatewayIp: () => gatewayIp,
    isDnsOnlyMode,
    readHotspotClients,
    getLiveApprovedIps: () => liveApprovedIps,
    isDomainBlocked,
    allowDomainTemporarily: (domain, fn) => {
      activeAllowedDomains.add(domain);
      try { fn(); } finally { activeAllowedDomains.delete(domain); }
    },
    buildSelfHostsBlock,
    applyHostsBlock,
    removeHostsBlock,
    computePolicySets,
    dnsProxy,
    counters,
    recordEvent
  });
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
  selfHttpRedirectServer = startLocalPortalServer({ ...selfOpts, port: 80, quietStartup: true });
  selfHttpV6RedirectServer = startLocalPortalServer({ ...selfOpts, bindHost: "::1", port: 80, quietStartup: true });
  selfHttpsRedirectServer = startHttpsRedirectServer({ ...selfOpts, port: 443 });
  selfHttpsV6RedirectServer = startHttpsRedirectServer({ ...selfOpts, bindHost: "::1", port: 443 });
  setInterval(() => syncSelfMode().catch((err) => console.error("[Self Sync Error]", err.message)), POLL_INTERVAL_MS);
  syncSelfMode().catch((err) => console.error("[Self Startup Error]", err.message));
} else {
  console.log(`=== StudyShield Unified Mac Gateway (${isDnsOnlyMode ? "DNS-ONLY" : "FULL NAC"} + ${enableSelfHostBlock ? "MACBOOK BROWSER + HOTSPOT" : "HOTSPOT ONLY"}) ===`);
  ensurePfAnchorInstalled();
  httpPortalServer = startLocalPortalServer(portalServerOpts);
  if (enableHttpsRedirect) {
    if (enableSelfHostBlock) ensureMacSystemTrustCa();
    httpsRedirectServer = startHttpsRedirectServer(portalServerOpts);
  }
  if (enableSelfHostBlock) {
    const selfLoopbackOpts = {
      ...portalServerOpts,
      getGatewayIp: () => "127.0.0.1",
      bindHost: "127.0.0.1",
      alwaysRedirectToPortal: true,
      quietStartup: true
    };
    selfHttpRedirectServer = startLocalPortalServer({ ...selfLoopbackOpts, port: 80 });
    selfHttpV6RedirectServer = startLocalPortalServer({ ...selfLoopbackOpts, bindHost: "::1", port: 80 });
    if (enableHttpsRedirect) {
      selfHttpsRedirectServer = startHttpsRedirectServer({ ...selfLoopbackOpts, port: 443 });
      selfHttpsV6RedirectServer = startHttpsRedirectServer({ ...selfLoopbackOpts, bindHost: "::1", port: 443 });
    }
  }
  dnsProxy.start();
  startTetherWatcher();
  setInterval(() => syncGateway().catch((err) => console.error("[Sync Error]", err.message)), POLL_INTERVAL_MS);
  syncGateway().catch((err) => console.error("[Startup Sync Error]", err.message));
}
