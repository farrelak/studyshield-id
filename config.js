#!/usr/bin/env node
import { execSync } from "node:child_process";
import fs from "node:fs";
import dns from "node:dns/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PF_CONF_PATH = "/tmp/studyshield_pf.conf";
const POLL_INTERVAL_MS = 3000;

// 1. Read Supabase URL & Key directly from config.js
function loadConfig() {
  const cfgPath = path.join(__dirname, "config.js");
  const raw = fs.readFileSync(cfgPath, "utf8");
  const urlMatch = raw.match(/SUPABASE_URL:\s*"([^"]+)"/);
  const keyMatch = raw.match(/SUPABASE_ANON_KEY:\s*"([^"]+)"/);
  if (!urlMatch || !keyMatch) {
    throw new Error("Could not read SUPABASE_URL / SUPABASE_ANON_KEY from config.js");
  }
  return { supabaseUrl: urlMatch[1], supabaseKey: keyMatch[1] };
}

const { supabaseUrl, supabaseKey } = loadConfig();
const SB_HEADERS = {
  apikey: supabaseKey,
  Authorization: `Bearer ${supabaseKey}`,
  "Content-Type": "application/json"
};

// 2. Auto-detect macOS Internet Sharing bridge interface (e.g. bridge100)
function detectHotspotInterface() {
  if (process.argv[2]) return process.argv[2];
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

const HOTSPOT_IFACE = detectHotspotInterface();

// Normalize macOS arp MACs (e.g. "a:b:c:d:e:f" -> "0A:0B:0C:0D:0E:0F")
function normalizeMac(mac) {
  return String(mac || "")
    .trim()
    .split(":")
    .map((part) => part.padStart(2, "0").toUpperCase())
    .join(":");
}

// Read live ARP table on hotspot interface -> Map<MAC, IP>
function readHotspotClients(iface) {
  const map = new Map();
  try {
    const out = execSync("arp -an", { encoding: "utf8" });
    const lines = out.split("\n");
    for (const line of lines) {
      if (!line.includes(` on ${iface} `)) continue;
      const match = line.match(/\(([\d.]+)\)\s+at\s+([0-9a-f:]+)/i);
      if (match && match[2] !== "(incomplete)") {
        const ip = match[1];
        const mac = normalizeMac(match[2]);
        if (!ip.endsWith(".1") && !ip.endsWith(".255")) {
          map.set(mac, ip);
        }
      }
    }
  } catch (e) {
    console.error("[ARP Error]", e.message);
  }
  return map;
}

// Resolve Walled Garden IPs so unregistered devices can still reach StudyShield & Supabase
async function resolveWalledGardenIps() {
  const hosts = [
    "study-shield-is.netlify.app",
    new URL(supabaseUrl).hostname,
    "cdn.jsdelivr.net"
  ];
  const ips = new Set();
  for (const h of hosts) {
    try {
      const records = await dns.resolve4(h);
      records.forEach((ip) => ips.add(ip));
    } catch (e) {
      // Skip if offline
    }
  }
  return [...ips];
}

// Read cumulative bytes per pf label ("ss_down_<ip>" / "ss_up_<ip>")
function readPfLabelBytes() {
  const usageByIp = new Map();
  try {
    const out = execSync("pfctl -sl 2>/dev/null || true", { encoding: "utf8" });
    for (const line of out.split("\n")) {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 4) continue;
      const label = parts[0];
      const bytes = Number(parts[3]) || 0;
      const m = label.match(/^ss_(?:down|up)_([\d.]+)$/);
      if (m) {
        const ip = m[1];
        usageByIp.set(ip, (usageByIp.get(ip) || 0) + bytes);
      }
    }
  } catch (e) {
    // Ignore when labels not yet loaded
  }
  return usageByIp;
}

const lastSeenKernelBytes = new Map();

async function syncGateway() {
  const arpClients = readHotspotClients(HOTSPOT_IFACE);
  const kernelBytesMap = readPfLabelBytes();

  // Fetch registered devices from Supabase
  const res = await fetch(`${supabaseUrl}/rest/v1/registered_devices?select=*`, {
    headers: SB_HEADERS
  });
  const devices = await res.json();
  if (!Array.isArray(devices)) return;

  const approvedClients = [];

  for (const dev of devices) {
    const mac = normalizeMac(dev.mac_address);
    const liveIp = arpClients.get(mac) || null;
    let usedMb = Number(dev.used_mb || 0);
    const quotaMb = Number(dev.quota_mb || 3072);
    let isThrottled = Boolean(dev.is_throttled);
    let needsPatch = false;
    const patch = {};

    // Update live IP in Supabase if changed
    if (liveIp && dev.last_ip !== liveIp) {
      patch.last_ip = liveIp;
      needsPatch = true;
    }

    // Calculate real byte delta transferred since last tick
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

    // Check capacity quota auto-throttle
    if (usedMb >= quotaMb && !isThrottled) {
      isThrottled = true;
      patch.is_throttled = true;
      needsPatch = true;
    } else if (usedMb < quotaMb && isThrottled) {
      isThrottled = false;
      patch.is_throttled = false;
      needsPatch = true;
    }

    if (needsPatch) {
      patch.updated_at = new Date().toISOString();
      await fetch(`${supabaseUrl}/rest/v1/registered_devices?id=eq.${dev.id}`, {
        method: "PATCH",
        headers: SB_HEADERS,
        body: JSON.stringify(patch)
      });
    }

    if (dev.status === "approved" && liveIp) {
      const effectiveMbps = isThrottled ? 0.5 : Number(dev.speed_limit_mbps || 5);
      approvedClients.push({
        mac,
        ip: liveIp,
        speedMbps: effectiveMbps,
        usedMb,
        quotaMb,
        isThrottled
      });
    }
  }

  // Configure dnctl pipes & pf rules (using pfctl -R to preserve macOS Internet Sharing NAT!)
  const walledGardenIps = await resolveWalledGardenIps();
  const pfLines = [
    `# StudyShield Real-Time MAC NAC & Traffic Engineering (${HOTSPOT_IFACE})`,
    `set skip on lo0`,
    `pass quick on ${HOTSPOT_IFACE} proto udp from any port 67:68 to any port 67:68`,
    `pass quick on ${HOTSPOT_IFACE} proto { tcp udp } from any to any port 53`
  ];

  // Allow Walled Garden access to StudyShield Portal + Supabase for unregistered MACs
  for (const wgIp of walledGardenIps) {
    pfLines.push(`pass quick on ${HOTSPOT_IFACE} from any to ${wgIp}`);
    pfLines.push(`pass quick on ${HOTSPOT_IFACE} from ${wgIp} to any`);
  }

  // Apply dummynet speed pipes + byte counters per approved IP
  approvedClients.forEach((client, idx) => {
    const downPipe = 101 + idx;
    const upPipe = 201 + idx;
    const kbitRate = Math.max(128, Math.round(client.speedMbps * 1000));

    execSync(`dnctl pipe ${downPipe} config bw ${kbitRate}Kbit/s`, { stdio: "ignore" });
    execSync(`dnctl pipe ${upPipe} config bw ${kbitRate}Kbit/s`, { stdio: "ignore" });

    pfLines.push(
      `pass in quick on ${HOTSPOT_IFACE} from ${client.ip} to any pipe ${upPipe} label "ss_up_${client.ip}"`,
      `pass out quick on ${HOTSPOT_IFACE} from any to ${client.ip} pipe ${downPipe} label "ss_down_${client.ip}"`
    );
  });

  // Block all remaining traffic from unregistered or blocked MACs
  pfLines.push(`block drop in quick on ${HOTSPOT_IFACE} from any to any`);

  fs.writeFileSync(PF_CONF_PATH, pfLines.join("\n") + "\n", "utf8");
  execSync("pfctl -e 2>/dev/null || true");
  execSync(`pfctl -R ${PF_CONF_PATH} 2>/dev/null`);

  const summary = approvedClients.length
    ? approvedClients
        .map((c) => `${c.ip} (${c.mac}) -> ${c.speedMbps} Mbps [${c.usedMb.toFixed(1)}/${c.quotaMb} MB]`)
        .join(" | ")
    : "No approved clients online (Walled Garden active)";
  console.log(`[${new Date().toLocaleTimeString()}] [${HOTSPOT_IFACE}] Connected ARP: ${arpClients.size} | ${summary}`);
}

function cleanup() {
  console.log("\nShutting down StudyShield Gateway Agent & restoring default hotspot rules...");
  try {
    execSync("dnctl -q flush 2>/dev/null || true");
    execSync("pfctl -R /etc/pf.conf 2>/dev/null || true");
    if (fs.existsSync(PF_CONF_PATH)) fs.unlinkSync(PF_CONF_PATH);
  } catch (e) {
    // Ignore cleanup errors
  }
  process.exit(0);
}

process.on("SIGINT", cleanup);
process.on("SIGTERM", cleanup);

console.log(`=== StudyShield Real-Time Gateway Agent ===`);
console.log(`Interface : ${HOTSPOT_IFACE}`);
console.log(`Supabase  : ${supabaseUrl}`);
console.log(`Enforcing : MAC Walled Garden + Dummynet Speed Pipes + Byte Quotas\n`);

setInterval(() => {
  syncGateway().catch((err) => console.error("[Sync Error]", err.message));
}, POLL_INTERVAL_MS);

syncGateway().catch((err) => console.error("[Startup Sync Error]", err.message));
