import { execSync, spawn } from "node:child_process";
import fs from "node:fs";
import { DOH_BLOCK_IPS } from "../policy.mjs";
import { DNS_PROXY_PORT } from "./dns-proxy.mjs";
import { HTTPS_REDIRECT_PORT } from "./https-redirector.mjs";

export { DOH_BLOCK_IPS };

export const PF_ANCHOR_NAME = "studyshield";
export const MAIN_PF_CONF_PATH = "/tmp/studyshield_main_pf.conf";
export const ANCHOR_PF_CONF_PATH = "/tmp/studyshield_anchor_pf.conf";

export function getBridgeMembers(iface) {
  try {
    const out = execSync(`ifconfig ${iface} 2>/dev/null || true`, { encoding: "utf8" });
    return [...out.matchAll(/^\s+member:\s+(\S+)/gm)].map((m) => m[1]);
  } catch {
    return [];
  }
}

export function buildMainPfConf(existingFilterRules = "", existingNatRules = "") {
  const buckets = {
    "scrub-anchor": new Set(["com.apple.internet-sharing", "com.apple/*"]),
    "nat-anchor": new Set([PF_ANCHOR_NAME, "com.apple/*", "com.apple.internet-sharing", "com.apple.internet-sharing/*"]),
    "rdr-anchor": new Set([PF_ANCHOR_NAME, "com.apple/*", "com.apple.internet-sharing", "com.apple.internet-sharing/*"]),
    "dummynet-anchor": new Set([PF_ANCHOR_NAME, "com.apple/*"]),
    anchor: new Set([PF_ANCHOR_NAME, "com.apple/*", "com.apple.internet-sharing", "com.apple.internet-sharing/*"])
  };

  const anchorLineRe = /^(scrub-anchor|nat-anchor|rdr-anchor|dummynet-anchor|anchor)\s+"([^"]+)"/;
  for (const raw of [existingNatRules, existingFilterRules]) {
    for (const line of String(raw || "").split(/\r?\n/)) {
      const m = line.trim().match(anchorLineRe);
      if (m && buckets[m[1]]) {
        buckets[m[1]].add(m[2]);
      }
    }
  }

  const orderNames = (names, firstNames, lastNames) => {
    const out = [];
    for (const n of firstNames) {
      if (names.has(n)) out.push(n);
    }
    for (const n of names) {
      if (!firstNames.includes(n) && !lastNames.includes(n)) out.push(n);
    }
    for (const n of lastNames) {
      if (names.has(n) && !firstNames.includes(n)) out.push(n);
    }
    return out;
  };

  const lines = [];
  for (const name of orderNames(buckets["scrub-anchor"], [], ["com.apple/*"])) {
    lines.push(`scrub-anchor "${name}"`);
  }
  for (const name of orderNames(buckets["nat-anchor"], [PF_ANCHOR_NAME], ["com.apple/*", "com.apple.internet-sharing", "com.apple.internet-sharing/*"])) {
    lines.push(`nat-anchor "${name}"`);
  }
  for (const name of orderNames(buckets["rdr-anchor"], [PF_ANCHOR_NAME], ["com.apple/*", "com.apple.internet-sharing", "com.apple.internet-sharing/*"])) {
    lines.push(`rdr-anchor "${name}"`);
  }
  for (const name of orderNames(buckets["dummynet-anchor"], [PF_ANCHOR_NAME], ["com.apple/*"])) {
    lines.push(`dummynet-anchor "${name}"`);
  }
  for (const name of orderNames(buckets.anchor, [PF_ANCHOR_NAME], ["com.apple/*", "com.apple.internet-sharing", "com.apple.internet-sharing/*"])) {
    lines.push(`anchor "${name}"`);
  }
  lines.push(`load anchor "com.apple" from "/etc/pf.anchors/com.apple"`);
  return lines.join("\n") + "\n";
}

export function ensurePfAnchorInstalled() {
  execSync("pfctl -e 2>/dev/null || true");
  const currentFilterRules = execSync("pfctl -sr 2>/dev/null || true", { encoding: "utf8" });
  const currentNatRules = execSync("pfctl -sn 2>/dev/null || true", { encoding: "utf8" });
  const mainConf = buildMainPfConf(currentFilterRules, currentNatRules);
  fs.writeFileSync(MAIN_PF_CONF_PATH, mainConf, "utf8");

  const anchorIdx = currentFilterRules.indexOf(`anchor "${PF_ANCHOR_NAME}"`);
  const appleIdx = currentFilterRules.indexOf('anchor "com.apple/*"');
  const hasStudyshieldFilterFirst = anchorIdx !== -1 && (appleIdx === -1 || anchorIdx < appleIdx);
  const natStudyIdx = currentNatRules.indexOf(`nat-anchor "${PF_ANCHOR_NAME}"`);
  const natAppleIdx = currentNatRules.indexOf('nat-anchor "com.apple/*"');
  const hasStudyshieldNatFirst = natStudyIdx !== -1 && (natAppleIdx === -1 || natStudyIdx < natAppleIdx);
  const rdrStudyIdx = currentNatRules.indexOf(`rdr-anchor "${PF_ANCHOR_NAME}"`);
  const rdrAppleIdx = currentNatRules.indexOf('rdr-anchor "com.apple/*"');
  const hasStudyshieldRdrFirst = rdrStudyIdx !== -1 && (rdrAppleIdx === -1 || rdrStudyIdx < rdrAppleIdx);
  const hasSharingNat =
    currentNatRules.includes('nat-anchor "com.apple.internet-sharing/*"') &&
    currentNatRules.includes('nat-anchor "com.apple.internet-sharing"');

  if (!hasStudyshieldFilterFirst || !hasStudyshieldNatFirst || !hasStudyshieldRdrFirst || !hasSharingNat) {
    execSync(`pfctl -f ${MAIN_PF_CONF_PATH} 2>/dev/null`);
  }
}

export function buildPfAnchorConf({
  selfPolicy,
  approvedClients,
  walledGardenEntries,
  blockedDomainIps = [],
  hotspotIface,
  currentGatewayIp,
  upstreamIface = null,
  dnsOnly = false,
  httpsRedirect = true
}) {
  const gwParts = String(currentGatewayIp || "192.168.2.1").split(".");
  const hotspotSubnet = gwParts.length === 4 ? `${gwParts[0]}.${gwParts[1]}.${gwParts[2]}.0/24` : "192.168.2.0/24";
  const wgSet = [...new Set([...walledGardenEntries, currentGatewayIp].filter(Boolean))].sort();
  const wgLookup = new Set(wgSet);
  const blockedIpList = [...new Set((blockedDomainIps || []).filter((ip) => ip && !wgLookup.has(ip)))].sort();
  const tableLines = [
    `table <ss_wg> persist { ${wgSet.join(", ")} }`,
    `table <ss_doh_block> const { ${DOH_BLOCK_IPS.join(", ")} }`
  ];
  if (blockedIpList.length > 0) {
    tableLines.push(`table <ss_blocked_ips> const { ${blockedIpList.join(", ")} }`);
  }
  if (!dnsOnly && approvedClients.length > 0) {
    tableLines.push(`table <ss_approved> const { ${approvedClients.map((c) => c.ip).join(", ")} }`);
  }

  const natLines = [];
  if (upstreamIface && upstreamIface !== hotspotIface) {
    natLines.push(`nat on ${upstreamIface} inet from ${hotspotSubnet} to any -> (${upstreamIface})`);
  }

  const rdrLines = [
    `rdr pass on ${hotspotIface} inet proto udp from any to any port 53 -> ${currentGatewayIp} port ${DNS_PROXY_PORT}`
  ];
  if (!dnsOnly) {
    rdrLines.push(
      `rdr pass on ${hotspotIface} inet proto tcp from ${approvedClients.length > 0 ? "!<ss_approved>" : "any"} to !<ss_wg> port 80 -> ${currentGatewayIp} port 8787`
    );
  }
  rdrLines.push(
    `rdr pass on ${hotspotIface} inet proto tcp from any to ${currentGatewayIp} port 80 -> ${currentGatewayIp} port 8787`
  );
  if (httpsRedirect) {
    rdrLines.push(
      `rdr pass on ${hotspotIface} inet proto tcp from any to ${currentGatewayIp} port 443 -> ${currentGatewayIp} port ${HTTPS_REDIRECT_PORT}`
    );
  }

  const dummynetLines = [];
  const filterLines = [];

  if (selfPolicy) {
    if (selfPolicy.allowedNow) {
      dummynetLines.push(
        `dummynet out quick on ${selfPolicy.iface} from any to !<ss_wg> pipe 200`,
        `dummynet in quick on ${selfPolicy.iface} from !<ss_wg> to any pipe 100`
      );
      filterLines.push(
        `pass quick on ${selfPolicy.iface} proto udp from any port 67:68 to any port 67:68`,
        `pass quick on ${selfPolicy.iface} proto { tcp udp } from any to any port 53`,
        `pass quick on ${selfPolicy.iface} from any to <ss_wg>`,
        `pass quick on ${selfPolicy.iface} from <ss_wg> to any`,
        `pass out quick on ${selfPolicy.iface} from any to !<ss_wg> label "ss_up_${selfPolicy.ip}"`,
        `pass in quick on ${selfPolicy.iface} from !<ss_wg> to any label "ss_down_${selfPolicy.ip}"`
      );
    } else {
      filterLines.push(
        `pass quick on ${selfPolicy.iface} proto udp from any port 67:68 to any port 67:68`,
        `pass quick on ${selfPolicy.iface} proto { tcp udp } from any to any port 53`,
        `pass quick on ${selfPolicy.iface} from any to <ss_wg>`,
        `pass quick on ${selfPolicy.iface} from <ss_wg> to any`,
        `block drop out quick on ${selfPolicy.iface} from any to !<ss_wg>`,
        `block drop in quick on ${selfPolicy.iface} from !<ss_wg> to any`
      );
    }
  }

  filterLines.push(
    `block return-rst in quick on ${hotspotIface} inet6 proto tcp from any to any`,
    `block drop in quick on ${hotspotIface} inet6 from any to any`,
    `block drop in quick on ${hotspotIface} inet proto tcp from any to any port 53`,
    `pass quick on ${hotspotIface} proto udp from any port 67:68 to any port 67:68`,
    `pass quick on ${hotspotIface} proto udp from any to ${currentGatewayIp} port ${DNS_PROXY_PORT}`,
    `pass quick on ${hotspotIface} proto tcp from any to ${currentGatewayIp} port 8787`,
    `pass quick on ${hotspotIface} proto tcp from ${currentGatewayIp} port 8787 to any`,
    ...(httpsRedirect
      ? [
          `pass quick on ${hotspotIface} proto tcp from any to ${currentGatewayIp} port ${HTTPS_REDIRECT_PORT}`,
          `pass quick on ${hotspotIface} proto tcp from ${currentGatewayIp} port ${HTTPS_REDIRECT_PORT} to any`
        ]
      : [
          `block return-rst in quick on ${hotspotIface} proto tcp from any to ${currentGatewayIp} port 443`
        ]),
    `block drop in quick on ${hotspotIface} proto udp from any to ${currentGatewayIp} port 443`,
    `block drop in quick on ${hotspotIface} proto { tcp udp } from any to any port 853`,
    `block drop in quick on ${hotspotIface} proto { tcp udp } from any to <ss_doh_block> port 443`,
    `pass quick on ${hotspotIface} from any to <ss_wg>`,
    `pass quick on ${hotspotIface} from <ss_wg> to any`,
    `block drop in quick on ${hotspotIface} proto udp from any to any port 443`,
    ...(blockedIpList.length > 0
      ? [
          `block return-rst in quick on ${hotspotIface} proto tcp from any to <ss_blocked_ips>`,
          `block drop in quick on ${hotspotIface} from any to <ss_blocked_ips>`
        ]
      : [])
  );

  if (dnsOnly) {
    filterLines.push(
      `pass in quick on ${hotspotIface} inet from ${hotspotSubnet} to any`,
      `pass out quick on ${hotspotIface} inet from any to ${hotspotSubnet}`
    );
  } else {
    approvedClients.forEach((client, idx) => {
      const downPipe = 101 + idx;
      const upPipe = 201 + idx;
      dummynetLines.push(
        `dummynet in quick on ${hotspotIface} from ${client.ip} to any pipe ${upPipe}`,
        `dummynet out quick on ${hotspotIface} from any to ${client.ip} pipe ${downPipe}`
      );
      filterLines.push(
        `pass in quick on ${hotspotIface} from ${client.ip} to any label "ss_up_${client.ip}"`,
        `pass out quick on ${hotspotIface} from any to ${client.ip} label "ss_down_${client.ip}"`
      );
    });

    filterLines.push(
      `block return-rst in quick on ${hotspotIface} proto tcp from any to any`,
      `block drop in quick on ${hotspotIface} from any to any`
    );
  }

  return [...tableLines, ...natLines, ...rdrLines, ...dummynetLines, ...filterLines].join("\n") + "\n";
}

export function flushBlockedIpsTable() {
  try {
    execSync(`pfctl -a ${PF_ANCHOR_NAME} -t ss_blocked_ips -T flush 2>/dev/null || true`, { stdio: "ignore" });
  } catch {}
}

export function applyPfAnchor(
  anchorConf,
  { hotspotActive = false, gatewayIp = "192.168.2.1", flushSubnetOnFirstLoad = false, hasBlockedIps = false } = {}
) {
  fs.writeFileSync(ANCHOR_PF_CONF_PATH, anchorConf, "utf8");
  execSync(`pfctl -a ${PF_ANCHOR_NAME} -f ${ANCHOR_PF_CONF_PATH} 2>/dev/null`);
  if (!hasBlockedIps) {
    flushBlockedIpsTable();
  }
  if (flushSubnetOnFirstLoad && hotspotActive) {
    const gwParts = String(gatewayIp || "192.168.2.1").split(".");
    const hotspotSubnet = gwParts.length === 4 ? `${gwParts[0]}.${gwParts[1]}.${gwParts[2]}.0/24` : "192.168.2.0/24";
    killPfStates(hotspotSubnet);
  }
}

export function addWalledGardenIpToPf(ip) {
  try {
    const p = spawn("pfctl", ["-a", PF_ANCHOR_NAME, "-t", "ss_wg", "-T", "add", ip], { stdio: "ignore" });
    p.on("error", () => {});
  } catch {}
}

export function readPfLabelBytes() {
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

export function readPfDiagnostics(gatewayIp) {
  const gwParts = String(gatewayIp || "192.168.2.1").split(".");
  const subnetPrefix = gwParts.length === 4 ? `${gwParts[0]}.${gwParts[1]}.${gwParts[2]}.` : "192.168.2.";
  const pfNatVerbose = execSync(`pfctl -a ${PF_ANCHOR_NAME} -sn -v 2>/dev/null || true`, { encoding: "utf8" });
  const pfRulesVerbose = execSync(`pfctl -a ${PF_ANCHOR_NAME} -sr -v 2>/dev/null || true`, { encoding: "utf8" });
  const allStates = execSync("pfctl -s states 2>/dev/null || true", { encoding: "utf8" });
  const activeClientStates = allStates
    .split(/\r?\n/)
    .filter((line) => line.includes(subnetPrefix))
    .slice(0, 30);
  return { pfNatVerbose, pfRulesVerbose, activeClientStates };
}

export function killPfStates(target) {
  try {
    execSync(`pfctl -k ${target} 2>/dev/null || true`, { stdio: "ignore" });
    execSync(`pfctl -k 0.0.0.0/0 -k ${target} 2>/dev/null || true`, { stdio: "ignore" });
  } catch {}
}

export function flushAllPf() {
  try {
    execSync("dnctl -q flush 2>/dev/null || true");
    execSync(`pfctl -a ${PF_ANCHOR_NAME} -F all 2>/dev/null || true`);
    if (fs.existsSync(ANCHOR_PF_CONF_PATH)) fs.unlinkSync(ANCHOR_PF_CONF_PATH);
    if (fs.existsSync(MAIN_PF_CONF_PATH)) fs.unlinkSync(MAIN_PF_CONF_PATH);
  } catch {}
}
