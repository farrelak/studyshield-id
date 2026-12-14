import { execSync } from "node:child_process";
import dgram from "node:dgram";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import assert from "node:assert/strict";

import {
  buildDnsNxdomainResponse,
  buildDnsSinkholeResponse,
  clampDnsResponseTtls,
  encodeDnsQueryPacket,
  extractIpv4AnswersFromDns,
  hasZeroIpv4Answer,
  matchesDomainSet,
  parseDnsQuery
} from "./dns-proxy.mjs";
import { CA_CERT_PATH, startHttpsRedirectServer } from "./https-redirector.mjs";
import { buildMainPfConf, buildPfAnchorConf } from "./pf-firewall.mjs";
import { startLocalPortalServer } from "./portal-server.mjs";

export async function runTestDns({
  hotspotIface,
  portalUrl,
  getGatewayIp,
  isDnsOnlyMode,
  readHotspotClients,
  getLiveApprovedIps,
  isDomainBlocked,
  allowDomainTemporarily,
  buildSelfHostsBlock,
  applyHostsBlock,
  removeHostsBlock,
  computePolicySets,
  dnsProxy,
  counters,
  recordEvent
}) {
  const gatewayIp = getGatewayIp();

  // 1. DNS A / AAAA / HTTPS / NXDOMAIN / 0.0.0.0 packet checks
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

  // 2. Domain matching + empty live rules should NOT revert to DEFAULT_BLOCKED_DOMAINS
  assert.equal(isDomainBlocked("www.tiktok.com"), true);
  assert.equal(isDomainBlocked("captive.apple.com"), false);
  allowDomainTemporarily("tiktok.com", () => {
    assert.equal(isDomainBlocked("www.tiktok.com"), false);
  });
  const emptyLiveSets = computePolicySets({
    approvedUnblockRows: [],
    policyRules: [{ rule_key: "streaming", domains: ["tiktok.com"], is_blocked: false }],
    hasLiveNextDns: false,
    hasLivePolicyRules: true,
    ndDenylist: [],
    ndAllowlist: []
  });
  assert.equal(emptyLiveSets.blocked.size, 0, "Disabling all rules in Supabase must keep blocked set empty");
  const offlineSets = computePolicySets({
    approvedUnblockRows: [],
    policyRules: [],
    hasLiveNextDns: false,
    hasLivePolicyRules: false,
    ndDenylist: [],
    ndAllowlist: []
  });
  assert.ok(offlineSets.blocked.has("tiktok.com"), "Offline mode must fall back to DEFAULT_BLOCKED_DOMAINS");
  assert.ok(offlineSets.blocked.has("tiktokv.com"), "Companion app CDNs must expand automatically");

  // Stale NextDNS allowlist must NEVER override an enforced rule after a ticket is revoked/expired
  const revokedSets = computePolicySets({
    approvedUnblockRows: [],
    policyRules: [{ rule_key: "streaming", domains: ["tiktok.com", "netflix.com"], is_blocked: true }],
    hasLiveNextDns: true,
    hasLivePolicyRules: true,
    ndDenylist: ["netflix.com"],
    ndAllowlist: ["tiktok.com", "github.com"]
  });
  assert.equal(matchesDomainSet("www.tiktok.com", revokedSets.allowed), false, "Revoked ticket must not stay allowed via stale NextDNS allowlist");
  assert.equal(matchesDomainSet("api16.tiktokv.com", revokedSets.blocked), true, "Companion CDN must be blocked immediately on revoke");
  assert.equal(matchesDomainSet("github.com", revokedSets.allowed), true);

  const ttl300 = buildDnsSinkholeResponse(aQuery, parsedA, "23.51.224.85", 300);
  const clamped5 = clampDnsResponseTtls(ttl300, parsedA.questionEnd, 5);
  assert.equal(clamped5.readUInt32BE(parsedA.questionEnd + 6), 5, "DNS TTL must clamp to 5s");

  // 3. Validate PF main and anchor syntax across all 4 modes
  const mainPfText = buildMainPfConf('anchor "com.apple/*" all fragment reassemble', 'nat-anchor "com.apple.internet-sharing/*" all');
  const tmpMainPf = "/tmp/studyshield_test_main_pf.conf";
  fs.writeFileSync(tmpMainPf, mainPfText, "utf8");
  execSync(`pfctl -n -f ${tmpMainPf} 2>/dev/null`);
  fs.unlinkSync(tmpMainPf);

  const baseWg = ["45.90.28.0/24", "192.168.2.1"];
  const pfConfigs = [
    buildPfAnchorConf({ selfPolicy: null, approvedClients: [], walledGardenEntries: baseWg, blockedDomainIps: ["23.51.224.85"], hotspotIface: "bridge100", currentGatewayIp: "192.168.2.1", upstreamIface: "en0", dnsOnly: false, httpsRedirect: true }),
    buildPfAnchorConf({ selfPolicy: null, approvedClients: [{ ip: "192.168.2.5", mac: "AA:BB:CC:DD:EE:FF", speedMbps: 5 }], walledGardenEntries: baseWg, blockedDomainIps: ["23.51.224.85"], hotspotIface: "bridge100", currentGatewayIp: "192.168.2.1", upstreamIface: "en0", dnsOnly: false, httpsRedirect: true }),
    buildPfAnchorConf({ selfPolicy: null, approvedClients: [], walledGardenEntries: baseWg, hotspotIface: "bridge100", currentGatewayIp: "192.168.2.1", upstreamIface: "en0", dnsOnly: true, httpsRedirect: true }),
    buildPfAnchorConf({ selfPolicy: null, approvedClients: [], walledGardenEntries: baseWg, hotspotIface: "bridge100", currentGatewayIp: "192.168.2.1", upstreamIface: "en0", dnsOnly: true, httpsRedirect: false })
  ];
  for (let i = 0; i < pfConfigs.length; i++) {
    const tmpPf = `/tmp/studyshield_test_pf_${i}.conf`;
    fs.writeFileSync(tmpPf, pfConfigs[i], "utf8");
    execSync(`pfctl -n -f ${tmpPf} 2>/dev/null`);
    fs.unlinkSync(tmpPf);
  }

  // 4. Local portal HTTP, HEAD, /styles.css, /ca.crt, /api/whoami, captive & sinkhole redirects
  const rawHttpReq = (targetPort, reqPath, hostHeader, method = "GET") =>
    new Promise((resolve, reject) => {
      const req = http.request(
        { host: "127.0.0.1", port: targetPort, path: reqPath, method, headers: { Host: hostHeader } },
        (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () =>
            resolve({ status: res.statusCode, location: res.headers.location || "", body: Buffer.concat(chunks).toString("utf8") })
          );
        }
      );
      req.on("error", reject);
      req.end();
    });

  const liveApprovedIps = getLiveApprovedIps();
  const srv = startLocalPortalServer({
    port: 0,
    hotspotIface,
    portalUrl,
    getGatewayIp,
    isDnsOnlyMode,
    readHotspotClients,
    getLiveApprovedIps,
    counters,
    recordEvent
  });
  await new Promise((resolve) => srv.once("listening", resolve));
  const port = srv.address().port;
  try {
    assert.equal((await rawHttpReq(port, "/portal", "127.0.0.1", "HEAD")).status, 200);
    const cssRes = await rawHttpReq(port, "/styles.css", "127.0.0.1", "GET");
    assert.equal(cssRes.status, 200);
    assert.ok(cssRes.body.includes("--navy:"), "Missing CSS tokens in /styles.css");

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
    assert.equal(sinkRes.location, `${portalUrl}/?domain=tiktok.com`);
  } finally {
    liveApprovedIps.delete("127.0.0.1");
    liveApprovedIps.delete("::1");
    await new Promise((resolve) => srv.close(resolve));
  }

  // 5. Campus Root CA strict TLS SNI handshake + HTTPS 302 redirect
  const httpsTestSrv = startHttpsRedirectServer({
    port: 0,
    hotspotIface,
    portalUrl,
    getGatewayIp,
    isDnsOnlyMode: true,
    readHotspotClients,
    getLiveApprovedIps,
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
    assert.equal(tlsRes.location, `${portalUrl}/?domain=netflix.com`);
  } finally {
    await new Promise((resolve) => httpsTestSrv.close(resolve));
  }

  // 6. Live UDP DNS loopback sinkhole roundtrip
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
    assert.deepEqual(extractIpv4AnswersFromDns(udpReply, parsedQ.questionEnd), [gatewayIp]);
  } finally {
    try { udpClient.close(); } catch {}
    await new Promise((resolve) => udpSrv.close(resolve));
  }

  // 7. --self /etc/hosts marked-block apply and clean restore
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
