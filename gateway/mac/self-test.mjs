import assert from "node:assert/strict";
import { execSync } from "node:child_process";
import dgram from "node:dgram";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import { createRequire } from "node:module";

import { cleanHost, matchesDomainSet } from "../policy.mjs";
import { isUsablePublicIpv4 } from "../shared.mjs";
import {
  buildDnsNxdomainResponse,
  buildDnsSinkholeResponse,
  clampDnsResponseTtls,
  createDnsProxyController,
  encodeDnsQueryPacket,
  extractIpv4AnswersFromDns,
  hasZeroIpv4Answer,
  parseDnsQuery
} from "./dns-proxy.mjs";
import { CA_CERT_PATH, ensureCampusCa, getDomainSecureContext, startHttpsRedirectServer } from "./https-redirector.mjs";
import { buildMainPfConf, buildPfAnchorConf } from "./pf-firewall.mjs";
import { startLocalPortalServer } from "./portal-server.mjs";

const require = createRequire(import.meta.url);
const policyFn = require("../../netlify/functions/policy.js");

export async function runTestDns({
  hotspotIface,
  portalUrl,
  getGatewayIp,
  isDnsOnlyMode,
  readHotspotClients,
  getLiveApprovedIps,
  isDomainBlocked,
  isDomainAllowed,
  allowDomainTemporarily,
  buildSelfHostsBlock,
  applyHostsBlock,
  removeHostsBlock,
  computePolicySets,
  computeBlockedDomainIps,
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

  // 2. Domain matching, SSRF IP guard, empty/suspended live rules, & full Netflix policy lifecycle
  assert.equal(cleanHost("https.tiktok.com"), "tiktok.com");
  assert.equal(cleanHost("https://www.netflix.com:443/browse?jbv=1#top"), "netflix.com");
  assert.equal(isUsablePublicIpv4("3.230.129.93"), true);
  for (const badIp of ["0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1", "192.168.1.1", "192.168.2.1", "224.0.0.1", "255.255.255.255"]) {
    assert.equal(isUsablePublicIpv4(badIp), false, `SSRF guard must reject ${badIp}`);
  }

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

  // Panel 3 Suspend Rule must immediately unblock even if NextDNS denylist lags!
  const suspendedRuleSets = computePolicySets({
    approvedUnblockRows: [],
    policyRules: [{ rule_key: "streaming", domains: ["netflix.com", "tiktok.com"], is_blocked: false }],
    hasLiveNextDns: true,
    hasLivePolicyRules: true,
    ndDenylist: ["netflix.com", "tiktok.com", "roblox.com"],
    ndAllowlist: []
  });
  assert.equal(matchesDomainSet("www.netflix.com", suspendedRuleSets.blocked), false, "Suspended streaming rule must override lagging NextDNS denylist");
  assert.equal(matchesDomainSet("assets.nflxext.com", suspendedRuleSets.allowed), true, "Suspended streaming rule must allow Netflix CDNs");
  assert.equal(matchesDomainSet("roblox.com", suspendedRuleSets.blocked), true, "Non-suspended NextDNS denylist domain must remain blocked");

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
  assert.ok(offlineSets.blocked.has("nflximg.com") && offlineSets.blocked.has("netflix.net"), "Netflix companion CDNs must include nflximg.com & netflix.net");

  // Full Netflix policy lifecycle: block -> unblock -> re-block (stale NextDNS allowlist must NOT override revoked/expired ticket)
  const netflixHosts = [
    "netflix.com",
    "www.netflix.com",
    "api-global.netflix.com",
    "edge.netflix.net",
    "ipv4-c001.nflxvideo.net",
    "occ-0.nflxso.net",
    "assets.nflxext.com",
    "codex.nflxext.com",
    "cdn-0.nflximg.net",
    "cdn-0.nflximg.com"
  ];
  const nfBlocked = computePolicySets({
    approvedUnblockRows: [],
    policyRules: [{ rule_key: "streaming", domains: ["tiktok.com", "netflix.com"], is_blocked: true }],
    hasLiveNextDns: true,
    hasLivePolicyRules: true,
    ndDenylist: ["netflix.com", "tiktok.com"],
    ndAllowlist: []
  });
  for (const h of netflixHosts) {
    assert.equal(matchesDomainSet(h, nfBlocked.blocked), true, `Blocked state must block ${h}`);
    assert.equal(matchesDomainSet(h, nfBlocked.allowed), false, `Blocked state must not allow ${h}`);
  }

  const nfUnblocked = computePolicySets({
    approvedUnblockRows: [{ domain: "netflix.com", status: "approved", expires_at: new Date(Date.now() + 60000).toISOString() }],
    policyRules: [{ rule_key: "streaming", domains: ["tiktok.com", "netflix.com"], is_blocked: true }],
    hasLiveNextDns: true,
    hasLivePolicyRules: true,
    ndDenylist: ["netflix.com", "tiktok.com"],
    ndAllowlist: []
  });
  for (const h of netflixHosts) {
    assert.equal(matchesDomainSet(h, nfUnblocked.allowed), true, `Approved unblock must allow ${h}`);
  }
  assert.equal(matchesDomainSet("www.tiktok.com", nfUnblocked.allowed), false, "Unblocking netflix must not allow tiktok");

  const nfRevoked = computePolicySets({
    approvedUnblockRows: [],
    policyRules: [{ rule_key: "streaming", domains: ["tiktok.com", "netflix.com"], is_blocked: true }],
    hasLiveNextDns: true,
    hasLivePolicyRules: true,
    ndDenylist: ["tiktok.com"],
    ndAllowlist: ["netflix.com", "nflxext.com", "github.com"]
  });
  for (const h of netflixHosts) {
    assert.equal(matchesDomainSet(h, nfRevoked.allowed), false, `Revoked ticket must not leave ${h} allowed via stale NextDNS allowlist`);
    assert.equal(matchesDomainSet(h, nfRevoked.blocked), true, `Revoked ticket must immediately re-block ${h}`);
  }
  assert.equal(matchesDomainSet("github.com", nfRevoked.allowed), true);

  // Shared CDN IP protection for PF <ss_blocked_ips>
  const resolvedMap = new Map([
    ["tiktok.com", new Set(["23.51.224.85", "34.208.235.84"])],
    ["api-global.netflix.com", new Set(["34.208.235.84", "3.230.129.93"])]
  ]);
  const pfIpsWhileBlocked = computeBlockedDomainIps(
    resolvedMap,
    (d) => matchesDomainSet(d, nfBlocked.blocked) && !matchesDomainSet(d, nfBlocked.allowed),
    new Set([gatewayIp]),
    gatewayIp
  );
  assert.ok(pfIpsWhileBlocked.has("3.230.129.93") && pfIpsWhileBlocked.has("34.208.235.84"));
  const pfIpsWhileUnblocked = computeBlockedDomainIps(
    resolvedMap,
    (d) => matchesDomainSet(d, nfUnblocked.blocked) && !matchesDomainSet(d, nfUnblocked.allowed),
    new Set([gatewayIp]),
    gatewayIp
  );
  assert.equal(pfIpsWhileUnblocked.has("3.230.129.93"), false, "Unblocked Netflix IP must be removed from <ss_blocked_ips>");
  assert.equal(pfIpsWhileUnblocked.has("34.208.235.84"), false, "Shared AWS CDN IP used by unblocked Netflix must be excluded from <ss_blocked_ips>");
  assert.equal(pfIpsWhileUnblocked.has("23.51.224.85"), true, "Pure blocked TikTok IP must stay in <ss_blocked_ips>");

  const ttl300 = buildDnsSinkholeResponse(aQuery, parsedA, "23.51.224.85", 300);
  const clamped5 = clampDnsResponseTtls(ttl300, parsedA.questionEnd, 5);
  assert.equal(clamped5.readUInt32BE(parsedA.questionEnd + 6), 5, "DNS TTL must clamp to 5s");

  // 3. Validate PF main and anchor syntax across all 4 modes (verifying `table <ss_blocked_ips> const`)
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
  assert.ok(pfConfigs[0].includes("table <ss_blocked_ips> const {"), "PF <ss_blocked_ips> must be const for atomic replacement on unblock");
  for (let i = 0; i < pfConfigs.length; i++) {
    const tmpPf = `/tmp/studyshield_test_pf_${i}.conf`;
    fs.writeFileSync(tmpPf, pfConfigs[i], "utf8");
    execSync(`pfctl -n -f ${tmpPf} 2>/dev/null`);
    fs.unlinkSync(tmpPf);
  }

  // 4. Local portal HTTP, HEAD, /styles.css, /ca.crt, /api/whoami, captive & sinkhole redirects + unblocked HTTP passthrough
  const mockOriginHttp = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end(`ORIGIN_HTTP_OK:${req.headers.host}:${req.url}`);
  });
  await new Promise((resolve) => mockOriginHttp.listen(0, "127.0.0.1", resolve));
  const mockOriginHttpPort = mockOriginHttp.address().port;

  const rawHttpReq = (targetPort, reqPath, hostHeader, method = "GET") =>
    new Promise((resolve, reject) => {
      const req = http.request(
        { host: "127.0.0.1", port: targetPort, path: reqPath, method, headers: { Host: hostHeader } },
        (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () =>
            resolve({ status: res.statusCode, headers: res.headers, location: res.headers.location || "", body: Buffer.concat(chunks).toString("utf8") })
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
    isDomainBlocked,
    resolvePassthroughTarget: async () => ({ host: "127.0.0.1", port: mockOriginHttpPort }),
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
    assert.ok(capRes.headers["cache-control"].includes("max-age=0"));
    assert.equal(capRes.headers.pragma, "no-cache");
    assert.equal(capRes.headers.expires, "0");

    liveApprovedIps.add("127.0.0.1");
    liveApprovedIps.add("::1");
    const sinkRes = await rawHttpReq(port, "/", "www.netflix.com");
    assert.equal(sinkRes.status, 302);
    assert.equal(sinkRes.location, `${portalUrl}/?domain=netflix.com`);

    // Unblocked Netflix hitting HTTP redirector via stale DNS -> transparently forwards to origin!
    await allowDomainTemporarily("netflix.com", async () => {
      const okRes = await rawHttpReq(port, "/browse", "www.netflix.com");
      assert.equal(okRes.status, 200);
      assert.equal(okRes.body, "ORIGIN_HTTP_OK:www.netflix.com:/browse");
    });

    // Re-blocked Netflix -> redirects back to portal
    const reblockedHttp = await rawHttpReq(port, "/browse", "www.netflix.com");
    assert.equal(reblockedHttp.status, 302);
    assert.equal(reblockedHttp.location, `${portalUrl}/?domain=netflix.com`);
  } finally {
    liveApprovedIps.delete("127.0.0.1");
    liveApprovedIps.delete("::1");
    await new Promise((resolve) => srv.close(resolve));
    await new Promise((resolve) => mockOriginHttp.close(resolve));
  }

  // 5. Campus Root CA strict TLS SNI handshake, no-cache 302 redirect, AND stale-DNS SNI passthrough after unblock!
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

  const httpsTestSrv = startHttpsRedirectServer({
    port: 0,
    hotspotIface,
    portalUrl,
    getGatewayIp,
    isDnsOnlyMode: false,
    readHotspotClients,
    getLiveApprovedIps,
    isDomainBlocked,
    resolvePassthroughTarget: async () => ({ host: "127.0.0.1", port: mockOriginTlsPort, ca: caPem }),
    counters,
    recordEvent
  });
  await new Promise((resolve) => httpsTestSrv.once("listening", resolve));
  const httpsTestPort = httpsTestSrv.address().port;

  const rawHttpsReq = (reqPath, servername) =>
    new Promise((resolve, reject) => {
      const req = https.request(
        {
          host: "127.0.0.1",
          port: httpsTestPort,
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
    // 5a. Unapproved FULL-NAC client -> captive portal MAC registration redirect (verifies client IP preservation!)
    const tlsUnapproved = await rawHttpsReq("/browse", "www.netflix.com");
    assert.equal(tlsUnapproved.status, 302);
    assert.equal(tlsUnapproved.location, `http://${gatewayIp}:8787/portal?tab=mac&captive=1`);

    // 5b. Approved client: blocked www.netflix.com & assets.nflxext.com -> 302 to ?domain=netflix.com with strict no-cache headers
    liveApprovedIps.add("127.0.0.1");
    liveApprovedIps.add("::1");
    const tlsBlocked = await rawHttpsReq("/browse", "www.netflix.com");
    assert.equal(tlsBlocked.status, 302);
    assert.equal(tlsBlocked.location, `${portalUrl}/?domain=netflix.com`);
    assert.ok(tlsBlocked.headers["cache-control"].includes("max-age=0"));
    assert.equal(tlsBlocked.headers.pragma, "no-cache");
    assert.equal(tlsBlocked.headers.expires, "0");

    const tlsCdnBlocked = await rawHttpsReq("/app.js", "assets.nflxext.com");
    assert.equal(tlsCdnBlocked.status, 302);
    assert.equal(tlsCdnBlocked.location, `${portalUrl}/?domain=netflix.com`);

    // 5c. Approved client: unblocked netflix.com hitting redirector via stale browser DNS -> transparent TLS passthrough to real origin!
    await allowDomainTemporarily("netflix.com", async () => {
      const tlsUnblocked = await rawHttpsReq("/browse?_ss_unblock=12345", "www.netflix.com");
      assert.equal(tlsUnblocked.status, 200, "Stale-DNS HTTPS request after unblock must reach origin instead of looping back to block portal");
      assert.equal(tlsUnblocked.body, "ORIGIN_HTTPS_OK:www.netflix.com:/browse?_ss_unblock=12345");

      const tlsCdnUnblocked = await rawHttpsReq("/codex.js", "assets.nflxext.com");
      assert.equal(tlsCdnUnblocked.status, 200);
      assert.equal(tlsCdnUnblocked.body, "ORIGIN_HTTPS_OK:assets.nflxext.com:/codex.js");
    });

    // 5d. Approved client: re-blocked netflix.com -> redirects back to StudyShield portal immediately
    const tlsReblocked = await rawHttpsReq("/browse", "www.netflix.com");
    assert.equal(tlsReblocked.status, 302);
    assert.equal(tlsReblocked.location, `${portalUrl}/?domain=netflix.com`);
  } finally {
    liveApprovedIps.delete("127.0.0.1");
    liveApprovedIps.delete("::1");
    await new Promise((resolve) => httpsTestSrv.close(resolve));
    await new Promise((resolve) => mockOriginTls.close(resolve));
  }

  // 6. Live UDP DNS loopback sinkhole + NextDNS 0.0.0.0 unblock bypass roundtrip
  const testDnsCtrl = createDnsProxyController({
    getGatewayIp,
    isHotspotActive: () => false,
    isDomainBlocked,
    isDomainAllowed,
    forwardUpstream: async (queryBuf) => {
      // Simulate NextDNS returning 0.0.0.0 (propagation lag / Parental Control)
      const p = parseDnsQuery(queryBuf);
      return buildDnsSinkholeResponse(queryBuf, p, "0.0.0.0", 300);
    },
    forwardPublicUnfiltered: async (queryBuf) => {
      const p = parseDnsQuery(queryBuf);
      return buildDnsSinkholeResponse(queryBuf, p, "3.230.129.93", 300);
    },
    counters,
    recordEvent
  });

  const udpSrv = dgram.createSocket("udp4");
  udpSrv.on("message", (msg, rinfo) => testDnsCtrl.handleMessage(udpSrv, msg, rinfo));
  await new Promise((resolve) => udpSrv.bind(0, "127.0.0.1", resolve));
  const dnsPort = udpSrv.address().port;
  const udpClient = dgram.createSocket("udp4");
  const sendDnsQuery = (id, name) =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`UDP DNS test timed out for ${name}`)), 2000);
      udpClient.once("message", (reply) => {
        clearTimeout(timer);
        resolve(reply);
      });
      udpClient.send(encodeDnsQueryPacket(id, name, 1), dnsPort, "127.0.0.1");
    });

  try {
    // Blocked -> sinkholes to gatewayIp
    const blockedReply = await sendDnsQuery(0x2468, "www.netflix.com");
    const parsedBlocked = parseDnsQuery(blockedReply);
    assert.deepEqual(extractIpv4AnswersFromDns(blockedReply, parsedBlocked.questionEnd), [gatewayIp]);

    // Unblocked -> bypasses NextDNS 0.0.0.0 and returns real IP (3.230.129.93, TTL clamped to 5s)
    await allowDomainTemporarily("netflix.com", async () => {
      for (const nfHost of ["netflix.com", "www.netflix.com", "assets.nflxext.com", "cdn-0.nflximg.com", "ipv4-c001.nflxvideo.net"]) {
        const rep = await sendDnsQuery(0x2469, nfHost);
        const pq = parseDnsQuery(rep);
        assert.deepEqual(extractIpv4AnswersFromDns(rep, pq.questionEnd), ["3.230.129.93"], `Unblocked ${nfHost} must resolve via unfiltered DNS`);
        assert.equal(rep.readUInt32BE(pq.questionEnd + 6), 5, `Unblocked ${nfHost} TTL must clamp to 5s`);
      }
    });

    // Re-blocked -> sinkholes back to gatewayIp immediately
    const reblockedReply = await sendDnsQuery(0x246a, "www.netflix.com");
    assert.deepEqual(extractIpv4AnswersFromDns(reblockedReply, parseDnsQuery(reblockedReply).questionEnd), [gatewayIp]);
  } finally {
    try { udpClient.close(); } catch {}
    await new Promise((resolve) => udpSrv.close(resolve));
  }

  // 7. --self /etc/hosts marked-block Netflix lifecycle (block -> unblock -> re-block -> clean restore)
  const tmpHosts = "/tmp/studyshield_test_hosts";
  const origHosts = "127.0.0.1 localhost\n::1 localhost\n";
  fs.writeFileSync(tmpHosts, origHosts, "utf8");
  try {
    const blockedBlock = buildSelfHostsBlock(nfBlocked.blocked, nfBlocked.allowed);
    assert.equal(applyHostsBlock(tmpHosts, blockedBlock), true);
    let updatedHosts = fs.readFileSync(tmpHosts, "utf8");
    assert.ok(updatedHosts.startsWith(origHosts), "Original /etc/hosts lines not preserved");
    assert.ok(updatedHosts.includes("127.0.0.1 netflix.com www.netflix.com"), "Missing netflix.com sinkhole line");
    assert.ok(updatedHosts.includes("assets.nflxext.com"), "Missing assets.nflxext.com sinkhole line");
    assert.ok(updatedHosts.includes("cdn-0.nflximg.com"), "Missing cdn-0.nflximg.com sinkhole line");
    assert.ok(!updatedHosts.includes("studyshield-id.netlify.app"), "Portal domain leaked into hosts block");

    const unblockedBlock = buildSelfHostsBlock(nfUnblocked.blocked, nfUnblocked.allowed);
    assert.equal(applyHostsBlock(tmpHosts, unblockedBlock), true);
    updatedHosts = fs.readFileSync(tmpHosts, "utf8");
    assert.ok(!updatedHosts.includes("netflix.com"), "Unblocked netflix.com leaked into /etc/hosts");
    assert.ok(!updatedHosts.includes("nflx"), "Unblocked Netflix CDN leaked into /etc/hosts");
    assert.ok(updatedHosts.includes("127.0.0.1 tiktok.com"), "Blocked tiktok.com missing from /etc/hosts");

    const reblockedBlock = buildSelfHostsBlock(nfRevoked.blocked, nfRevoked.allowed);
    assert.equal(applyHostsBlock(tmpHosts, reblockedBlock), true);
    updatedHosts = fs.readFileSync(tmpHosts, "utf8");
    assert.ok(updatedHosts.includes("127.0.0.1 netflix.com www.netflix.com"), "Re-blocked netflix.com missing from /etc/hosts");
    assert.ok(updatedHosts.includes("assets.nflxext.com"), "Re-blocked assets.nflxext.com missing from /etc/hosts");

    assert.equal(removeHostsBlock(tmpHosts), true);
    assert.equal(fs.readFileSync(tmpHosts, "utf8"), origHosts, "removeHostsBlock did not restore original content");
  } finally {
    try {
      if (fs.existsSync(tmpHosts)) fs.unlinkSync(tmpHosts);
    } catch {}
  }

  // 8. netlify/functions/policy.js domain sanitization, companion expansion, & strict HTTP status checks
  assert.equal(policyFn.sanitizeDomain("https.tiktok.com"), "tiktok.com");
  assert.equal(policyFn.sanitizeDomain("https://www.netflix.com:443/browse?x=1#top"), "netflix.com");
  assert.equal(policyFn.sanitizeDomain("not a domain"), null);
  const expandedNf = policyFn.expandWithCompanions(["netflix.com"]);
  for (const expectedDom of ["netflix.com", "netflix.net", "nflxvideo.net", "nflxso.net", "nflxext.com", "nflximg.net", "nflximg.com"]) {
    assert.ok(expandedNf.includes(expectedDom), `policy.js expandWithCompanions missing ${expectedDom}`);
  }

  const origFetch = globalThis.fetch;
  const origProfile = process.env.NEXTDNS_PROFILE_ID;
  const origApiKey = process.env.NEXTDNS_API_KEY;
  try {
    process.env.NEXTDNS_PROFILE_ID = "testprofile";
    process.env.NEXTDNS_API_KEY = "testkey";

    // 8a. NextDNS upstream 500 error MUST fail with HTTP 502 { ok: false }, never silent 200 { ok: true }!
    globalThis.fetch = async (url) => {
      if (String(url).includes("/auth/v1/user")) {
        return { ok: true, status: 200, json: async () => ({ email: "farrelal27@gmail.com" }) };
      }
      if (String(url).includes("/allowlist")) {
        return { ok: false, status: 500, text: async () => "NextDNS unavailable" };
      }
      return { ok: false, status: 404, text: async () => "" };
    };
    const errRes = await policyFn.handler({
      httpMethod: "POST",
      headers: { Authorization: "Bearer mock-token" },
      body: JSON.stringify({ action: "allow", domains: ["netflix.com"] })
    });
    assert.equal(errRes.statusCode, 502, "policy.js must return 502 when NextDNS POST fails");
    assert.equal(JSON.parse(errRes.body).ok, false);

    // 8b. NextDNS 404 on DELETE + 200 on POST MUST succeed and expand Netflix companion domains!
    const seenUrls = [];
    globalThis.fetch = async (url, opts) => {
      if (String(url).includes("/auth/v1/user")) {
        return { ok: true, status: 200, json: async () => ({ email: "farrelal27@gmail.com" }) };
      }
      seenUrls.push(`${opts.method} ${url}`);
      if (opts.method === "DELETE") return { ok: false, status: 404, text: async () => "" };
      return { ok: true, status: 200, text: async () => "{}" };
    };
    const okRes = await policyFn.handler({
      httpMethod: "POST",
      headers: { Authorization: "Bearer mock-token" },
      body: JSON.stringify({ action: "allow", domains: ["https://www.netflix.com/browse", "bad domain"] })
    });
    assert.equal(okRes.statusCode, 200);
    const okBody = JSON.parse(okRes.body);
    assert.equal(okBody.ok, true);
    assert.deepEqual(okBody.domains, ["netflix.com"]);
    assert.deepEqual(okBody.rejectedDomains, ["bad domain"]);
    assert.ok(seenUrls.some((u) => u.includes("DELETE") && u.includes("/denylist/nflxext.com")));
    assert.ok(seenUrls.some((u) => u.includes("POST") && u.includes("/allowlist")));
  } finally {
    globalThis.fetch = origFetch;
    if (origProfile === undefined) delete process.env.NEXTDNS_PROFILE_ID;
    else process.env.NEXTDNS_PROFILE_ID = origProfile;
    if (origApiKey === undefined) delete process.env.NEXTDNS_API_KEY;
    else process.env.NEXTDNS_API_KEY = origApiKey;
  }

  console.log("DNS_SINKHOLE_AND_PF_TESTS_OK");
  process.exit(0);
}
