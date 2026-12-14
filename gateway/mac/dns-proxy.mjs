import dgram from "node:dgram";

export const DNS_PROXY_PORT = 1053;
export const NEXTDNS_DOH_URL = "https://dns.nextdns.io/7c8b39";
export const NEXTDNS_UDP_FALLBACK = "45.90.28.0";

export const DEFAULT_BLOCKED_DOMAINS = [
  "instagram.com",
  "tiktok.com",
  "netflix.com",
  "roblox.com",
  "amtso.org"
];

export const SAFETY_ALLOWED_DOMAINS = [
  "studyshield-id.netlify.app",
  "szcrgwpuxbbsaejtucvi.supabase.co",
  "cdn.jsdelivr.net",
  "dns.nextdns.io",
  "api.nextdns.io",
  "captive.apple.com",
  "connectivitycheck.gstatic.com",
  "clients3.google.com",
  "connectivitycheck.android.com",
  "www.msftconnecttest.com",
  "www.msftncsi.com",
  "detectportal.firefox.com",
  "nmcheck.gnome.org",
  "president.ac.id",
  "puis.president.ac.id",
  "github.com",
  "scholar.google.com"
];

export const DOH_CANARY_DOMAINS = new Set([
  "use-application-dns.net",
  "mask.icloud.com",
  "mask-h2.icloud.com"
]);

export const CAPTIVE_PROBE_HOSTS = new Set([
  "captive.apple.com",
  "connectivitycheck.gstatic.com",
  "clients3.google.com",
  "clients1.google.com",
  "connectivitycheck.android.com",
  "connect.rom.miui.com",
  "connectivitycheck.platform.hicloud.com",
  "www.msftconnecttest.com",
  "www.msftncsi.com",
  "detectportal.firefox.com",
  "nmcheck.gnome.org"
]);

export const WALLED_GARDEN_HOST_SET = new Set([
  "studyshield-id.netlify.app",
  "szcrgwpuxbbsaejtucvi.supabase.co",
  "cdn.jsdelivr.net",
  "dns.nextdns.io",
  "api.nextdns.io"
]);

export function cleanHost(raw) {
  return String(raw || "")
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/^www\./, "")
    .split("/")[0]
    .split(":")[0]
    .replace(/\.+$/, "")
    .trim();
}

export function matchesDomainSet(hostname, domainSet) {
  const host = cleanHost(hostname);
  if (!host || !domainSet || domainSet.size === 0) return false;
  if (domainSet.has(host)) return true;
  for (const d of domainSet) {
    if (d && host.endsWith("." + d)) return true;
  }
  return false;
}

export function parseDnsQuery(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 12) return null;
  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const qdcount = buf.readUInt16BE(4);
  if (qdcount < 1) return null;

  let offset = 12;
  const labels = [];
  let steps = 0;
  while (offset < buf.length && steps++ < 128) {
    const len = buf[offset];
    if (len === 0) {
      offset += 1;
      break;
    }
    if ((len & 0xc0) !== 0 || offset + 1 + len > buf.length) return null;
    labels.push(buf.subarray(offset + 1, offset + 1 + len).toString("utf8"));
    offset += 1 + len;
  }
  if (offset + 4 > buf.length) return null;
  const qtype = buf.readUInt16BE(offset);
  const qclass = buf.readUInt16BE(offset + 2);
  return {
    id,
    flags,
    qdcount,
    qname: labels.join(".").toLowerCase(),
    qtype,
    qclass,
    questionEnd: offset + 4
  };
}

export function buildDnsSinkholeResponse(queryBuf, parsed, sinkholeIpv4, ttl = 5) {
  const octets = String(sinkholeIpv4 || "").split(".").map(Number);
  if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    throw new Error(`Invalid sinkhole IPv4: ${sinkholeIpv4}`);
  }
  const questionSlice = queryBuf.subarray(12, parsed.questionEnd);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(parsed.id, 0);
  header.writeUInt16BE(0x8180, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(parsed.qtype === 1 ? 1 : 0, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);

  if (parsed.qtype !== 1) {
    return Buffer.concat([header, questionSlice]);
  }

  const answer = Buffer.alloc(16);
  answer.writeUInt16BE(0xc00c, 0);
  answer.writeUInt16BE(1, 2);
  answer.writeUInt16BE(1, 4);
  answer.writeUInt32BE(ttl, 6);
  answer.writeUInt16BE(4, 10);
  answer[12] = octets[0];
  answer[13] = octets[1];
  answer[14] = octets[2];
  answer[15] = octets[3];
  return Buffer.concat([header, questionSlice, answer]);
}

export function buildDnsNxdomainResponse(queryBuf, parsed) {
  const questionSlice = queryBuf.subarray(12, parsed.questionEnd);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(parsed.id, 0);
  header.writeUInt16BE(0x8183, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(0, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);
  return Buffer.concat([header, questionSlice]);
}

export function encodeDnsQueryPacket(id, hostname, qtype) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  const labelBufs = [];
  for (const label of hostname.split(".")) {
    const b = Buffer.from(label, "utf8");
    labelBufs.push(Buffer.from([b.length]), b);
  }
  labelBufs.push(Buffer.from([0]));
  const tail = Buffer.alloc(4);
  tail.writeUInt16BE(qtype, 0);
  tail.writeUInt16BE(1, 2);
  return Buffer.concat([header, ...labelBufs, tail]);
}

export function extractIpv4AnswersFromDns(replyBuf, questionEnd) {
  const ips = [];
  if (!Buffer.isBuffer(replyBuf) || replyBuf.length < Math.max(12, questionEnd)) return ips;
  const ancount = replyBuf.readUInt16BE(6);
  let off = questionEnd;
  for (let i = 0; i < ancount && off < replyBuf.length; i++) {
    let steps = 0;
    while (off < replyBuf.length && steps++ < 128) {
      const len = replyBuf[off];
      if (len === 0) {
        off += 1;
        break;
      }
      if ((len & 0xc0) === 0xc0) {
        off += 2;
        break;
      }
      off += 1 + len;
    }
    if (off + 10 > replyBuf.length) break;
    const rtype = replyBuf.readUInt16BE(off);
    const rdlen = replyBuf.readUInt16BE(off + 8);
    off += 10;
    if (off + rdlen > replyBuf.length) break;
    if (rtype === 1 && rdlen === 4) {
      ips.push(`${replyBuf[off]}.${replyBuf[off + 1]}.${replyBuf[off + 2]}.${replyBuf[off + 3]}`);
    }
    off += rdlen;
  }
  return ips;
}

export function hasZeroIpv4Answer(replyBuf, questionEnd) {
  return extractIpv4AnswersFromDns(replyBuf, questionEnd).includes("0.0.0.0");
}

export async function forwardDnsToUpstream(queryBuf, qname = "") {
  const host = cleanHost(qname);
  const skipDoh = host === "dns.nextdns.io" || host === "api.nextdns.io" || host.endsWith(".nextdns.io");
  if (!skipDoh) {
    try {
      const res = await fetch(NEXTDNS_DOH_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/dns-message",
          Accept: "application/dns-message"
        },
        body: queryBuf,
        signal: AbortSignal.timeout(2500)
      });
      if (res.ok) {
        return Buffer.from(await res.arrayBuffer());
      }
    } catch {}
  }

  return new Promise((resolve) => {
    const sock = dgram.createSocket("udp4");
    let settled = false;
    const done = (val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        sock.close();
      } catch {}
      resolve(val);
    };
    const timer = setTimeout(() => done(null), 2000);
    sock.on("error", () => done(null));
    sock.on("message", (reply) => done(reply));
    sock.send(queryBuf, 53, NEXTDNS_UDP_FALLBACK, (err) => {
      if (err) done(null);
    });
  });
}

export function createDnsProxyController({
  getGatewayIp,
  isHotspotActive,
  isDomainBlocked,
  shouldInterceptCaptiveProbe = null,
  onWalledGardenIp,
  counters,
  recordEvent
}) {
  let loopbackServer = null;
  let hotspotServer = null;
  let hotspotBoundIp = null;
  const extraSockets = new Map();

  async function handleMessage(sock, msg, rinfo) {
    try {
      const parsed = parseDnsQuery(msg);
      if (!parsed || !parsed.qname) return;
      if (counters) counters.dnsQueriesTotal += 1;

      if (DOH_CANARY_DOMAINS.has(parsed.qname) || DOH_CANARY_DOMAINS.has(cleanHost(parsed.qname))) {
        const nxReply = buildDnsNxdomainResponse(msg, parsed);
        sock.send(nxReply, rinfo.port, rinfo.address);
        return;
      }

      if (
        shouldInterceptCaptiveProbe &&
        CAPTIVE_PROBE_HOSTS.has(parsed.qname) &&
        shouldInterceptCaptiveProbe(parsed.qname)
      ) {
        const sinkIp = getGatewayIp();
        const reply = buildDnsSinkholeResponse(msg, parsed, sinkIp, 3);
        sock.send(reply, rinfo.port, rinfo.address);
        if (parsed.qtype === 1) {
          console.log(`[Captive DNS] ${rinfo.address} -> ${parsed.qname} (A) => ${sinkIp}`);
          if (recordEvent) recordEvent("captive_dns", `${rinfo.address} -> ${parsed.qname} => ${sinkIp}`);
        }
        return;
      }

      if (isDomainBlocked(parsed.qname)) {
        const sinkIp = getGatewayIp();
        const reply = buildDnsSinkholeResponse(msg, parsed, sinkIp, 5);
        sock.send(reply, rinfo.port, rinfo.address);
        if (counters) counters.dnsSinkholeHits += 1;
        if (parsed.qtype === 1) {
          console.log(`[DNS Sinkhole] ${rinfo.address} -> ${parsed.qname} (A) => ${sinkIp}`);
          if (recordEvent) recordEvent("dns_sinkhole", `${rinfo.address} -> ${parsed.qname} => ${sinkIp}`);
        }
        return;
      }

      const upstreamReply = await forwardDnsToUpstream(msg, parsed.qname);
      if (upstreamReply) {
        if (parsed.qtype === 1 && hasZeroIpv4Answer(upstreamReply, parsed.questionEnd)) {
          const sinkIp = getGatewayIp();
          const reply = buildDnsSinkholeResponse(msg, parsed, sinkIp, 5);
          sock.send(reply, rinfo.port, rinfo.address);
          if (counters) counters.dnsSinkholeHits += 1;
          console.log(`[DNS Sinkhole (Upstream 0.0.0.0)] ${rinfo.address} -> ${parsed.qname} (A) => ${sinkIp}`);
          if (recordEvent) recordEvent("dns_sinkhole_upstream", `${rinfo.address} -> ${parsed.qname} => ${sinkIp}`);
          return;
        }
        if (counters) counters.dnsUpstreamForwards += 1;
        if (WALLED_GARDEN_HOST_SET.has(parsed.qname.toLowerCase()) && onWalledGardenIp) {
          for (const ip of extractIpv4AnswersFromDns(upstreamReply, parsed.questionEnd)) {
            onWalledGardenIp(ip);
          }
        }
        sock.send(upstreamReply, rinfo.port, rinfo.address);
      }
    } catch {}
  }

  function bindExtraSocket(targetIp, port = 53, { quiet = false } = {}) {
    if (!targetIp) return null;
    const key = `${targetIp}:${port}`;
    if (extraSockets.has(key)) return extraSockets.get(key);
    const sock = dgram.createSocket("udp4");
    extraSockets.set(key, sock);
    sock.on("message", (msg, rinfo) => handleMessage(sock, msg, rinfo));
    sock.on("error", (err) => {
      if (!quiet) console.warn(`[DNS Listener (${key})] ${err.message}`);
      if (extraSockets.get(key) === sock) extraSockets.delete(key);
      try { sock.close(); } catch {}
    });
    sock.bind(port, targetIp, () => {
      console.log(`DNS Proxy  : udp://${targetIp}:${port} (NextDNS DoH + sinkhole)`);
    });
    return sock;
  }

  function closeExtraSockets() {
    for (const sock of extraSockets.values()) {
      try { sock.close(); } catch {}
    }
    extraSockets.clear();
  }

  function closeHotspotSocket() {
    if (!hotspotServer) return false;
    try {
      hotspotServer.close();
    } catch {}
    hotspotServer = null;
    hotspotBoundIp = null;
    return true;
  }

  function ensureHotspotSocket(targetIp, port = DNS_PROXY_PORT) {
    if (!targetIp || targetIp === "127.0.0.1") return;
    if (hotspotServer && hotspotBoundIp === targetIp) return;
    closeHotspotSocket();
    const sock = dgram.createSocket("udp4");
    hotspotServer = sock;
    hotspotBoundIp = targetIp;
    sock.on("message", (msg, rinfo) => handleMessage(sock, msg, rinfo));
    sock.on("error", (err) => {
      console.error(`[DNS Proxy Error (${targetIp})]`, err.message);
      if (hotspotServer === sock) {
        hotspotServer = null;
        hotspotBoundIp = null;
      }
    });
    sock.bind(port, targetIp, () => {
      console.log(`DNS Proxy  : udp://${targetIp}:${port} (Hotspot listener -> NextDNS DoH + sinkhole)`);
    });
  }

  function start(port = DNS_PROXY_PORT) {
    const sock = dgram.createSocket("udp4");
    loopbackServer = sock;
    sock.on("message", (msg, rinfo) => handleMessage(sock, msg, rinfo));
    sock.on("error", (err) => {
      console.error("[DNS Proxy Error (127.0.0.1)]", err.message);
    });
    sock.bind(port, "127.0.0.1", () => {
      console.log(`DNS Proxy  : udp://127.0.0.1:${port} (Loopback listener)`);
    });

    if (isHotspotActive()) {
      ensureHotspotSocket(getGatewayIp(), port);
    }
    return sock;
  }

  function closeAll() {
    try {
      if (loopbackServer) loopbackServer.close();
    } catch {}
    loopbackServer = null;
    closeHotspotSocket();
    closeExtraSockets();
  }

  return {
    start,
    ensureHotspotSocket,
    closeHotspotSocket,
    bindExtraSocket,
    closeExtraSockets,
    handleMessage,
    closeAll
  };
}
