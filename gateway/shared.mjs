import dgram from "node:dgram";
import dns from "node:dns/promises";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const ENV_LOCAL_PATH = path.resolve(__dirname, "../.env.local");
export const PORTAL_URL = "https://studyshield-id.netlify.app";
export const DEFAULT_SUPABASE_URL = "https://szcrgwpuxbbsaejtucvi.supabase.co";
export const DEFAULT_NEXTDNS_PROFILE_ID = "7c8b39";

export const PUBLIC_DOH_URL = "https://1.1.1.1/dns-query";
export const PUBLIC_DNS_UDP_SERVERS = ["1.1.1.1", "8.8.8.8"];

export const NO_CACHE_HEADERS = Object.freeze({
  "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
  Pragma: "no-cache",
  Expires: "0",
  Connection: "close"
});

export function loadEnvLocalFile(envPath = ENV_LOCAL_PATH) {
  if (!fs.existsSync(envPath)) return;
  try {
    const buf = fs.readFileSync(envPath);
    let raw;
    if (buf.length >= 2 && ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff))) {
      raw = buf.toString("utf16le");
    } else {
      raw = buf.toString("utf8");
    }
    raw = raw.replace(/^\uFEFF/, "").replace(/\0/g, "");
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

export function isPlaceholderKey(val) {
  if (!val) return true;
  if (/^<.*>$/.test(val)) return true;
  return val.includes("YOUR_SUPABASE_SERVICE_KEY");
}

export function normalizeMac(mac) {
  return String(mac || "")
    .trim()
    .replace(/-/g, ":")
    .split(":")
    .filter(Boolean)
    .map((part) => part.padStart(2, "0").toUpperCase())
    .join(":");
}

export function pemCertToDer(pemText) {
  const b64 = String(pemText || "")
    .replace(/-----BEGIN CERTIFICATE-----/g, "")
    .replace(/-----END CERTIFICATE-----/g, "")
    .replace(/\s+/g, "");
  return Buffer.from(b64, "base64");
}

export function readRequestBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

export function serveStaticWebFile(res, webDir, filename, contentType, method = "GET") {
  const filePath = path.join(webDir, filename);
  const content = fs.readFileSync(filePath, "utf8");
  res.writeHead(200, { "Content-Type": contentType });
  if (method === "HEAD") {
    res.end();
    return;
  }
  res.end(content);
}

export function sendRedirectResponse(res, locationUrl) {
  const safeHref = String(locationUrl || "").replace(/"/g, "&quot;");
  res.writeHead(302, {
    Location: locationUrl,
    ...NO_CACHE_HEADERS,
    "Content-Type": "text/html; charset=utf-8"
  });
  res.end(
    `<!DOCTYPE html><html><head><meta http-equiv="refresh" content="0;url=${safeHref}"><title>Redirecting to StudyShield</title></head><body>Redirecting to <a href="${safeHref}">${safeHref}</a>...</body></html>`
  );
}

export function sendCaptiveSuccessResponse(res, rawHost, reqUrlPath) {
  if (rawHost === "captive.apple.com" || String(reqUrlPath || "").includes("hotspot-detect")) {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", ...NO_CACHE_HEADERS });
    res.end("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>");
    return;
  }
  if (rawHost === "www.msftconnecttest.com" || rawHost === "www.msftncsi.com") {
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8", ...NO_CACHE_HEADERS });
    res.end(rawHost === "www.msftncsi.com" ? "Microsoft NCSI" : "Microsoft Connect Test");
    return;
  }
  if (rawHost === "detectportal.firefox.com") {
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8", ...NO_CACHE_HEADERS });
    res.end("success\n");
    return;
  }
  res.writeHead(204, { ...NO_CACHE_HEADERS });
  res.end();
}

const FQDN_STRICT_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*\.[a-z]{2,24}$/;

export function isUsablePublicIpv4(ip, excludedIps = []) {
  const s = String(ip || "").trim();
  const parts = s.split(".");
  if (parts.length !== 4) return false;
  const nums = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return false;
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
    nums.push(n);
  }
  const [a, b] = nums;
  // Strict SSRF / loop guard: reject unspecified, loopback, RFC1918, CGNAT, link-local, multicast & reserved
  if (a === 0) return false; // 0.0.0.0/8
  if (a === 10) return false; // 10.0.0.0/8 (RFC1918)
  if (a === 100 && b >= 64 && b <= 127) return false; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return false; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return false; // 169.254.0.0/16 (link-local)
  if (a === 172 && b >= 16 && b <= 31) return false; // 172.16.0.0/12 (RFC1918)
  if (a === 192 && b === 168) return false; // 192.168.0.0/16 (RFC1918)
  if (a === 198 && (b === 18 || b === 19)) return false; // 198.18.0.0/15 (benchmark)
  if (a >= 224) return false; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
  for (const ex of excludedIps) {
    if (ex && s === ex) return false;
  }
  return true;
}

const publicIpv4Cache = new Map();

export async function resolvePublicIpv4(hostname, { excludedIps = [], ttlMs = 15000 } = {}) {
  const host = String(hostname || "").toLowerCase().replace(/\.+$/, "").trim();
  if (!host || !FQDN_STRICT_RE.test(host)) return null;

  const now = Date.now();
  const cached = publicIpv4Cache.get(host);
  if (cached && cached.expiresAt > now && isUsablePublicIpv4(cached.ip, excludedIps)) {
    return cached.ip;
  }

  // 1. Direct DNS Resolver against unfiltered public resolvers (bypasses /etc/hosts & NextDNS)
  try {
    const resolver = new dns.Resolver();
    resolver.setServers(PUBLIC_DNS_UDP_SERVERS);
    const ips = await resolver.resolve4(host);
    const usable = ips.find((ip) => isUsablePublicIpv4(ip, excludedIps));
    if (usable) {
      publicIpv4Cache.set(host, { ip: usable, expiresAt: now + ttlMs });
      return usable;
    }
  } catch {}

  // 2. Cloudflare DoH JSON via IP literal (works even when campus firewall blocks outbound UDP/53)
  try {
    const res = await fetch(`${PUBLIC_DOH_URL}?name=${encodeURIComponent(host)}&type=A`, {
      headers: { Accept: "application/dns-json" },
      signal: AbortSignal.timeout(2000)
    });
    if (res.ok) {
      const json = await res.json();
      for (const ans of json.Answer || []) {
        if (ans && ans.type === 1 && isUsablePublicIpv4(ans.data, excludedIps)) {
          publicIpv4Cache.set(host, { ip: ans.data, expiresAt: now + ttlMs });
          return ans.data;
        }
      }
    }
  } catch {}

  return null;
}

export async function proxyUnblockedHttp(req, res, rawHost, { excludedIps = [], resolvePassthroughTarget = null } = {}) {
  const target = resolvePassthroughTarget
    ? await resolvePassthroughTarget(rawHost)
    : await resolvePublicIpv4(rawHost, { excludedIps }).then((ip) => (ip ? { host: ip, port: 80 } : null));

  if (!target || !target.host) {
    sendRedirectResponse(res, `https://${rawHost}${req.url || "/"}`);
    return;
  }

  await new Promise((resolve) => {
    const proxyHeaders = { ...req.headers, host: req.headers.host || rawHost, connection: "close" };
    const upstreamReq = http.request(
      {
        host: target.host,
        port: target.port || 80,
        path: req.url || "/",
        method: req.method,
        headers: proxyHeaders,
        timeout: 5000
      },
      (upstreamRes) => {
        const respHeaders = { ...upstreamRes.headers, connection: "close" };
        res.writeHead(upstreamRes.statusCode || 200, respHeaders);
        upstreamRes.pipe(res);
        upstreamRes.on("end", resolve);
        upstreamRes.on("error", resolve);
      }
    );
    upstreamReq.on("timeout", () => {
      upstreamReq.destroy();
    });
    upstreamReq.on("error", () => {
      if (!res.headersSent) {
        sendRedirectResponse(res, `https://${rawHost}${req.url || "/"}`);
      }
      resolve();
    });
    req.pipe(upstreamReq);
  });
}

export async function forwardDnsPacketToPublic(queryBuf) {
  try {
    const res = await fetch(PUBLIC_DOH_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/dns-message",
        Accept: "application/dns-message"
      },
      body: queryBuf,
      signal: AbortSignal.timeout(2000)
    });
    if (res.ok) {
      return Buffer.from(await res.arrayBuffer());
    }
  } catch {}

  for (const serverIp of PUBLIC_DNS_UDP_SERVERS) {
    const reply = await new Promise((resolve) => {
      const sock = dgram.createSocket("udp4");
      let settled = false;
      const done = (val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try { sock.close(); } catch {}
        resolve(val);
      };
      const timer = setTimeout(() => done(null), 1500);
      sock.on("error", () => done(null));
      sock.on("message", (msg) => done(msg));
      sock.send(queryBuf, 53, serverIp, (err) => {
        if (err) done(null);
      });
    });
    if (reply) return reply;
  }
  return null;
}

export function createWalledGardenResolver({
  supabaseUrl,
  portalUrl = PORTAL_URL,
  initialEntries = [],
  ttlMs = 60000
}) {
  const cached = new Set(initialEntries);
  const baseCount = cached.size;
  let lastResolveAt = 0;

  async function resolveIps(selfGateway = null) {
    if (selfGateway) cached.add(selfGateway);
    const now = Date.now();
    if (now - lastResolveAt < ttlMs && cached.size > baseCount) {
      return [...cached].sort();
    }

    const hosts = [
      new URL(portalUrl).hostname,
      new URL(supabaseUrl).hostname,
      "cdn.jsdelivr.net",
      "dns.nextdns.io",
      "api.nextdns.io"
    ];
    for (const h of hosts) {
      try {
        (await dns.resolve4(h)).forEach((ip) => cached.add(ip));
      } catch {}
      try {
        (await dns.resolve6(h)).forEach((ip) => cached.add(ip));
      } catch {}
    }
    lastResolveAt = now;
    return [...cached].sort();
  }

  return { cached, resolveIps };
}

export async function handlePolicyProxy(req, res, { policyHandler, portalUrl = PORTAL_URL }) {
  const body = await readRequestBody(req);
  if (process.env.NEXTDNS_API_KEY) {
    process.env.NEXTDNS_PROFILE_ID = process.env.NEXTDNS_PROFILE_ID || DEFAULT_NEXTDNS_PROFILE_ID;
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
  const upstream = await fetch(`${portalUrl}/.netlify/functions/policy`, {
    method: req.method,
    headers: proxyHeaders,
    body: req.method !== "GET" && req.method !== "HEAD" ? body : undefined
  });
  const text = await upstream.text();
  res.writeHead(upstream.status, {
    "Content-Type": upstream.headers.get("content-type") || "application/json",
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
  });
  res.end(text);
}
