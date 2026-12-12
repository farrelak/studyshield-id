import dns from "node:dns/promises";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const ENV_LOCAL_PATH = path.resolve(__dirname, "../.env.local");
export const PORTAL_URL = "https://studyshield-id.netlify.app";
export const DEFAULT_SUPABASE_URL = "https://szcrgwpuxbbsaejtucvi.supabase.co";
export const DEFAULT_NEXTDNS_PROFILE_ID = "7c8b39";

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
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
  });
  res.end(text);
}
