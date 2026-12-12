import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { fileURLToPath } from "node:url";
import { cleanHost } from "./dns-proxy.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const HTTPS_REDIRECT_PORT = 8443;
export const CERTS_DIR = path.join(__dirname, "certs");
export const CA_KEY_PATH = path.join(CERTS_DIR, "studyshield-ca.key");
export const CA_CERT_PATH = path.join(CERTS_DIR, "studyshield-ca.crt");
export const CA_SERIAL_PATH = path.join(CERTS_DIR, "studyshield-ca.srl");
export const LEAF_KEY_PATH = path.join(CERTS_DIR, "studyshield-leaf.key");
export const DEFAULT_CERT_PATH = path.join(CERTS_DIR, "studyshield-default.crt");

const HOSTNAME_RE = /^[a-z0-9.-]{1,253}$/;
const MAX_CERT_CACHE = 200;
const domainContextCache = new Map();

let cachedCaPem = null;
let cachedLeafKeyPem = null;
let defaultSecureContext = null;
let resolvedOpenSslBin = undefined;

export function findOpenSslBinary() {
  if (resolvedOpenSslBin !== undefined) return resolvedOpenSslBin;
  const candidates =
    process.platform === "win32"
      ? [
          "openssl",
          "C:\\Program Files\\Git\\usr\\bin\\openssl.exe",
          "C:\\Program Files\\Git\\mingw64\\bin\\openssl.exe",
          "C:\\Program Files (x86)\\Git\\usr\\bin\\openssl.exe"
        ]
      : ["openssl"];
  for (const bin of candidates) {
    try {
      if (bin.includes("\\") && !fs.existsSync(bin)) continue;
      execFileSync(bin, ["version"], { stdio: "ignore", windowsHide: true });
      resolvedOpenSslBin = bin;
      return bin;
    } catch {}
  }
  resolvedOpenSslBin = null;
  return null;
}

function requireOpenSslBinary() {
  const bin = findOpenSslBinary();
  if (!bin) throw new Error("OpenSSL binary not found (install Git for Windows or OpenSSL)");
  return bin;
}

function sanitizeHostname(rawHost) {
  const host = String(rawHost || "").split(":")[0].toLowerCase().replace(/\.+$/, "").trim();
  if (!host || !HOSTNAME_RE.test(host) || host.includes("..")) return null;
  return host;
}

function buildSanExtension(hostname) {
  const isIp = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname);
  if (isIp) {
    return [
      "basicConstraints=critical,CA:FALSE",
      "keyUsage=critical,digitalSignature,keyEncipherment",
      "extendedKeyUsage=serverAuth",
      "authorityKeyIdentifier=keyid,issuer",
      `subjectAltName=IP:${hostname},DNS:studyshield.local`
    ].join("\n");
  }

  const base = cleanHost(hostname) || hostname;
  const dnsNames = new Set([hostname, base, `*.${base}`]);
  const sanList = [...dnsNames].map((d) => `DNS:${d}`).join(",");
  return [
    "basicConstraints=critical,CA:FALSE",
    "keyUsage=critical,digitalSignature,keyEncipherment",
    "extendedKeyUsage=serverAuth",
    "authorityKeyIdentifier=keyid,issuer",
    `subjectAltName=${sanList}`
  ].join("\n");
}

function signLeafCert(commonName, extBody) {
  const nonce = `${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
  const csrPath = path.join(os.tmpdir(), `ss_leaf_${nonce}.csr`);
  const extPath = path.join(os.tmpdir(), `ss_ext_${nonce}.cnf`);
  const outPath = path.join(os.tmpdir(), `ss_leaf_${nonce}.crt`);

  try {
    const opensslBin = requireOpenSslBinary();
    fs.writeFileSync(extPath, extBody + "\n", { encoding: "utf8", mode: 0o600 });
    execFileSync(
      opensslBin,
      ["req", "-new", "-key", LEAF_KEY_PATH, "-subj", `/CN=${commonName}`, "-out", csrPath],
      { stdio: "ignore", windowsHide: true }
    );
    const serialArgs = fs.existsSync(CA_SERIAL_PATH)
      ? ["-CAserial", CA_SERIAL_PATH]
      : ["-CAcreateserial", "-CAserial", CA_SERIAL_PATH];
    execFileSync(
      opensslBin,
      [
        "x509",
        "-req",
        "-in",
        csrPath,
        "-CA",
        CA_CERT_PATH,
        "-CAkey",
        CA_KEY_PATH,
        ...serialArgs,
        "-out",
        outPath,
        "-days",
        "365",
        "-sha256",
        "-extfile",
        extPath
      ],
      { stdio: "ignore", windowsHide: true }
    );
    return fs.readFileSync(outPath, "utf8");
  } finally {
    for (const p of [csrPath, extPath, outPath]) {
      try {
        if (fs.existsSync(p)) fs.unlinkSync(p);
      } catch {}
    }
  }
}

export function ensureCampusCa() {
  fs.mkdirSync(CERTS_DIR, { recursive: true, mode: 0o755 });

  if (!fs.existsSync(CA_KEY_PATH) || !fs.existsSync(CA_CERT_PATH)) {
    const caConfPath = path.join(os.tmpdir(), `ss_ca_${process.pid}.cnf`);
    try {
      fs.writeFileSync(
        caConfPath,
        [
          "[req]",
          "prompt = no",
          "distinguished_name = dn",
          "x509_extensions = v3_ca",
          "[dn]",
          "CN = StudyShield Campus Root CA",
          "O = President University Dormitory NAC",
          "C = ID",
          "[v3_ca]",
          "basicConstraints = critical,CA:TRUE,pathlen:0",
          "keyUsage = critical,keyCertSign,cRLSign",
          "subjectKeyIdentifier = hash"
        ].join("\n") + "\n",
        { encoding: "utf8", mode: 0o600 }
      );
      const opensslBin = requireOpenSslBinary();
      execFileSync(
        opensslBin,
        [
          "req",
          "-x509",
          "-newkey",
          "rsa:2048",
          "-nodes",
          "-sha256",
          "-days",
          "3650",
          "-keyout",
          CA_KEY_PATH,
          "-out",
          CA_CERT_PATH,
          "-config",
          caConfPath
        ],
        { stdio: "ignore", windowsHide: true }
      );
      fs.chmodSync(CA_KEY_PATH, 0o600);
      fs.chmodSync(CA_CERT_PATH, 0o644);
    } finally {
      try {
        if (fs.existsSync(caConfPath)) fs.unlinkSync(caConfPath);
      } catch {}
    }
  }

  if (!fs.existsSync(LEAF_KEY_PATH)) {
    const opensslBin = requireOpenSslBinary();
    execFileSync(opensslBin, ["genrsa", "-out", LEAF_KEY_PATH, "2048"], { stdio: "ignore", windowsHide: true });
    fs.chmodSync(LEAF_KEY_PATH, 0o600);
  }

  if (!fs.existsSync(DEFAULT_CERT_PATH)) {
    const defaultExt = [
      "basicConstraints=critical,CA:FALSE",
      "keyUsage=critical,digitalSignature,keyEncipherment",
      "extendedKeyUsage=serverAuth",
      "authorityKeyIdentifier=keyid,issuer",
      "subjectAltName=DNS:studyshield.local,IP:192.168.2.1"
    ].join("\n");
    const defaultPem = signLeafCert("studyshield.local", defaultExt);
    fs.writeFileSync(DEFAULT_CERT_PATH, defaultPem, { encoding: "utf8", mode: 0o644 });
  }

  cachedCaPem = fs.readFileSync(CA_CERT_PATH, "utf8");
  cachedLeafKeyPem = fs.readFileSync(LEAF_KEY_PATH, "utf8");
  if (!defaultSecureContext) {
    const defaultCertPem = fs.readFileSync(DEFAULT_CERT_PATH, "utf8");
    defaultSecureContext = tls.createSecureContext({
      key: cachedLeafKeyPem,
      cert: `${defaultCertPem}\n${cachedCaPem}`
    });
  }

  return { caCertPath: CA_CERT_PATH, caKeyPath: CA_KEY_PATH };
}

export function ensureMacSystemTrustCa() {
  ensureCampusCa();
  try {
    execFileSync(
      "security",
      ["add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", CA_CERT_PATH],
      { stdio: "ignore" }
    );
    console.log("[Campus CA] Trusted StudyShield Campus Root CA in macOS System Keychain");
    return true;
  } catch (err) {
    console.warn(`[Campus CA Warning] Could not add CA to System Keychain (${err.message})`);
    return false;
  }
}

export function ensureWindowsSystemTrustCa() {
  ensureCampusCa();
  try {
    execFileSync("certutil", ["-addstore", "-f", "Root", CA_CERT_PATH], { stdio: "ignore", windowsHide: true });
    console.log("[Campus CA] Trusted StudyShield Campus Root CA in Windows Local Machine Root store");
    return true;
  } catch (err) {
    console.warn(`[Campus CA Warning] Could not add CA to Windows Root store (${err.message})`);
    return false;
  }
}

export function getDomainSecureContext(servername) {
  if (!cachedCaPem || !cachedLeafKeyPem || !defaultSecureContext) {
    ensureCampusCa();
  }
  const host = sanitizeHostname(servername);
  if (!host) return defaultSecureContext;

  const cacheKey = cleanHost(host) || host;
  if (domainContextCache.has(cacheKey)) {
    return domainContextCache.get(cacheKey);
  }

  try {
    const certPem = signLeafCert(host, buildSanExtension(host));
    const ctx = tls.createSecureContext({
      key: cachedLeafKeyPem,
      cert: `${certPem}\n${cachedCaPem}`
    });
    if (domainContextCache.size >= MAX_CERT_CACHE) {
      const oldestKey = domainContextCache.keys().next().value;
      domainContextCache.delete(oldestKey);
    }
    domainContextCache.set(cacheKey, ctx);
    return ctx;
  } catch {
    return defaultSecureContext;
  }
}

export function startHttpsRedirectServer({
  port = HTTPS_REDIRECT_PORT,
  bindHost = "0.0.0.0",
  alwaysRedirectToPortal = false,
  hotspotIface,
  portalUrl,
  getGatewayIp,
  isDnsOnlyMode,
  readHotspotClients,
  getLiveApprovedIps,
  getClientMac = null,
  isUnapprovedClient = null,
  counters,
  recordEvent
}) {
  ensureCampusCa();
  const defaultCertPem = fs.readFileSync(DEFAULT_CERT_PATH, "utf8");

  const server = https.createServer(
    {
      key: cachedLeafKeyPem,
      cert: `${defaultCertPem}\n${cachedCaPem}`,
      SNICallback(servername, cb) {
        try {
          cb(null, getDomainSecureContext(servername));
        } catch (err) {
          cb(err);
        }
      }
    },
    (req, res) => {
      try {
        const currentGatewayIp = getGatewayIp();
        const headerHost = String(req.headers.host || "").split(":")[0].toLowerCase().trim();
        const sniHost = String(req.socket?.servername || "").toLowerCase().trim();
        const rawHost = headerHost || sniHost || "blocked-site";
        const rawIp = (req.socket?.remoteAddress || "").replace(/^::ffff:/, "");
        const clientMac = getClientMac
          ? getClientMac(rawIp)
          : (readHotspotClients ? readHotspotClients(hotspotIface).ipToMac.get(rawIp) : null);
        const macParam = clientMac ? `&mac=${encodeURIComponent(clientMac)}` : "";
        const unapproved = isUnapprovedClient
          ? isUnapprovedClient(rawIp)
          : !alwaysRedirectToPortal && !isDnsOnlyMode && !(getLiveApprovedIps ? getLiveApprovedIps().has(rawIp) : false);

        let target;
        if (unapproved) {
          target = `http://${currentGatewayIp}:8787/portal?tab=mac&captive=1${macParam}`;
        } else {
          const blockedDomain = cleanHost(rawHost) || rawHost;
          target = `${portalUrl}/?domain=${encodeURIComponent(blockedDomain)}`;
        }

        if (counters) counters.httpsRedirects = (counters.httpsRedirects || 0) + 1;
        console.log(`[HTTPS Redirect] ${rawIp} https://${rawHost}${req.url || "/"} -> ${target}`);
        if (recordEvent) recordEvent("https_redirect", `${rawIp} https://${rawHost} -> ${target}`);

        const safeHref = target.replace(/"/g, "&quot;");
        res.writeHead(302, {
          Location: target,
          "Cache-Control": "no-store, no-cache, must-revalidate",
          Connection: "close",
          "Content-Type": "text/html; charset=utf-8"
        });
        res.end(
          `<!DOCTYPE html><html><head><meta http-equiv="refresh" content="0;url=${safeHref}"><title>Redirecting to StudyShield</title></head><body>Redirecting to <a href="${safeHref}">${safeHref}</a>...</body></html>`
        );
      } catch (err) {
        res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8", Connection: "close" });
        res.end("Redirect error: " + err.message);
      }
    }
  );

  server.on("error", (err) => {
    console.warn(`[HTTPS Redirect Warning] Could not bind ${bindHost}:${port} (${err.message})`);
  });

  server.listen(port, bindHost, () => {
    if (port === 0) return;
    const displayHost = bindHost === "0.0.0.0" ? getGatewayIp() : bindHost;
    console.log(`HTTPS Redir: https://${displayHost}:${port}/ -> ${portalUrl} (Campus CA: ${CA_CERT_PATH})`);
  });

  return server;
}
