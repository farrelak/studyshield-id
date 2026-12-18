import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import stream from "node:stream";
import tls from "node:tls";
import { fileURLToPath } from "node:url";
import { cleanHost, getCanonicalServiceDomain, isValidDomain } from "../policy.mjs";
import { NO_CACHE_HEADERS, resolvePublicIpv4 } from "../shared.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const HTTPS_REDIRECT_PORT = 8443;
export const CERTS_DIR = path.join(__dirname, "certs");
export const CA_KEY_PATH = path.join(CERTS_DIR, "studyshield-ca.key");
export const CA_CERT_PATH = path.join(CERTS_DIR, "studyshield-ca.crt");
export const CA_SERIAL_PATH = path.join(CERTS_DIR, "studyshield-ca.srl");
export const LEAF_KEY_PATH = path.join(CERTS_DIR, "studyshield-leaf.key");
export const DEFAULT_CERT_PATH = path.join(CERTS_DIR, "studyshield-default.crt");

const HOSTNAME_RE = /^[a-z0-9.-]{1,253}$/;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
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

export function extractTlsSni(buf) {
  try {
    if (!Buffer.isBuffer(buf) || buf.length < 43) return null;
    if (buf[0] !== 0x16 || buf[5] !== 0x01) return null;
    let pos = 5 + 4 + 2 + 32; // TLS record(5) + handshake(4) + client_version(2) + random(32)
    if (pos >= buf.length) return null;
    const sidLen = buf[pos];
    pos += 1 + sidLen;
    if (pos + 2 > buf.length) return null;
    const csLen = buf.readUInt16BE(pos);
    pos += 2 + csLen;
    if (pos + 1 > buf.length) return null;
    const compLen = buf[pos];
    pos += 1 + compLen;
    if (pos + 2 > buf.length) return null;
    const extTotal = buf.readUInt16BE(pos);
    pos += 2;
    const end = Math.min(buf.length, pos + extTotal);
    while (pos + 4 <= end) {
      const extType = buf.readUInt16BE(pos);
      const extLen = buf.readUInt16BE(pos + 2);
      pos += 4;
      if (pos + extLen > end) break;
      if (extType === 0x0000 && extLen >= 5) {
        const listLen = buf.readUInt16BE(pos);
        let spos = pos + 2;
        const send = Math.min(pos + extLen, spos + listLen);
        while (spos + 3 <= send) {
          const nameType = buf[spos];
          const nameLen = buf.readUInt16BE(spos + 1);
          spos += 3;
          if (spos + nameLen > send) break;
          if (nameType === 0x00) {
            return sanitizeHostname(buf.subarray(spos, spos + nameLen).toString("ascii"));
          }
          spos += nameLen;
        }
      }
      pos += extLen;
    }
  } catch {
    return null;
  }
  return null;
}

class PrependedSocket extends stream.Duplex {
  constructor(rawSocket, initialChunk) {
    super();
    this._raw = rawSocket;
    this._initial = initialChunk;
    this.remoteAddress = rawSocket.remoteAddress;
    this.remotePort = rawSocket.remotePort;
    this.remoteFamily = rawSocket.remoteFamily;
    this.localAddress = rawSocket.localAddress;
    this.localPort = rawSocket.localPort;

    rawSocket.on("data", (chunk) => {
      if (!this.push(chunk)) {
        rawSocket.pause();
      }
    });
    rawSocket.on("end", () => this.push(null));
    rawSocket.on("error", (err) => this.destroy(err));
    rawSocket.on("close", () => {
      if (!this.destroyed) this.destroy();
    });
  }

  _read() {
    if (this._initial) {
      const first = this._initial;
      this._initial = null;
      if (!this.push(first)) return;
    }
    this._raw.resume();
  }

  _write(chunk, encoding, callback) {
    if (this._raw.destroyed || !this._raw.writable) {
      callback();
      return;
    }
    this._raw.write(chunk, encoding, callback);
  }

  _final(callback) {
    if (this._raw.destroyed || !this._raw.writable) {
      callback();
      return;
    }
    this._raw.end(callback);
  }

  _destroy(err, callback) {
    try {
      this._raw.destroy();
    } catch {}
    callback(err);
  }

  setTimeout(msecs, cb) {
    this._raw.setTimeout(msecs, cb);
    return this;
  }

  setNoDelay(enable) {
    if (typeof this._raw.setNoDelay === "function") this._raw.setNoDelay(enable);
    return this;
  }

  setKeepAlive(enable, initialDelay) {
    if (typeof this._raw.setKeepAlive === "function") this._raw.setKeepAlive(enable, initialDelay);
    return this;
  }
}

function buildSanExtension(hostname) {
  if (IPV4_RE.test(hostname)) {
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
  isDomainBlocked = null,
  resolvePassthroughTarget = null,
  counters,
  recordEvent
}) {
  ensureCampusCa();
  const defaultCertPem = fs.readFileSync(DEFAULT_CERT_PATH, "utf8");
  const activePassthroughs = new Set();

  function isClientUnapproved(rawIp) {
    if (isUnapprovedClient) return isUnapprovedClient(rawIp);
    return !alwaysRedirectToPortal && !isDnsOnlyMode && !(getLiveApprovedIps ? getLiveApprovedIps().has(rawIp) : false);
  }

  async function resolveTargetForHost(hostname) {
    if (resolvePassthroughTarget) {
      return await resolvePassthroughTarget(hostname);
    }
    if (!isValidDomain(hostname)) return null;
    const gwIp = getGatewayIp ? getGatewayIp() : null;
    const realIp = await resolvePublicIpv4(hostname, { excludedIps: [gwIp, bindHost] });
    return realIp ? { host: realIp, port: 443 } : null;
  }

  async function reverseProxyUnblockedHttps(req, res, rawHost, rawIp) {
    const target = await resolveTargetForHost(rawHost);
    if (!target || !target.host) {
      res.writeHead(503, { "Content-Type": "text/plain; charset=utf-8", ...NO_CACHE_HEADERS });
      res.end("Upstream temporarily unavailable; please refresh.");
      return;
    }

    await new Promise((resolve) => {
      const proxyHeaders = { ...req.headers, host: req.headers.host || rawHost, connection: "close" };
      const reqOpts = {
        host: target.host,
        port: target.port || 443,
        servername: rawHost,
        path: req.url || "/",
        method: req.method,
        headers: proxyHeaders,
        timeout: 10000
      };
      if (target.ca) reqOpts.ca = target.ca;

      const upstreamReq = https.request(reqOpts, (upstreamRes) => {
        if (counters) counters.httpsPassthroughs = (counters.httpsPassthroughs || 0) + 1;
        console.log(`[HTTPS Proxy] ${rawIp} https://${rawHost}${req.url || "/"} -> ${target.host}:${target.port || 443} (unblocked)`);
        if (recordEvent) recordEvent("https_proxy", `${rawIp} https://${rawHost} -> ${target.host}`);
        const respHeaders = { ...upstreamRes.headers, connection: "close" };
        delete respHeaders["keep-alive"];
        res.writeHead(upstreamRes.statusCode || 200, respHeaders);
        upstreamRes.pipe(res);
        upstreamRes.on("end", resolve);
        upstreamRes.on("error", resolve);
      });
      upstreamReq.on("timeout", () => {
        upstreamReq.destroy();
      });
      upstreamReq.on("error", () => {
        if (!res.headersSent) {
          res.writeHead(502, { "Content-Type": "text/plain; charset=utf-8", ...NO_CACHE_HEADERS });
          res.end("Could not reach upstream origin; please refresh.");
        }
        resolve();
      });
      req.pipe(upstreamReq);
    });
  }

  const httpOverTlsServer = http.createServer(async (req, res) => {
    try {
      const currentGatewayIp = getGatewayIp();
      const headerHost = String(req.headers.host || "").split(":")[0].toLowerCase().trim();
      const sniHost = String(req.socket?.servername || "").toLowerCase().trim();
      const rawHost = headerHost || sniHost || "blocked-site";
      const rawIp = String(req.socket?._studyshieldClientIp || req.socket?.remoteAddress || "").replace(/^::ffff:/, "");
      const clientMac = getClientMac
        ? getClientMac(rawIp)
        : (readHotspotClients ? readHotspotClients(hotspotIface).ipToMac.get(rawIp) : null);
      const macParam = clientMac ? `&mac=${encodeURIComponent(clientMac)}` : "";
      const unapproved = isClientUnapproved(rawIp);

      // Layer-2 fallback: if an approved client reached the HTTPS handler for a domain
      // that is NO LONGER blocked (e.g. reused TLS socket or missing SNI), reverse-proxy
      // directly to the real upstream with servername + Connection: close instead of looping!
      if (!unapproved && isDomainBlocked && isValidDomain(rawHost) && !isDomainBlocked(rawHost)) {
        await reverseProxyUnblockedHttps(req, res, rawHost, rawIp);
        return;
      }

      let target;
      if (unapproved) {
        target = `http://${currentGatewayIp}:8787/portal?tab=mac&captive=1${macParam}`;
      } else {
        const blockedDomain = getCanonicalServiceDomain(rawHost) || cleanHost(rawHost) || rawHost;
        target = `${portalUrl}/?domain=${encodeURIComponent(blockedDomain)}`;
      }

      if (counters) counters.httpsRedirects = (counters.httpsRedirects || 0) + 1;
      console.log(`[HTTPS Redirect] ${rawIp} https://${rawHost}${req.url || "/"} -> ${target}`);
      if (recordEvent) recordEvent("https_redirect", `${rawIp} https://${rawHost} -> ${target}`);

      const safeHref = target.replace(/"/g, "&quot;");
      res.writeHead(302, {
        Location: target,
        ...NO_CACHE_HEADERS,
        "Content-Type": "text/html; charset=utf-8"
      });
      res.end(
        `<!DOCTYPE html><html><head><meta http-equiv="refresh" content="0;url=${safeHref}"><title>Redirecting to StudyShield</title></head><body>Redirecting to <a href="${safeHref}">${safeHref}</a>...</body></html>`
      );
    } catch (err) {
      if (!res.headersSent) {
        res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8", Connection: "close" });
        res.end("Redirect error: " + err.message);
      }
    }
  });
  httpOverTlsServer.keepAliveTimeout = 0;

  function handoffToTlsRedirector(clientSocket, firstChunk, rawIp) {
    const wrapped = new PrependedSocket(clientSocket, firstChunk);
    wrapped.on("error", () => {});
    const tlsSocket = new tls.TLSSocket(wrapped, {
      isServer: true,
      key: cachedLeafKeyPem,
      cert: `${defaultCertPem}\n${cachedCaPem}`,
      SNICallback(servername, cb) {
        try {
          cb(null, getDomainSecureContext(servername));
        } catch (err) {
          cb(err);
        }
      }
    });
    tlsSocket._studyshieldClientIp = rawIp;
    tlsSocket.on("error", () => {
      try { clientSocket.destroy(); } catch {}
    });
    httpOverTlsServer.emit("connection", tlsSocket);
  }

  function handleConnection(clientSocket) {
    clientSocket.on("error", () => {});
    clientSocket.setTimeout(5000, () => {
      try { clientSocket.destroy(); } catch {}
    });

    clientSocket.once("data", async (firstChunk) => {
      clientSocket.pause();
      clientSocket.setTimeout(0);

      const rawIp = (clientSocket.remoteAddress || "").replace(/^::ffff:/, "");
      const sni = extractTlsSni(firstChunk);
      const unapproved = isClientUnapproved(rawIp);

      // Layer-1 transparent TCP SNI passthrough when a domain is NO LONGER blocked,
      // so browsers with a stale in-process DNS cache (e.g. netflix.com -> 127.0.0.1)
      // connect directly to the real origin with its real TLS certificate!
      const canPassthrough = Boolean(
        isDomainBlocked &&
          !unapproved &&
          sni &&
          !IPV4_RE.test(sni) &&
          isValidDomain(sni) &&
          !isDomainBlocked(sni)
      );

      if (canPassthrough) {
        try {
          const target = await resolveTargetForHost(sni);
          if (target && target.host) {
            const upstream = net.connect({ host: target.host, port: target.port || 443 });
            const entry = { client: clientSocket, upstream, domain: sni };
            activePassthroughs.add(entry);

            const cleanupEntry = () => {
              activePassthroughs.delete(entry);
              if (!clientSocket.destroyed) clientSocket.destroy();
              if (!upstream.destroyed) upstream.destroy();
            };

            upstream.setTimeout(15000, cleanupEntry);
            upstream.on("error", cleanupEntry);
            upstream.on("close", cleanupEntry);
            clientSocket.on("close", cleanupEntry);
            clientSocket.on("error", cleanupEntry);

            upstream.once("connect", () => {
              upstream.setTimeout(0);
              if (counters) counters.httpsPassthroughs = (counters.httpsPassthroughs || 0) + 1;
              console.log(`[HTTPS Passthrough] ${rawIp} https://${sni} -> ${target.host}:${target.port || 443} (unblocked)`);
              if (recordEvent) recordEvent("https_passthrough", `${rawIp} https://${sni} -> ${target.host}`);
              upstream.write(firstChunk);
              clientSocket.pipe(upstream);
              upstream.pipe(clientSocket);
              clientSocket.resume();
            });
            return;
          }
        } catch {}
      }

      handoffToTlsRedirector(clientSocket, firstChunk, rawIp);
    });
  }

  const tcpServer = net.createServer(handleConnection);

  tcpServer.closeBlockedPassthroughs = (checkBlockedFn) => {
    const fn = checkBlockedFn || isDomainBlocked;
    if (!fn) return 0;
    let closed = 0;
    for (const entry of [...activePassthroughs]) {
      if (fn(entry.domain)) {
        activePassthroughs.delete(entry);
        try { entry.client.destroy(); } catch {}
        try { entry.upstream.destroy(); } catch {}
        closed += 1;
      }
    }
    return closed;
  };

  const origClose = tcpServer.close.bind(tcpServer);
  tcpServer.close = (cb) => {
    for (const entry of [...activePassthroughs]) {
      activePassthroughs.delete(entry);
      try { entry.client.destroy(); } catch {}
      try { entry.upstream.destroy(); } catch {}
    }
    try { httpOverTlsServer.close(); } catch {}
    return origClose(cb);
  };

  tcpServer.on("error", (err) => {
    console.warn(`[HTTPS Redirect Warning] Could not bind ${bindHost}:${port} (${err.message})`);
  });

  tcpServer.listen(port, bindHost, () => {
    if (port === 0) return;
    const displayHost = bindHost === "0.0.0.0" ? getGatewayIp() : bindHost;
    console.log(`HTTPS Redir: https://${displayHost}:${port}/ -> ${portalUrl} (Campus CA: ${CA_CERT_PATH})`);
  });

  return tcpServer;
}
