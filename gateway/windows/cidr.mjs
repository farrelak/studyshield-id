const GLOBAL_V6_START = 0x2000n << 112n;
const GLOBAL_V6_END = (0x4000n << 112n) - 1n;

export function ipv4ToUint32(ip) {
  const parts = String(ip || "").trim().split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    val = val * 256 + n;
  }
  return val;
}

function uint32ToIpv4(num) {
  const n = num >>> 0;
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
}

export function parseCidrRange(entry) {
  const raw = String(entry || "").trim();
  if (!raw || raw.includes(":")) return null;
  const [ipPart, prefixPart] = raw.split("/");
  const ipNum = ipv4ToUint32(ipPart);
  if (ipNum === null) return null;
  const prefix = prefixPart === undefined ? 32 : Number(prefixPart);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  if (prefix === 0) return [0, 0xffffffff];
  const blockSize = 2 ** (32 - prefix);
  const start = Math.floor(ipNum / blockSize) * blockSize;
  return [start, start + blockSize - 1];
}

export function buildIpv4ComplementCidrs(excludeList) {
  const ranges = excludeList.map(parseCidrRange).filter(Boolean);
  ranges.sort((a, b) => a[0] - b[0] || a[1] - b[1]);

  const merged = [];
  for (const r of ranges) {
    if (!merged.length || r[0] > merged[merged.length - 1][1] + 1) {
      merged.push([r[0], r[1]]);
    } else {
      merged[merged.length - 1][1] = Math.max(merged[merged.length - 1][1], r[1]);
    }
  }

  const allowedGaps = [];
  let cursor = 0;
  for (const [exStart, exEnd] of merged) {
    if (cursor < exStart) allowedGaps.push([cursor, exStart - 1]);
    cursor = Math.max(cursor, exEnd + 1);
  }
  if (cursor <= 0xffffffff) allowedGaps.push([cursor, 0xffffffff]);

  const cidrs = [];
  for (const [gapStart, gapEnd] of allowedGaps) {
    let lo = gapStart;
    while (lo <= gapEnd) {
      let maxK = 0;
      for (let k = 32; k >= 0; k--) {
        const size = 2 ** k;
        if (lo % size === 0 && lo + size - 1 <= gapEnd) {
          maxK = k;
          break;
        }
      }
      cidrs.push(`${uint32ToIpv4(lo)}/${32 - maxK}`);
      lo += 2 ** maxK;
    }
  }
  return { cidrs, mergedExcludes: merged };
}

export function ipv6ToBigInt(ip) {
  const clean = String(ip || "").trim().split("%")[0];
  if (!clean || !clean.includes(":")) return null;
  const parts = clean.split("::");
  if (parts.length > 2) return null;

  let groups;
  if (parts.length === 2) {
    const left = parts[0] ? parts[0].split(":") : [];
    const right = parts[1] ? parts[1].split(":") : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill("0"), ...right];
  } else {
    groups = clean.split(":");
    if (groups.length !== 8) return null;
  }

  let res = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    res = (res << 16n) | BigInt(parseInt(g, 16));
  }
  return res;
}

function bigIntToIpv6(num) {
  const groups = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(((num >> BigInt(i * 16)) & 0xffffn).toString(16));
  }
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === "0") {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) return groups.join(":");
  return `${groups.slice(0, bestStart).join(":")}::${groups.slice(bestStart + bestLen).join(":")}`;
}

export function parseIpv6CidrRange(entry) {
  const raw = String(entry || "").trim();
  if (!raw || !raw.includes(":")) return null;
  const [ipPart, prefixPart] = raw.split("/");
  const ipBig = ipv6ToBigInt(ipPart);
  if (ipBig === null) return null;
  const prefix = prefixPart === undefined ? 128 : Number(prefixPart);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return null;
  const shift = BigInt(128 - prefix);
  const blockSize = 1n << shift;
  const start = (ipBig >> shift) << shift;
  const end = start + blockSize - 1n;
  if (end < GLOBAL_V6_START || start > GLOBAL_V6_END) return null;
  return [start < GLOBAL_V6_START ? GLOBAL_V6_START : start, end > GLOBAL_V6_END ? GLOBAL_V6_END : end];
}

export function buildIpv6ComplementCidrs(excludeList) {
  const ranges = excludeList.map(parseIpv6CidrRange).filter(Boolean);
  ranges.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));

  const merged = [];
  for (const r of ranges) {
    if (!merged.length || r[0] > merged[merged.length - 1][1] + 1n) {
      merged.push([r[0], r[1]]);
    } else if (r[1] > merged[merged.length - 1][1]) {
      merged[merged.length - 1][1] = r[1];
    }
  }

  const allowedGaps = [];
  let cursor = GLOBAL_V6_START;
  for (const [exStart, exEnd] of merged) {
    if (cursor < exStart) allowedGaps.push([cursor, exStart - 1n]);
    if (exEnd + 1n > cursor) cursor = exEnd + 1n;
  }
  if (cursor <= GLOBAL_V6_END) allowedGaps.push([cursor, GLOBAL_V6_END]);

  const cidrs = [];
  for (const [gapStart, gapEnd] of allowedGaps) {
    let lo = gapStart;
    while (lo <= gapEnd) {
      let maxK = 0;
      for (let k = 125; k >= 0; k--) {
        const size = 1n << BigInt(k);
        if ((lo & (size - 1n)) === 0n && lo + size - 1n <= gapEnd) {
          maxK = k;
          break;
        }
      }
      cidrs.push(`${bigIntToIpv6(lo)}/${128 - maxK}`);
      lo += 1n << BigInt(maxK);
    }
  }
  return { cidrs, mergedExcludes: merged };
}

export function runCidrSelfTest() {
  const v4Excludes = [
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "45.90.28.0/24",
    "45.90.30.0/24",
    "192.168.1.1",
    "104.18.0.1"
  ];
  const { cidrs: v4Cidrs, mergedExcludes: v4Ex } = buildIpv4ComplementCidrs(v4Excludes);
  const v4CompRanges = v4Cidrs.map(parseCidrRange);
  let totalV4Comp = 0;
  for (let i = 0; i < v4CompRanges.length; i++) {
    const [s, e] = v4CompRanges[i];
    totalV4Comp += e - s + 1;
    if (i > 0 && v4CompRanges[i - 1][1] >= s) throw new Error(`Overlapping IPv4 complement at ${i}`);
  }
  let totalV4Ex = 0;
  for (const [s, e] of v4Ex) totalV4Ex += e - s + 1;
  if (totalV4Comp + totalV4Ex !== 2 ** 32) throw new Error("IPv4 space coverage mismatch");
  const inV4 = (ip) => {
    const n = ipv4ToUint32(ip);
    return v4CompRanges.some(([s, e]) => n >= s && n <= e);
  };
  for (const ex of ["127.0.0.1", "45.90.28.5", "192.168.1.1", "104.18.0.1", "224.0.0.251"]) {
    if (inV4(ex)) throw new Error(`Excluded IPv4 ${ex} leaked`);
  }
  for (const blk of ["1.1.1.1", "8.8.8.8", "93.184.216.34", "192.168.1.50"]) {
    if (!inV4(blk)) throw new Error(`Regular IPv4 ${blk} missing`);
  }
  console.log(`IPV4_CIDR_OK (${v4Cidrs.length} CIDRs covering ${totalV4Comp} IPs)`);

  const v6Excludes = ["2a07:a8c0::/32", "2a07:a8c1::/32", "2606:4700::6812:1234"];
  const { cidrs: v6Cidrs, mergedExcludes: v6Ex } = buildIpv6ComplementCidrs(v6Excludes);
  const v6CompRanges = v6Cidrs.map(parseIpv6CidrRange);
  let totalV6Comp = 0n;
  for (let i = 0; i < v6CompRanges.length; i++) {
    const [s, e] = v6CompRanges[i];
    totalV6Comp += e - s + 1n;
    if (i > 0 && v6CompRanges[i - 1][1] >= s) throw new Error(`Overlapping IPv6 complement at ${i}`);
  }
  let totalV6Ex = 0n;
  for (const [s, e] of v6Ex) totalV6Ex += e - s + 1n;
  if (totalV6Comp + totalV6Ex !== 1n << 125n) throw new Error("IPv6 2000::/3 coverage mismatch");
  const inV6 = (ip) => {
    const n = ipv6ToBigInt(ip);
    return v6CompRanges.some(([s, e]) => n >= s && n <= e);
  };
  for (const ex of ["2a07:a8c0::1", "2a07:a8c1::ff", "2606:4700::6812:1234"]) {
    if (inV6(ex)) throw new Error(`Excluded IPv6 ${ex} leaked`);
  }
  for (const blk of ["2001:4860:4860::8888", "2607:f8b0:4005:80b::200e"]) {
    if (!inV6(blk)) throw new Error(`Regular IPv6 ${blk} missing`);
  }
  console.log(`IPV6_CIDR_OK (${v6Cidrs.length} CIDRs over 2000::/3)`);
  process.exit(0);
}
