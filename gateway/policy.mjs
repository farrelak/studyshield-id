import { DEFAULT_NEXTDNS_PROFILE_ID, PORTAL_URL } from "./shared.mjs";

export const DEFAULT_BLOCKED_DOMAINS = [
  "instagram.com",
  "tiktok.com",
  "netflix.com",
  "roblox.com",
  "amtso.org"
];

export const COMPANION_DOMAINS = {
  "tiktok.com": [
    "tiktokv.com",
    "tiktokcdn.com",
    "tiktokcdn-us.com",
    "byteoversea.com",
    "ibytedtos.com",
    "ibyteimg.com",
    "musical.ly"
  ],
  "netflix.com": [
    "netflix.net",
    "nflxvideo.net",
    "nflxso.net",
    "nflxext.com",
    "nflximg.net",
    "nflximg.com"
  ],
  "youtube.com": ["youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com", "youtubei.googleapis.com"],
  "instagram.com": ["cdninstagram.com"],
  "facebook.com": ["fbcdn.net", "fbsbx.com", "m.me"],
  "x.com": ["twitter.com", "twimg.com", "t.co"],
  "twitter.com": ["x.com", "twimg.com", "t.co"],
  "discord.com": ["discordapp.com", "discord.gg", "discordapp.net", "discord.media"],
  "roblox.com": ["rbxcdn.com", "robloxlabs.com"],
  "steampowered.com": ["steamcommunity.com", "steamstatic.com", "steamcontent.com"],
  "spotify.com": ["scdn.co", "spotifycdn.com"]
};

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
  "mask-h2.icloud.com",
  "mask-api.icloud.com",
  "dns.google",
  "dns.google.com",
  "dns64.dns.google",
  "cloudflare-dns.com",
  "chrome.cloudflare-dns.com",
  "mozilla.cloudflare-dns.com",
  "one.one.one.one",
  "security.cloudflare-dns.com",
  "family.cloudflare-dns.com",
  "dns.quad9.net",
  "doh.opendns.com",
  "dns.opendns.com",
  "dns.adguard-dns.com",
  "dns.adguard.com",
  "doh.cleanbrowsing.org",
  "dns.alidns.com",
  "doh.pub"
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

export const DOH_BLOCK_IPS = [
  "8.8.8.8",
  "8.8.4.4",
  "1.1.1.1",
  "1.0.0.1",
  "162.159.36.1",
  "162.159.46.1",
  "172.64.36.1",
  "172.64.36.2",
  "9.9.9.9",
  "149.112.112.112",
  "149.112.112.9",
  "208.67.222.222",
  "208.67.220.220",
  "208.67.222.2",
  "208.67.220.2",
  "104.16.248.249",
  "104.16.249.249",
  "94.140.14.14",
  "94.140.15.15",
  "94.140.14.140",
  "94.140.14.141",
  "185.228.168.9",
  "185.228.169.9"
];

const FQDN_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*\.[a-z]{2,24}$/;

export function cleanHost(raw) {
  return String(raw || "")
    .toLowerCase()
    .trim()
    .replace(/^https?:\/\//, "")
    .replace(/^https?\.(?=[a-z0-9-]+\.[a-z]{2,})/i, "")
    .replace(/^www\./, "")
    .split(/[/?#]/)[0]
    .split(":")[0]
    .replace(/\.+$/, "")
    .trim();
}

export function isValidDomain(raw) {
  const cleaned = cleanHost(raw);
  return Boolean(cleaned && FQDN_RE.test(cleaned));
}

export const SAFETY_ALLOWED_SET = new Set(SAFETY_ALLOWED_DOMAINS.map(cleanHost));

export function getCanonicalServiceDomain(hostname) {
  const host = cleanHost(hostname);
  if (!host) return "";
  for (const primary of Object.keys(COMPANION_DOMAINS)) {
    if (host === primary || host.endsWith("." + primary)) return primary;
  }
  for (const [primary, companions] of Object.entries(COMPANION_DOMAINS)) {
    for (const comp of companions) {
      if (host === comp || host.endsWith("." + comp)) return primary;
    }
  }
  return host;
}

export function expandWithCompanionDomains(domainsIter) {
  const out = new Set();
  for (const raw of domainsIter || []) {
    const d = cleanHost(raw);
    if (!d) continue;
    out.add(d);
    const extras = COMPANION_DOMAINS[d];
    if (extras) {
      for (const ex of extras) out.add(ex);
    }
  }
  return out;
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

export function computePolicySets({
  approvedUnblockRows = [],
  policyRules = [],
  hasLiveNextDns = false,
  hasLivePolicyRules = false,
  ndDenylist = [],
  ndAllowlist = [],
  now = Date.now()
}) {
  const ruleBlockedRaw = new Set();
  const ruleSuspendedRaw = new Set();

  for (const rule of policyRules) {
    if (!Array.isArray(rule?.domains)) continue;
    for (const d of rule.domains) {
      const cleaned = cleanHost(d);
      if (!cleaned) continue;
      if (rule.is_blocked) {
        ruleBlockedRaw.add(cleaned);
      } else {
        ruleSuspendedRaw.add(cleaned);
      }
    }
  }
  for (const d of ruleBlockedRaw) {
    ruleSuspendedRaw.delete(d);
  }

  const ruleBlockedExpanded = expandWithCompanionDomains(ruleBlockedRaw);
  const ruleSuspendedExpanded = expandWithCompanionDomains(ruleSuspendedRaw);

  const rawBlocked = new Set();
  for (const d of ndDenylist) {
    const cleaned = cleanHost(d);
    if (!cleaned) continue;
    // Immediately honor a suspended Supabase rule even if NextDNS denylist lags behind.
    if (matchesDomainSet(cleaned, ruleSuspendedExpanded)) continue;
    rawBlocked.add(cleaned);
  }
  for (const rule of policyRules) {
    if (rule.is_blocked && Array.isArray(rule.domains)) {
      for (const d of rule.domains) {
        const cleaned = cleanHost(d);
        if (!cleaned) continue;
        if (!(hasLiveNextDns && rule.rule_key === "custom_nextdns")) {
          rawBlocked.add(cleaned);
        }
      }
    }
  }
  if (!hasLiveNextDns && !hasLivePolicyRules && rawBlocked.size === 0) {
    for (const d of DEFAULT_BLOCKED_DOMAINS) rawBlocked.add(cleanHost(d));
  }

  const blocked = expandWithCompanionDomains(rawBlocked);

  const liveUnblockRaw = new Set();
  for (const row of approvedUnblockRows) {
    if (!row?.expires_at || new Date(row.expires_at).getTime() > now) {
      const cleaned = cleanHost(row?.domain);
      if (cleaned) {
        liveUnblockRaw.add(cleaned);
        const canonical = getCanonicalServiceDomain(cleaned);
        if (canonical) liveUnblockRaw.add(canonical);
      }
    }
  }
  const liveUnblockExpanded = expandWithCompanionDomains(liveUnblockRaw);

  const allowed = new Set(SAFETY_ALLOWED_SET);
  for (const d of liveUnblockExpanded) allowed.add(d);
  for (const d of ruleSuspendedExpanded) allowed.add(d);

  // Never let a cached NextDNS allowlist override an enforced Supabase policy_rules block
  // once an unblock ticket has been revoked or expired.
  for (const d of ndAllowlist) {
    const cleaned = cleanHost(d);
    if (!cleaned) continue;
    if (matchesDomainSet(cleaned, ruleBlockedExpanded) && !matchesDomainSet(cleaned, liveUnblockExpanded)) {
      continue;
    }
    allowed.add(cleaned);
  }

  return { blocked, allowed, liveUnblockExpanded, ruleSuspendedExpanded };
}

export function createPolicySyncController({
  supabaseUrl,
  sbHeaders,
  policyHandler,
  portalUrl = PORTAL_URL,
  nextDnsProfileId = DEFAULT_NEXTDNS_PROFILE_ID
}) {
  let activeBlockedDomains = expandWithCompanionDomains(DEFAULT_BLOCKED_DOMAINS);
  let activeAllowedDomains = new Set(SAFETY_ALLOWED_SET);
  let cachedNextDnsDenylist = [];
  let cachedNextDnsAllowlist = [];
  let lastNextDnsFetchAt = 0;
  let lastPolicyRulesSig = "";
  let lastUnblocksKey = null;
  let lastPolicyOutputSig = null;
  let hasLiveNextDns = false;
  let nextDnsFetchInFlight = false;

  function refreshNextDnsInBackground() {
    if (nextDnsFetchInFlight) return;
    nextDnsFetchInFlight = true;
    const startedAt = Date.now();
    (async () => {
      try {
        let ndJson = null;
        if (process.env.NEXTDNS_API_KEY && policyHandler) {
          process.env.NEXTDNS_PROFILE_ID = process.env.NEXTDNS_PROFILE_ID || nextDnsProfileId;
          const res = await policyHandler({ httpMethod: "GET", headers: {} });
          ndJson = JSON.parse(res.body || "{}");
        } else {
          const res = await fetch(`${portalUrl}/.netlify/functions/policy?t=${startedAt}`, {
            signal: AbortSignal.timeout(3000)
          });
          if (res.ok) ndJson = await res.json();
        }
        if (ndJson && ndJson.ok) {
          cachedNextDnsDenylist = (ndJson.denylist || []).map(cleanHost).filter(Boolean);
          cachedNextDnsAllowlist = (ndJson.allowlist || []).map(cleanHost).filter(Boolean);
          lastNextDnsFetchAt = Date.now();
          hasLiveNextDns = true;
        }
      } catch {} finally {
        nextDnsFetchInFlight = false;
      }
    })();
  }

  function isDomainBlocked(hostname) {
    const host = cleanHost(hostname);
    if (!host) return false;
    if (matchesDomainSet(host, SAFETY_ALLOWED_SET)) return false;
    if (matchesDomainSet(host, activeAllowedDomains)) return false;
    return matchesDomainSet(host, activeBlockedDomains);
  }

  function isDomainAllowed(hostname) {
    const host = cleanHost(hostname);
    if (!host) return false;
    if (matchesDomainSet(host, SAFETY_ALLOWED_SET)) return true;
    return matchesDomainSet(host, activeAllowedDomains);
  }

  async function sync({ unblocksPromise = null, rulesPromise = null } = {}) {
    const now = Date.now();
    const uPromise =
      unblocksPromise ||
      fetch(`${supabaseUrl}/rest/v1/unblock_requests?select=domain,status,expires_at&status=eq.approved`, {
        headers: sbHeaders
      }).catch(() => null);
    const rPromise =
      rulesPromise ||
      fetch(`${supabaseUrl}/rest/v1/policy_rules?select=rule_key,domains,is_blocked`, {
        headers: sbHeaders
      }).catch(() => null);

    let approvedUnblockRows = [];
    let hasLiveUnblocks = false;
    try {
      const uRes = await uPromise;
      if (uRes && uRes.ok) {
        const parsed = await uRes.json();
        if (Array.isArray(parsed)) {
          approvedUnblockRows = parsed;
          hasLiveUnblocks = true;
        }
      }
    } catch {}

    let policyRules = [];
    let hasLivePolicyRules = false;
    try {
      const rRes = await rPromise;
      if (rRes && rRes.ok) {
        const parsed = await rRes.json();
        if (Array.isArray(parsed)) {
          policyRules = parsed;
          hasLivePolicyRules = true;
        }
      }
    } catch {}

    const activeUnblocks = [
      ...new Set(
        approvedUnblockRows
          .filter((r) => !r.expires_at || new Date(r.expires_at).getTime() > now)
          .map((r) => cleanHost(r.domain))
          .filter(Boolean)
      )
    ].sort();

    const unblocksKey = activeUnblocks.join(",");
    const unblocksChanged = hasLiveUnblocks && lastUnblocksKey !== null && unblocksKey !== lastUnblocksKey;
    if (hasLiveUnblocks) {
      lastUnblocksKey = unblocksKey;
    }

    const rulesSig = JSON.stringify({
      r: policyRules.map((r) => [r.rule_key, Boolean(r.is_blocked), r.domains]),
      u: activeUnblocks
    });
    if (lastPolicyRulesSig && rulesSig !== lastPolicyRulesSig) {
      lastNextDnsFetchAt = 0;
    }
    lastPolicyRulesSig = rulesSig;

    if (now - lastNextDnsFetchAt >= 15000) {
      // Refresh NextDNS asynchronously so unblocks & rule changes apply to hosts/PF/WinDivert in <50ms
      // instead of blocking up to 3s waiting on Netlify/NextDNS!
      refreshNextDnsInBackground();
    }

    const { blocked, allowed, liveUnblockExpanded, ruleSuspendedExpanded } = computePolicySets({
      approvedUnblockRows,
      policyRules,
      hasLiveNextDns,
      hasLivePolicyRules,
      ndDenylist: cachedNextDnsDenylist,
      ndAllowlist: cachedNextDnsAllowlist,
      now
    });

    activeBlockedDomains = blocked;
    activeAllowedDomains = allowed;

    const outputSig = JSON.stringify({
      b: [...blocked].sort(),
      a: [...allowed].sort()
    });
    const policyChanged = lastPolicyOutputSig !== null && outputSig !== lastPolicyOutputSig;
    lastPolicyOutputSig = outputSig;

    return {
      approvedUnblockRows,
      activeUnblocks,
      unblocksChanged,
      policyChanged,
      blocked,
      allowed,
      liveUnblockExpanded,
      ruleSuspendedExpanded
    };
  }

  return {
    sync,
    isDomainBlocked,
    isDomainAllowed,
    getBlockedDomains: () => activeBlockedDomains,
    getAllowedDomains: () => activeAllowedDomains,
    allowDomainTemporarily: (domain, fn) => {
      const expanded = expandWithCompanionDomains([domain, getCanonicalServiceDomain(domain)]);
      const added = [];
      for (const d of expanded) {
        if (!activeAllowedDomains.has(d)) {
          activeAllowedDomains.add(d);
          added.push(d);
        }
      }
      const restore = () => {
        for (const d of added) activeAllowedDomains.delete(d);
      };
      try {
        const result = fn();
        if (result && typeof result.then === "function") {
          return result.finally(restore);
        }
        restore();
        return result;
      } catch (err) {
        restore();
        throw err;
      }
    }
  };
}
