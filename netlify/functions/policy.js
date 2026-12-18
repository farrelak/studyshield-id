const COMPANION_DOMAINS = {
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

const FQDN_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*\.[a-z]{2,24}$/;

function sanitizeDomain(raw) {
  const cleaned = String(raw || "")
    .toLowerCase()
    .trim()
    .replace(/^https?:\/\//, "")
    .replace(/^https?\.(?=[a-z0-9-]+\.[a-z]{2,})/i, "")
    .replace(/^www\./, "")
    .split(/[/?#]/)[0]
    .split(":")[0]
    .replace(/\.+$/, "")
    .trim();
  if (!cleaned || !FQDN_RE.test(cleaned)) return null;
  return cleaned;
}

function getCanonicalServiceDomain(domain) {
  for (const primary of Object.keys(COMPANION_DOMAINS)) {
    if (domain === primary || domain.endsWith("." + primary)) return primary;
  }
  for (const [primary, companions] of Object.entries(COMPANION_DOMAINS)) {
    for (const comp of companions) {
      if (domain === comp || domain.endsWith("." + comp)) return primary;
    }
  }
  return domain;
}

function expandWithCompanions(domains) {
  const out = new Set();
  for (const domain of domains || []) {
    if (!domain) continue;
    out.add(domain);
    const canonical = getCanonicalServiceDomain(domain);
    if (canonical) {
      out.add(canonical);
      for (const comp of COMPANION_DOMAINS[canonical] || []) {
        out.add(comp);
      }
    }
  }
  return [...out];
}

async function nextDnsFetch(url, options) {
  const res = await fetch(url, {
    ...options,
    signal: AbortSignal.timeout(8000)
  });
  let errorDetail = "";
  if (!res.ok && res.status !== 404 && res.status !== 409) {
    try {
      errorDetail = (await res.text()).slice(0, 200);
    } catch {}
  }
  return { status: res.status, ok: res.ok, errorDetail };
}

function jsonResponse(statusCode, corsHeaders, payload) {
  return {
    statusCode,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json",
      "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"
    },
    body: JSON.stringify(payload)
  };
}

exports.COMPANION_DOMAINS = COMPANION_DOMAINS;
exports.sanitizeDomain = sanitizeDomain;
exports.expandWithCompanions = expandWithCompanions;

exports.handler = async (event) => {
  const corsHeaders = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
  };

  if (event.httpMethod === "OPTIONS") {
    return { statusCode: 204, headers: corsHeaders, body: "" };
  }

  const profileId = process.env.NEXTDNS_PROFILE_ID;
  const apiKey = process.env.NEXTDNS_API_KEY;

  if (!profileId || !apiKey) {
    return jsonResponse(500, corsHeaders, {
      ok: false,
      error: "Missing NEXTDNS_PROFILE_ID or NEXTDNS_API_KEY in Netlify env"
    });
  }

  const getHeaders = { "X-Api-Key": apiKey };
  const jsonHeaders = { "X-Api-Key": apiKey, "Content-Type": "application/json" };
  const baseUrl = `https://api.nextdns.io/profiles/${profileId}`;

  if (event.httpMethod === "GET") {
    try {
      const [denyRes, allowRes] = await Promise.all([
        fetch(`${baseUrl}/denylist`, { method: "GET", headers: getHeaders, signal: AbortSignal.timeout(8000) }),
        fetch(`${baseUrl}/allowlist`, { method: "GET", headers: getHeaders, signal: AbortSignal.timeout(8000) })
      ]);

      if (!denyRes.ok || !allowRes.ok) {
        return jsonResponse(502, corsHeaders, {
          ok: false,
          error: `NextDNS upstream error (deny: ${denyRes.status}, allow: ${allowRes.status})`
        });
      }

      const denyJson = await denyRes.json();
      const allowJson = await allowRes.json();

      const denylist = [
        ...new Set(
          (denyJson.data || [])
            .filter((item) => item && item.active !== false)
            .map((item) => sanitizeDomain(item.id))
            .filter(Boolean)
        )
      ];

      const allowlist = [
        ...new Set(
          (allowJson.data || [])
            .filter((item) => item && item.active !== false)
            .map((item) => sanitizeDomain(item.id))
            .filter(Boolean)
        )
      ];

      return jsonResponse(200, corsHeaders, { ok: true, denylist, allowlist });
    } catch (err) {
      return jsonResponse(500, corsHeaders, { ok: false, error: err.message });
    }
  }

  if (event.httpMethod !== "POST") {
    return jsonResponse(405, corsHeaders, { ok: false, error: "Method Not Allowed" });
  }

  const sbUrl = process.env.SUPABASE_URL || "https://szcrgwpuxbbsaejtucvi.supabase.co";
  const sbAnon = process.env.SUPABASE_ANON_KEY || "sb_publishable_t5GxxaEvjBfookUSYSj4vQ_wAkyQBii";
  const admins = (process.env.ADMIN_EMAILS || "farrelal27@gmail.com")
    .toLowerCase()
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const token = ((event.headers && (event.headers.authorization || event.headers.Authorization)) || "").replace(/^Bearer\s+/i, "");
  let adminEmail = null;
  if (token && admins.length) {
    try {
      const who = await fetch(`${sbUrl}/auth/v1/user`, {
        headers: { apikey: sbAnon, Authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(6000)
      });
      if (who.ok) adminEmail = String((await who.json()).email || "").toLowerCase();
    } catch {
      adminEmail = null;
    }
  }
  if (!adminEmail || !admins.includes(adminEmail)) {
    return jsonResponse(401, corsHeaders, { ok: false, error: "Admin sign-in required" });
  }

  try {
    let parsedBody;
    try {
      parsedBody = JSON.parse(event.body || "{}");
    } catch {
      return jsonResponse(400, corsHeaders, { ok: false, error: "Invalid JSON request body" });
    }

    const { action, domains } = parsedBody || {};
    if (action !== "allow" && action !== "block") {
      return jsonResponse(400, corsHeaders, { ok: false, error: "Invalid action: expected 'allow' or 'block'" });
    }

    const cleanSet = new Set();
    const rejectedDomains = [];
    for (const raw of Array.isArray(domains) ? domains : []) {
      const sanitized = sanitizeDomain(raw);
      if (sanitized) cleanSet.add(sanitized);
      else if (String(raw || "").trim()) rejectedDomains.push(String(raw).trim());
    }
    const cleanList = [...cleanSet];

    if (cleanList.length === 0) {
      return jsonResponse(400, corsHeaders, {
        ok: false,
        error: "No valid domains provided",
        rejectedDomains
      });
    }

    const expandedList = expandWithCompanions(cleanList);
    let results = [];

    if (action === "allow") {
      // Allow primary domain + all companion CDN domains (e.g. Netflix + nflxvideo/nflxext/nflxso/nflximg)
      results = await Promise.all(
        expandedList.map(async (domain) => {
          const delRes = await nextDnsFetch(`${baseUrl}/denylist/${encodeURIComponent(domain)}`, {
            method: "DELETE",
            headers: getHeaders
          });
          const addRes = await nextDnsFetch(`${baseUrl}/allowlist`, {
            method: "POST",
            headers: jsonHeaders,
            body: JSON.stringify({ id: domain, active: true })
          });
          const delOk = delRes.ok || delRes.status === 404;
          const addOk = addRes.ok || addRes.status === 409;
          return {
            domain,
            delStatus: delRes.status,
            addStatus: addRes.status,
            ok: delOk && addOk,
            error: !delOk ? delRes.errorDetail || `DELETE denylist HTTP ${delRes.status}` : !addOk ? addRes.errorDetail || `POST allowlist HTTP ${addRes.status}` : undefined
          };
        })
      );
    } else {
      // On block: remove primary + all companion domains from allowlist, and add primary domains to denylist
      const primarySet = new Set(cleanList);
      results = await Promise.all(
        expandedList.map(async (domain) => {
          const delRes = await nextDnsFetch(`${baseUrl}/allowlist/${encodeURIComponent(domain)}`, {
            method: "DELETE",
            headers: getHeaders
          });
          const delOk = delRes.ok || delRes.status === 404;
          if (!primarySet.has(domain)) {
            return {
              domain,
              delStatus: delRes.status,
              addStatus: null,
              ok: delOk,
              error: !delOk ? delRes.errorDetail || `DELETE allowlist HTTP ${delRes.status}` : undefined
            };
          }
          const addRes = await nextDnsFetch(`${baseUrl}/denylist`, {
            method: "POST",
            headers: jsonHeaders,
            body: JSON.stringify({ id: domain, active: true })
          });
          const addOk = addRes.ok || addRes.status === 409;
          return {
            domain,
            delStatus: delRes.status,
            addStatus: addRes.status,
            ok: delOk && addOk,
            error: !delOk ? delRes.errorDetail || `DELETE allowlist HTTP ${delRes.status}` : !addOk ? addRes.errorDetail || `POST denylist HTTP ${addRes.status}` : undefined
          };
        })
      );
    }

    const failures = results.filter((r) => !r.ok);
    if (failures.length > 0) {
      const summary = failures.map((f) => `${f.domain}: ${f.error}`).join("; ");
      return jsonResponse(502, corsHeaders, {
        ok: false,
        error: `NextDNS upstream update failed (${summary})`,
        action,
        domains: cleanList,
        expandedDomains: expandedList,
        rejectedDomains,
        results,
        failures
      });
    }

    return jsonResponse(200, corsHeaders, {
      ok: true,
      action,
      domains: cleanList,
      expandedDomains: expandedList,
      rejectedDomains,
      results
    });
  } catch (err) {
    return jsonResponse(500, corsHeaders, { ok: false, error: err.message });
  }
};
