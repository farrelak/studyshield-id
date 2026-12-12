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
    return {
      statusCode: 500,
      headers: corsHeaders,
      body: JSON.stringify({ ok: false, error: "Missing NEXTDNS_PROFILE_ID or NEXTDNS_API_KEY in Netlify env" })
    };
  }

  const getHeaders = { "X-Api-Key": apiKey };
  const jsonHeaders = { "X-Api-Key": apiKey, "Content-Type": "application/json" };
  const baseUrl = `https://api.nextdns.io/profiles/${profileId}`;

  if (event.httpMethod === "GET") {
    try {
      const [denyRes, allowRes] = await Promise.all([
        fetch(`${baseUrl}/denylist`, { method: "GET", headers: getHeaders }),
        fetch(`${baseUrl}/allowlist`, { method: "GET", headers: getHeaders })
      ]);

      if (!denyRes.ok || !allowRes.ok) {
        return {
          statusCode: 502,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
          body: JSON.stringify({
            ok: false,
            error: `NextDNS upstream error (deny: ${denyRes.status}, allow: ${allowRes.status})`
          })
        };
      }

      const denyJson = await denyRes.json();
      const allowJson = await allowRes.json();

      const denylist = (denyJson.data || [])
        .filter((item) => item.active !== false)
        .map((item) => item.id.toLowerCase().trim());

      const allowlist = (allowJson.data || [])
        .filter((item) => item.active !== false)
        .map((item) => item.id.toLowerCase().trim());

      return {
        statusCode: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({ ok: true, denylist, allowlist })
      };
    } catch (err) {
      return {
        statusCode: 500,
        headers: corsHeaders,
        body: JSON.stringify({ ok: false, error: err.message })
      };
    }
  }

  if (event.httpMethod !== "POST") {
    return {
      statusCode: 405,
      headers: corsHeaders,
      body: JSON.stringify({ ok: false, error: "Method Not Allowed" })
    };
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
      const who = await fetch(`${sbUrl}/auth/v1/user`, { headers: { apikey: sbAnon, Authorization: `Bearer ${token}` } });
      if (who.ok) adminEmail = String((await who.json()).email || "").toLowerCase();
    } catch (e) { adminEmail = null; }
  }
  if (!adminEmail || !admins.includes(adminEmail)) {
    return {
      statusCode: 401,
      headers: corsHeaders,
      body: JSON.stringify({ ok: false, error: "Admin sign-in required" })
    };
  }

  try {
    const { action, domains } = JSON.parse(event.body || "{}");
    if (action !== "allow" && action !== "block") {
      return {
        statusCode: 400,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({ ok: false, error: "Invalid action: expected 'allow' or 'block'" })
      };
    }
    const cleanList = [
      ...new Set(
        (domains || [])
          .map((d) => String(d || "").toLowerCase().replace(/^https?:\/\//, "").replace(/^www\./, "").split("/")[0].trim())
          .filter(Boolean)
      )
    ];

    const results = [];
    for (const domain of cleanList) {
      if (action === "allow") {
        const delRes = await fetch(`${baseUrl}/denylist/${encodeURIComponent(domain)}`, { method: "DELETE", headers: getHeaders });
        const addRes = await fetch(`${baseUrl}/allowlist`, {
          method: "POST",
          headers: jsonHeaders,
          body: JSON.stringify({ id: domain, active: true })
        });
        results.push({ domain, delStatus: delRes.status, addStatus: addRes.status });
      } else if (action === "block") {
        const delRes = await fetch(`${baseUrl}/allowlist/${encodeURIComponent(domain)}`, { method: "DELETE", headers: getHeaders });
        const addRes = await fetch(`${baseUrl}/denylist`, {
          method: "POST",
          headers: jsonHeaders,
          body: JSON.stringify({ id: domain, active: true })
        });
        results.push({ domain, delStatus: delRes.status, addStatus: addRes.status });
      }
    }

    return {
      statusCode: 200,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
      body: JSON.stringify({ ok: true, action, domains: cleanList, results })
    };
  } catch (err) {
    return {
      statusCode: 500,
      headers: corsHeaders,
      body: JSON.stringify({ ok: false, error: err.message })
    };
  }
};
