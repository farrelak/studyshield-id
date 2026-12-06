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

  const headers = {
    "X-Api-Key": apiKey,
    "Content-Type": "application/json"
  };

  const baseUrl = `https://api.nextdns.io/profiles/${profileId}`;

  if (event.httpMethod === "GET") {
    try {
      const [denyRes, allowRes] = await Promise.all([
        fetch(`${baseUrl}/denylist`, { method: "GET", headers }),
        fetch(`${baseUrl}/allowlist`, { method: "GET", headers })
      ]);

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

  // Only a signed-in admin may change the NextDNS lists. The browser sends its Supabase
  // access token; we ask Supabase who it belongs to and check that email against ADMIN_EMAILS.
  const sbUrl = process.env.SUPABASE_URL || "https://nkedivdkhlbpscihnlcy.supabase.co";
  const sbAnon = process.env.SUPABASE_ANON_KEY || "sb_publishable_5FXIrWbSGcFmr-pTjBlDtA__4knQu4x";
  const admins = (process.env.ADMIN_EMAILS || "").toLowerCase().split(",").map((s) => s.trim()).filter(Boolean);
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
      body: JSON.stringify({ ok: false, error: "Admin sign-in required (and ADMIN_EMAILS must be set in Netlify env)" })
    };
  }

  try {
    const { action, domains } = JSON.parse(event.body || "{}");
    const cleanList = (domains || [])
      .map((d) => d.toLowerCase().replace(/^https?:\/\//, "").replace(/^www\./, "").split("/")[0].trim())
      .filter(Boolean);

    for (const domain of cleanList) {
      if (action === "allow") {
        await fetch(`${baseUrl}/denylist/${encodeURIComponent(domain)}`, { method: "DELETE", headers });
        await fetch(`${baseUrl}/allowlist`, {
          method: "POST",
          headers,
          body: JSON.stringify({ id: domain, active: true })
        });
      } else if (action === "block") {
        await fetch(`${baseUrl}/allowlist/${encodeURIComponent(domain)}`, { method: "DELETE", headers });
        await fetch(`${baseUrl}/denylist`, {
          method: "POST",
          headers,
          body: JSON.stringify({ id: domain, active: true })
        });
      }
    }

    return {
      statusCode: 200,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
      body: JSON.stringify({ ok: true, action, domains: cleanList })
    };
  } catch (err) {
    return {
      statusCode: 500,
      headers: corsHeaders,
      body: JSON.stringify({ ok: false, error: err.message })
    };
  }
};
