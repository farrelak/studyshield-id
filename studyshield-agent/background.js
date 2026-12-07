const SUPABASE_URL = "https://szcrgwpuxbbsaejtucvi.supabase.co";
const SUPABASE_ANON_KEY = "sb_publishable_t5GxxaEvjBfookUSYSj4vQ_wAkyQBii";
const PORTAL_URL = "https://studyshield-id.netlify.app/";
const POLICY_API_URL = "https://studyshield-id.netlify.app/api/policy";

const DEFAULT_BLOCKED = ["instagram.com", "tiktok.com", "netflix.com", "roblox.com", "amtso.org"];
let cachedBlocked = [...DEFAULT_BLOCKED];
let cachedAllowed = ["studyshield-id.netlify.app"];
let lastSyncAt = 0;
let isSyncing = false;
let lastDnrSignature = "";

function cleanHost(raw) {
  return String(raw || "")
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/^www\./, "")
    .split("/")[0]
    .split(":")[0]
    .trim();
}

function checkLists(hostname, blockedList, allowedList) {
  const host = cleanHost(hostname);
  if (!host || host === "studyshield-id.netlify.app") return false;

  for (const allowed of allowedList) {
    if (host === allowed || host.endsWith("." + allowed)) return false;
  }

  for (const blocked of blockedList) {
    if (host === blocked || host.endsWith("." + blocked)) return true;
  }

  return false;
}

async function syncDnrRules(blockedList, allowedList) {
  if (!chrome.declarativeNetRequest) return;
  try {
    const cleanedAllowed = allowedList.map(cleanHost).filter(Boolean);
    const uniqueBlocked = [
      ...new Set(
        blockedList
          .map(cleanHost)
          .filter((d) => {
            if (!d || d === "studyshield-id.netlify.app") return false;
            return !cleanedAllowed.some((a) => d === a || d.endsWith("." + a));
          })
      )
    ].sort();

    const sig = uniqueBlocked.join(",");
    if (sig === lastDnrSignature) return;

    const addRules = uniqueBlocked.flatMap((domain, idx) => [
      {
        id: idx * 2 + 1,
        priority: 1,
        action: {
          type: "redirect",
          redirect: { url: `${PORTAL_URL}?domain=${encodeURIComponent(domain)}` }
        },
        condition: {
          urlFilter: `||${domain}^`,
          resourceTypes: ["main_frame"]
        }
      },
      {
        id: idx * 2 + 2,
        priority: 1,
        action: {
          type: "block"
        },
        condition: {
          urlFilter: `||${domain}^`,
          resourceTypes: [
            "sub_frame",
            "stylesheet",
            "script",
            "image",
            "font",
            "object",
            "xmlhttprequest",
            "ping",
            "media",
            "websocket",
            "other"
          ]
        }
      }
    ]);

    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing.map((r) => r.id);
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
    lastDnrSignature = sig;
  } catch (e) {
    // Ignore DNR update error if browser version lacks support
  }
}

async function hydrateCache() {
  const data = await chrome.storage.local.get(["blockedDomains", "allowedDomains"]);
  if (Array.isArray(data.blockedDomains) && data.blockedDomains.length) {
    cachedBlocked = data.blockedDomains;
  }
  if (Array.isArray(data.allowedDomains)) {
    cachedAllowed = data.allowedDomains;
  }
  await syncDnrRules(cachedBlocked, cachedAllowed);
}

async function syncPolicies() {
  if (isSyncing) return;
  isSyncing = true;
  try {
    await hydrateCache();
    const nextBlocked = new Set();
    const nextAllowed = new Set(["studyshield-id.netlify.app"]);
    let fetchedAny = false;
    let fetchedNextDns = false;

    // 1. Fetch live NextDNS Denylist & Allowlist via Netlify bridge
    try {
      const ndRes = await fetch(`${POLICY_API_URL}?t=${Date.now()}`, { cache: "no-store" });
      const ndJson = await ndRes.json();
      if (ndJson.ok) {
        fetchedAny = true;
        fetchedNextDns = true;
        (ndJson.denylist || []).forEach((d) => {
          const cleaned = cleanHost(d);
          if (cleaned) nextBlocked.add(cleaned);
        });
        (ndJson.allowlist || []).forEach((d) => {
          const cleaned = cleanHost(d);
          if (cleaned) nextAllowed.add(cleaned);
        });
      }
    } catch (e) {
      // Keep stored rules on network error
    }

    // 2. Fetch Supabase policy_rules & active timed unblock_requests
    try {
      const sbHeaders = {
        apikey: SUPABASE_ANON_KEY,
        Authorization: `Bearer ${SUPABASE_ANON_KEY}`
      };

      const [rulesRes, reqRes] = await Promise.all([
        fetch(`${SUPABASE_URL}/rest/v1/policy_rules?select=rule_key,domains,is_blocked`, { headers: sbHeaders, cache: "no-store" }),
        fetch(`${SUPABASE_URL}/rest/v1/unblock_requests?select=domain,status,expires_at&status=eq.approved`, { headers: sbHeaders, cache: "no-store" })
      ]);

      const rules = await rulesRes.json();
      if (Array.isArray(rules)) {
        fetchedAny = true;
        rules.forEach((rule) => {
          if (fetchedNextDns && rule.rule_key === "custom_nextdns") return;
          if (rule.is_blocked && Array.isArray(rule.domains)) {
            rule.domains.forEach((d) => {
              const cleaned = cleanHost(d);
              if (cleaned) nextBlocked.add(cleaned);
            });
          }
        });
      }

      const approved = await reqRes.json();
      const now = Date.now();
      if (Array.isArray(approved)) {
        approved.forEach((item) => {
          if (!item.expires_at || new Date(item.expires_at).getTime() > now) {
            const cleaned = cleanHost(item.domain);
            if (cleaned) nextAllowed.add(cleaned);
          }
        });
      }
    } catch (e) {
      // Keep stored rules on network error
    }

    if (fetchedAny) {
      cachedBlocked = [...nextBlocked];
      cachedAllowed = [...nextAllowed];
      await chrome.storage.local.set({
        blockedDomains: cachedBlocked,
        allowedDomains: cachedAllowed
      });
      await syncDnrRules(cachedBlocked, cachedAllowed);
      lastSyncAt = Date.now();
    }
  } finally {
    isSyncing = false;
  }
}

function handleNavigation(details) {
  if (details.frameId !== 0 || !details.url) return;

  let parsedUrl;
  try {
    parsedUrl = new URL(details.url);
  } catch (e) {
    return;
  }

  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") return;

  const host = cleanHost(parsedUrl.hostname);
  if (!host || host === "studyshield-id.netlify.app") return;

  // Trigger background refresh without blocking immediate redirect
  if (Date.now() - lastSyncAt > 2000) {
    syncPolicies();
  }

  // Fallback redirect in case DNR rules have not refreshed yet
  if (checkLists(host, cachedBlocked, cachedAllowed)) {
    const redirectTarget = `${PORTAL_URL}?domain=${encodeURIComponent(host)}&url=${encodeURIComponent(details.url)}`;
    chrome.tabs.update(details.tabId, { url: redirectTarget });
  }
}

chrome.webNavigation.onBeforeNavigate.addListener(handleNavigation);
chrome.webNavigation.onErrorOccurred.addListener(handleNavigation);

chrome.tabs.onCreated.addListener(() => {
  if (Date.now() - lastSyncAt > 2000) syncPolicies();
});

chrome.tabs.onActivated.addListener(() => {
  if (Date.now() - lastSyncAt > 2000) syncPolicies();
});

chrome.tabs.onUpdated.addListener((_tabId, changeInfo, tab) => {
  if (changeInfo.status !== "loading") return;
  const tabUrl = tab && tab.url ? tab.url : "";
  if (tabUrl.includes("studyshield-id.netlify.app") || Date.now() - lastSyncAt > 2000) {
    syncPolicies();
  }
});

if (chrome.alarms) {
  chrome.alarms.create("syncPolicyAlarm", { periodInMinutes: 1 });
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === "syncPolicyAlarm") syncPolicies();
  });
}

setInterval(() => syncPolicies(), 3000);

chrome.runtime.onStartup.addListener(syncPolicies);
chrome.runtime.onInstalled.addListener(syncPolicies);
hydrateCache().then(syncPolicies);
