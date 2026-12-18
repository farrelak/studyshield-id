import fs from "node:fs";
import { SAFETY_ALLOWED_SET, cleanHost, matchesDomainSet } from "./policy.mjs";

export const HOSTS_BEGIN_MARKER = "# BEGIN STUDYSHIELD-SELF";
export const HOSTS_END_MARKER = "# END STUDYSHIELD-SELF";

export const HOSTS_EXTRA_SUBDOMAINS = {
  "netflix.com": ["m.netflix.com", "api-global.netflix.com", "help.netflix.com"],
  "nflxext.com": ["assets.nflxext.com", "codex.nflxext.com"],
  "nflximg.com": ["cdn-0.nflximg.com", "cdn-1.nflximg.com"],
  "steampowered.com": ["store.steampowered.com"],
  "tiktok.com": ["m.tiktok.com"],
  "youtube.com": ["m.youtube.com"],
  "facebook.com": ["m.facebook.com"],
  "instagram.com": ["m.instagram.com"]
};

export function buildHostsBlock(blockedDomains, allowedDomains, { eol = "\n" } = {}) {
  const lines = [];
  for (const raw of [...(blockedDomains || [])].sort()) {
    const d = cleanHost(raw);
    if (!d) continue;
    if (matchesDomainSet(d, SAFETY_ALLOWED_SET) || matchesDomainSet(d, allowedDomains)) continue;
    const names = [d, `www.${d}`, ...(HOSTS_EXTRA_SUBDOMAINS[d] || [])];
    const uniqueNames = [...new Set(names)].join(" ");
    lines.push(`127.0.0.1 ${uniqueNames}`);
    lines.push(`::1 ${uniqueNames}`);
  }
  if (lines.length === 0) return "";
  return `${HOSTS_BEGIN_MARKER}${eol}${lines.join(eol)}${eol}${HOSTS_END_MARKER}${eol}`;
}

export function stripHostsSection(content) {
  return String(content || "").replace(/# BEGIN STUDYSHIELD-SELF[\s\S]*?# END STUDYSHIELD-SELF\r?\n?/g, "");
}

export function applyHostsBlock(hostsFilePath, blockText, { eol = "\n", warnOnError = false } = {}) {
  try {
    const current = fs.existsSync(hostsFilePath) ? fs.readFileSync(hostsFilePath, "utf8") : "";
    const cleaned = stripHostsSection(current);
    const sep = blockText && cleaned && !cleaned.endsWith("\n") ? eol : "";
    const next = cleaned + sep + (blockText || "");
    if (next === current) return false;
    fs.writeFileSync(hostsFilePath, next, "utf8");
    return true;
  } catch (err) {
    if (warnOnError) {
      console.warn(`[Hosts Warning] Could not update ${hostsFilePath} (${err.message})`);
      return false;
    }
    throw err;
  }
}

export function removeHostsBlock(hostsFilePath, { warnOnError = false } = {}) {
  try {
    if (!fs.existsSync(hostsFilePath)) return false;
    const current = fs.readFileSync(hostsFilePath, "utf8");
    const next = stripHostsSection(current);
    if (next === current) return false;
    fs.writeFileSync(hostsFilePath, next, "utf8");
    return true;
  } catch (err) {
    if (warnOnError) {
      console.warn(`[Hosts Warning] Could not restore ${hostsFilePath} (${err.message})`);
      return false;
    }
    throw err;
  }
}
