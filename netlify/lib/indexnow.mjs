// Pure helpers for the IndexNow submission done after each production deploy
// (netlify/functions/deploy-succeeded.mjs). No network access here, so they can be tested.

export const INDEXNOW_ENDPOINT = "https://api.indexnow.org/indexnow";
// Public by design: IndexNow verifies it against https://<host>/<key>.txt (static/<key>.txt).
export const DEFAULT_INDEXNOW_KEY = "7402977b3af943a2b230b4d539210755";
export const RECENT_DAYS = 3;
export const MAX_URLS = 10000; // IndexNow limit per request

/** Reads the <url> entries of one Hugo sitemap: [{ loc, lastmod }] (lastmod may be null). */
export function sitemapEntries(xml) {
  const entries = [];
  for (const [, block] of String(xml).matchAll(/<url>([\s\S]*?)<\/url>/g)) {
    const loc = block.match(/<loc>\s*([^<\s]+)\s*<\/loc>/)?.[1];
    if (!loc) continue;
    const lastmod = block.match(/<lastmod>\s*([^<\s]+)\s*<\/lastmod>/)?.[1] ?? null;
    entries.push({ loc: loc.replace(/&amp;/g, "&"), lastmod });
  }
  return entries;
}

/** With several languages Hugo turns /sitemap.xml into an index: the sitemaps of `host` it lists, [] for a plain sitemap. */
export function sitemapIndex(xml, host) {
  const maps = [];
  for (const [, block] of String(xml).matchAll(/<sitemap>([\s\S]*?)<\/sitemap>/g)) {
    const loc = block.match(/<loc>\s*([^<\s]+)\s*<\/loc>/)?.[1];
    if (loc && URL.canParse(loc) && new URL(loc).host === host) maps.push(loc);
  }
  return maps;
}

/**
 * The URLs of `host` changed in the last `days` days, newest first, at most MAX_URLS.
 * Entries without a valid lastmod are skipped: resubmitting the whole site on every
 * deploy is what IndexNow asks sites not to do.
 */
export function recentUrls(entries, host, now = new Date(), days = RECENT_DAYS) {
  const since = now.getTime() - days * 24 * 60 * 60 * 1000;
  const picked = [];
  const seen = new Set();
  for (const { loc, lastmod } of entries) {
    let url;
    try {
      url = new URL(loc);
    } catch {
      continue;
    }
    const time = lastmod ? Date.parse(lastmod) : NaN;
    if (url.host !== host || Number.isNaN(time) || time < since || time > now.getTime() + 60_000) continue;
    if (seen.has(url.href)) continue;
    seen.add(url.href);
    picked.push({ href: url.href, time });
  }
  return picked
    .sort((a, b) => b.time - a.time)
    .slice(0, MAX_URLS)
    .map((item) => item.href);
}

/** The JSON body IndexNow expects. */
export function submissionBody(host, key, urls) {
  return { host, key, keyLocation: `https://${host}/${key}.txt`, urlList: urls };
}
