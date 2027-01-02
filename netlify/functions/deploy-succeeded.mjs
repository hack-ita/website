// After each successful PRODUCTION deploy, tells IndexNow (Bing, Yandex, Seznam, Naver...)
// which pages changed in the last days, read from the sitemap's <lastmod>.
//
// The file name makes this a Netlify event function: Netlify signs the event and blocks
// external requests, so nobody can trigger it from outside (the old public
// /.netlify/functions/indexNow could be called by anyone to resubmit the whole site).
// Optional environment variables: INDEXNOW_API_KEY, SITEMAP_URL.

import {
  DEFAULT_INDEXNOW_KEY,
  INDEXNOW_ENDPOINT,
  recentUrls,
  sitemapEntries,
  sitemapIndex,
  submissionBody,
} from "../lib/indexnow.mjs";

export default async (req) => {
  let deploy = {};
  try {
    deploy = (await req.json())?.payload ?? {};
  } catch {
    // no payload: nothing to do
  }

  if (deploy.context !== "production") {
    console.log(`indexnow: skipped (deploy context: ${deploy.context ?? "unknown"})`);
    return new Response("skipped");
  }

  const siteUrl = deploy.ssl_url || deploy.url || process.env.URL || "https://hackita.it";
  const sitemapUrl = process.env.SITEMAP_URL || new URL("/sitemap.xml", siteUrl).href;
  const key = process.env.INDEXNOW_API_KEY || DEFAULT_INDEXNOW_KEY;

  try {
    const read = async (url) => {
      const sitemap = await fetch(url);
      if (!sitemap.ok) throw new Error(`sitemap answered ${sitemap.status}`);
      return sitemap.text();
    };
    const host = new URL(sitemapUrl).host;
    const first = await read(sitemapUrl);
    const byLanguage = await Promise.all(sitemapIndex(first, host).map(read));
    const urls = recentUrls([first, ...byLanguage].flatMap(sitemapEntries), host);
    if (urls.length === 0) {
      console.log("indexnow: no recently changed pages");
      return new Response("nothing to submit");
    }

    const res = await fetch(INDEXNOW_ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json; charset=utf-8" },
      body: JSON.stringify(submissionBody(host, key, urls)),
    });
    if (!res.ok) {
      const text = await res.text().catch(() => "");
      throw new Error(`IndexNow answered ${res.status}: ${text.slice(0, 200)}`);
    }

    console.log(`indexnow: submitted ${urls.length} changed pages (HTTP ${res.status})`);
    return new Response("submitted");
  } catch (err) {
    console.error("indexnow:", err?.message || err);
    return new Response("failed", { status: 500 });
  }
};
