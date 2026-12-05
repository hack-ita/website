// Submits every URL of the sitemap to IndexNow.
// Uses Node's built-in fetch: the previous imports ("node-fetch", "fast-xml-parser")
// were not declared in package.json, so the function could not load.

const BATCH_SIZE = 10000; // IndexNow accepts up to 10,000 URLs per request

/** Reads the <loc> values of a sitemap (our own Hugo output: one URL per <loc>). */
export function sitemapUrls(xml) {
  const urls = [];
  for (const match of xml.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/g)) {
    urls.push(match[1].replace(/&amp;/g, "&"));
  }
  return urls;
}

export async function handler() {
  const INDEXNOW_KEY = process.env.INDEXNOW_API_KEY;
  const SITEMAP_URL = process.env.SITEMAP_URL;

  if (!INDEXNOW_KEY || !SITEMAP_URL) {
    return {
      statusCode: 500,
      body: "Missing INDEXNOW_API_KEY or SITEMAP_URL environment variables",
    };
  }

  try {
    // 1. Fetch sitemap
    const sitemapRes = await fetch(SITEMAP_URL);
    if (!sitemapRes.ok) {
      throw new Error("Failed to fetch sitemap");
    }

    // 2. Read the URLs
    const urls = sitemapUrls(await sitemapRes.text());

    if (urls.length === 0) {
      return {
        statusCode: 200,
        body: "No URLs found in sitemap",
      };
    }

    // 3. Submit in batches
    for (let i = 0; i < urls.length; i += BATCH_SIZE) {
      const batch = urls.slice(i, i + BATCH_SIZE);
      const res = await fetch("https://api.indexnow.org/indexnow", {
        method: "POST",
        headers: {
          "Content-Type": "application/json; charset=utf-8",
        },
        body: JSON.stringify({
          host: new URL(batch[0]).host,
          key: INDEXNOW_KEY,
          urlList: batch,
        }),
      });

      if (!res.ok) {
        const text = await res.text();
        throw new Error(`IndexNow error: ${res.status} ${text.slice(0, 300)}`);
      }
    }

    return {
      statusCode: 200,
      body: `IndexNow submitted ${urls.length} URLs successfully`,
    };
  } catch (err) {
    console.error("indexNow:", err.message);
    return {
      statusCode: 500,
      body: "IndexNow submission failed",
    };
  }
}
