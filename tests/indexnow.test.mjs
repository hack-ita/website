import assert from "node:assert/strict";
import test from "node:test";

import { MAX_URLS, recentUrls, sitemapEntries, sitemapIndex, submissionBody } from "../netlify/lib/indexnow.mjs";

const NOW = new Date("2026-12-05T12:00:00Z");

const SITEMAP = `<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://hackita.it/articoli/new/</loc><lastmod>2026-12-05T10:00:00+00:00</lastmod></url>
  <url><loc>https://hackita.it/articoli/yesterday/</loc><lastmod>2026-12-04T09:00:00+01:00</lastmod></url>
  <url><loc>https://hackita.it/articoli/old/</loc><lastmod>2026-10-01T00:00:00+00:00</lastmod></url>
  <url><loc>https://hackita.it/no-lastmod/</loc></url>
  <url><loc>https://hackita.it/search/?q=a&amp;b=c</loc><lastmod>2026-12-05T08:00:00+00:00</lastmod></url>
  <url><loc>https://example.com/elsewhere/</loc><lastmod>2026-12-05T10:00:00+00:00</lastmod></url>
  <url><loc>not a url</loc><lastmod>2026-12-05T10:00:00+00:00</lastmod></url>
  <url><loc>https://hackita.it/articoli/new/</loc><lastmod>2026-12-05T10:00:00+00:00</lastmod></url>
</urlset>`;

test("sitemapEntries reads loc and lastmod, and unescapes &amp;", () => {
  const entries = sitemapEntries(SITEMAP);
  assert.equal(entries.length, 7); // "not a url" has spaces: not a <loc> value
  assert.deepEqual(entries[0], { loc: "https://hackita.it/articoli/new/", lastmod: "2026-12-05T10:00:00+00:00" });
  assert.equal(entries[3].lastmod, null);
  assert.equal(entries[4].loc, "https://hackita.it/search/?q=a&b=c");
});

test("recentUrls keeps only recent pages of our host, newest first, without duplicates", () => {
  const urls = recentUrls(sitemapEntries(SITEMAP), "hackita.it", NOW, 3);
  assert.deepEqual(urls, [
    "https://hackita.it/articoli/new/",
    "https://hackita.it/search/?q=a&b=c",
    "https://hackita.it/articoli/yesterday/",
  ]);
});

test("recentUrls skips pages dated in the future", () => {
  const entries = [{ loc: "https://hackita.it/future/", lastmod: "2027-01-01T00:00:00Z" }];
  assert.deepEqual(recentUrls(entries, "hackita.it", NOW), []);
});

test("recentUrls never returns more than the IndexNow limit", () => {
  const entries = Array.from({ length: MAX_URLS + 5 }, (_, i) => ({
    loc: `https://hackita.it/p/${i}/`,
    lastmod: "2026-12-05T11:00:00Z",
  }));
  assert.equal(recentUrls(entries, "hackita.it", NOW).length, MAX_URLS);
});

test("submissionBody names the public key file", () => {
  assert.deepEqual(submissionBody("hackita.it", "k123", ["https://hackita.it/"]), {
    host: "hackita.it",
    key: "k123",
    keyLocation: "https://hackita.it/k123.txt",
    urlList: ["https://hackita.it/"],
  });
});

test("sitemapIndex: with several languages /sitemap.xml lists one sitemap per language", () => {
  const index = `<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
    <sitemap><loc>https://hackita.it/it/sitemap.xml</loc><lastmod>2026-12-05T10:00:00+00:00</lastmod></sitemap>
    <sitemap><loc>https://hackita.it/en/sitemap.xml</loc></sitemap>
    <sitemap><loc>https://example.com/sitemap.xml</loc></sitemap></sitemapindex>`;
  assert.deepEqual(sitemapIndex(index, "hackita.it"), [
    "https://hackita.it/it/sitemap.xml", "https://hackita.it/en/sitemap.xml"]);
  assert.deepEqual(sitemapIndex(SITEMAP, "hackita.it"), []);
});
