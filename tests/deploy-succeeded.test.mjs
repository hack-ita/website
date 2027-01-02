import assert from "node:assert/strict";
import test from "node:test";

import handler from "../netlify/functions/deploy-succeeded.mjs";

const event = (payload) => new Request("https://example.test/", { method: "POST", body: JSON.stringify({ payload }) });

function mockFetch(t, sitemapXml) {
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    calls.push({ url: String(url), init });
    if (String(url).endsWith("/sitemap.xml")) return new Response(sitemapXml);
    return new Response("", { status: 202 });
  });
  return calls;
}

test("deploy previews do not submit anything", async (t) => {
  const calls = mockFetch(t, "");
  const res = await handler(event({ context: "deploy-preview", ssl_url: "https://hackita.it" }));
  assert.equal(await res.text(), "skipped");
  assert.equal(calls.length, 0);
});

test("a production deploy submits the recently changed pages", async (t) => {
  const today = new Date().toISOString();
  const calls = mockFetch(
    t,
    `<urlset><url><loc>https://hackita.it/a/</loc><lastmod>${today}</lastmod></url>
     <url><loc>https://hackita.it/old/</loc><lastmod>2020-01-01T00:00:00Z</lastmod></url></urlset>`,
  );
  const res = await handler(event({ context: "production", ssl_url: "https://hackita.it" }));
  assert.equal(await res.text(), "submitted");
  assert.equal(calls.length, 2);
  assert.equal(calls[0].url, "https://hackita.it/sitemap.xml");
  assert.equal(calls[1].url, "https://api.indexnow.org/indexnow");
  const body = JSON.parse(calls[1].init.body);
  assert.equal(body.host, "hackita.it");
  assert.deepEqual(body.urlList, ["https://hackita.it/a/"]);
});

test("nothing recent means no IndexNow request", async (t) => {
  const calls = mockFetch(t, `<urlset><url><loc>https://hackita.it/old/</loc><lastmod>2020-01-01T00:00:00Z</lastmod></url></urlset>`);
  const res = await handler(event({ context: "production", ssl_url: "https://hackita.it" }));
  assert.equal(await res.text(), "nothing to submit");
  assert.equal(calls.length, 1);
});

test("with several languages the sitemap index is followed to the sitemap of each language", async (t) => {
  const today = new Date().toISOString();
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    calls.push({ url: String(url), init });
    const lang = String(url).match(/hackita\.it\/(it|en)\/sitemap\.xml$/)?.[1];
    if (lang) return new Response(`<urlset><url><loc>https://hackita.it/${lang}/a/</loc><lastmod>${today}</lastmod></url></urlset>`);
    if (String(url).endsWith("/sitemap.xml")) {
      return new Response(`<sitemapindex><sitemap><loc>https://hackita.it/it/sitemap.xml</loc></sitemap>
        <sitemap><loc>https://hackita.it/en/sitemap.xml</loc></sitemap></sitemapindex>`);
    }
    return new Response("", { status: 202 });
  });
  const res = await handler(event({ context: "production", ssl_url: "https://hackita.it" }));
  assert.equal(await res.text(), "submitted");
  assert.deepEqual(JSON.parse(calls.at(-1).init.body).urlList.sort(), ["https://hackita.it/en/a/", "https://hackita.it/it/a/"]);
});
