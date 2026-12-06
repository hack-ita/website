import assert from "node:assert/strict";
import test from "node:test";

import { handler } from "../netlify/functions/subscribe.js";

const post = (body) => ({ httpMethod: "POST", body: typeof body === "string" ? body : JSON.stringify(body) });
const errorOf = (res) => JSON.parse(res.body).error;

function withMailerLite(t, status = 200) {
  process.env.MAILERLITE_API_KEY = "test-key";
  process.env.MAILERLITE_GROUP_ID = "123";
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    calls.push({ url: String(url), init });
    return new Response("{}", { status });
  });
  t.after(() => {
    delete process.env.MAILERLITE_API_KEY;
    delete process.env.MAILERLITE_GROUP_ID;
  });
  return calls;
}

test("only POST is accepted", async () => {
  assert.equal((await handler({ httpMethod: "GET" })).statusCode, 405);
});

test("bad JSON, missing and malformed addresses are refused without calling MailerLite", async (t) => {
  const calls = withMailerLite(t);
  assert.equal(errorOf(await handler(post("{"))), "Invalid JSON");
  assert.equal(errorOf(await handler(post({}))), "Email is required");
  for (const email of ["no-at-sign", "a@b", "a b@example.com", "<x>@example.com", `${"a".repeat(250)}@example.com`]) {
    const res = await handler(post({ email }));
    assert.equal(res.statusCode, 400, email);
    assert.equal(errorOf(res), "Invalid email", email);
  }
  assert.equal(calls.length, 0);
});

test("the honeypot answers success without subscribing anyone", async (t) => {
  const calls = withMailerLite(t);
  const res = await handler(post({ email: "bot@example.com", company: "Acme" }));
  assert.equal(res.statusCode, 200);
  assert.equal(calls.length, 0);
});

test("a valid address is sent to the configured group", async (t) => {
  const calls = withMailerLite(t);
  const res = await handler(post({ email: "  reader@example.com " }));
  assert.equal(res.statusCode, 200);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "https://connect.mailerlite.com/api/subscribers");
  assert.equal(calls[0].init.headers.Authorization, "Bearer test-key");
  assert.deepEqual(JSON.parse(calls[0].init.body), { email: "reader@example.com", groups: ["123"], status: "active" });
});

test("MailerLite errors stay generic for the browser", async (t) => {
  withMailerLite(t, 422);
  assert.equal(errorOf(await handler(post({ email: "a..b@example.com" }))), "Email rejected");
  t.mock.restoreAll();
  withMailerLite(t, 401);
  const res = await handler(post({ email: "reader@example.com" }));
  assert.equal(res.statusCode, 502);
  assert.equal(errorOf(res), "Subscription failed");
});

test("missing configuration is a server error, not a crash", async () => {
  const res = await handler(post({ email: "reader@example.com" }));
  assert.equal(res.statusCode, 500);
});
