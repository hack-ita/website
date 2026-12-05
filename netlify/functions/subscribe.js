// Newsletter sign-up: adds the address to the MailerLite group.
// The browser only gets a generic error: MailerLite's own error body (which can
// echo account or validation details) stays in the function log.

const EMAIL_MAX_LENGTH = 254; // RFC 5321 path limit
const EMAIL_PATTERN = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[A-Za-z]{2,}$/;

const json = (statusCode, data) => ({
  statusCode,
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(data),
});

export async function handler(event) {
  // Allow only POST
  if (event.httpMethod !== "POST") {
    return { statusCode: 405, body: "Method Not Allowed" };
  }

  let payload;
  try {
    payload = JSON.parse(event.body || "");
  } catch {
    return json(400, { error: "Invalid JSON" });
  }

  // Honeypot: the hidden "company" field is empty for people and filled by bots.
  // Answer as if it worked, so bots learn nothing.
  if (payload?.company) {
    return json(200, { success: true });
  }

  const email = typeof payload?.email === "string" ? payload.email.trim() : "";
  if (!email) {
    return json(400, { error: "Email is required" });
  }
  if (email.length > EMAIL_MAX_LENGTH || !EMAIL_PATTERN.test(email)) {
    return json(400, { error: "Invalid email" });
  }

  const apiKey = process.env.MAILERLITE_API_KEY;
  const groupId = process.env.MAILERLITE_GROUP_ID;
  if (!apiKey || !groupId) {
    console.error("subscribe: MAILERLITE_API_KEY or MAILERLITE_GROUP_ID is not set");
    return json(500, { error: "Subscription failed" });
  }

  try {
    const response = await fetch("https://connect.mailerlite.com/api/subscribers", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        email,
        groups: [groupId],
        status: "active", // explicit consent present
      }),
    });

    if (!response.ok) {
      const detail = await response.text().catch(() => "");
      console.error(`subscribe: MailerLite answered ${response.status}: ${detail.slice(0, 300)}`);
      // 422 = MailerLite rejected the address itself; anything else is our problem.
      // A different message from our own check, so a test can tell the two apart.
      return response.status === 422
        ? json(400, { error: "Email rejected" })
        : json(502, { error: "Subscription failed" });
    }

    return json(200, { success: true });
  } catch (err) {
    console.error("subscribe: request to MailerLite failed:", err?.message || err);
    return json(500, { error: "Subscription failed" });
  }
}
