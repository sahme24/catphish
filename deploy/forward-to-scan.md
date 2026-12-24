# Forward-to-scan email

Let someone forward a suspicious email to `scan@yourdomain` and get a short
plain-text verdict back. The server runs the same deterministic checks as a
basic guest web scan (parser, authentication, link heuristics, and threat intel
when configured), with **no AI and no sandbox**. The raw message is analyzed in
memory and is never written to the database.

The reply leads with **Likely scam / Be careful / Nothing found**, lists the top
reasons, says what to do next, and always ends by saying that
*Nothing found* is not a guarantee. URLs and email addresses in
the reply are defanged.

There are two ways to run it. With Resend, the app does everything itself: see
[Built in, with Resend](#built-in-with-resend). With another mail provider, use
the endpoint and a small relay of your own, described first.

## Enable the endpoint

In the app's `.env`:

```bash
INBOUND_SHARED_SECRET=<long random string>
# optional per-source backstop (default 120, rolling hour)
# REPORTIT_INBOUND_HOURLY_LIMIT=120
```

Restart the app. With no secret the route is **disabled and returns 503**,
so it is never open by default. The caller must send the secret as
`X-Inbound-Secret`; a missing or wrong value returns 401.

## Endpoint contract

```http
POST https://yourdomain/api/inbound/email
Content-Type: application/json
X-Inbound-Secret: <INBOUND_SHARED_SECRET>

{"raw": "<base64 or raw text>", "encoding": "base64" | "text"}
```

```json
{"verdict": "MALICIOUS", "score": 100, "reasons": ["..."],
 "reply": "CatPhish scan result: ...", "case_id": "8841"}
```

- Decoded message size is capped at **1.5 MB** (413 above it).
- `encoding` defaults to `text`; prefer `base64` for a relay, since it
  preserves every byte of the original message.
- Nothing is persisted; send the `reply` value back to the forwarder.

Test it:

```bash
curl -s https://yourdomain/api/inbound/email \
  -H "X-Inbound-Secret: $INBOUND_SHARED_SECRET" \
  -H "Content-Type: application/json" \
  --data "$(printf '{"raw":"%s","encoding":"base64"}' \
    "$(base64 -w0 samples/phish-0ffice365.eml)")"
```

Every provider below needs a small relay to translate its webhook into the
payload above. That relay is also where the shared secret belongs; never put
it in client-side code.

## Cloudflare Email Routing

Cloudflare receives the mail and hands it to an Email Worker.

1. Put the domain on Cloudflare DNS, then **Email → Email Routing → Enable**.
   Cloudflare adds its MX records (`route1.mx.cloudflare.net`, etc.) and an
   SPF TXT record. If the domain already has MX records, enable routing on a
   subdomain such as `scan.yourdomain` instead.
2. Add a route: `scan@yourdomain` → **Send to a Worker**.
3. Set `CATPHISH_URL` and `INBOUND_SHARED_SECRET` as Worker variables and
   deploy:

```js
export default {
  async email(message, env) {
    if (message.rawSize > 1_500_000) {
      message.setReject("Message is over CatPhish's 1.5 MB limit");
      return;
    }
    const bytes = new Uint8Array(await new Response(message.raw).arrayBuffer());
    let binary = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    const res = await fetch(`${env.CATPHISH_URL}/api/inbound/email`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Inbound-Secret": env.INBOUND_SHARED_SECRET,
      },
      body: JSON.stringify({ raw: btoa(binary), encoding: "base64" }),
    });
    if (res.ok) {
      const { reply } = await res.json();
      await message.reply({ from: message.to, subject: "CatPhish scan result",
                            text: reply });
    }
  },
};
```

## Postmark

1. Create a server, open its **Inbound** message stream, and set an **Inbound
   Domain** such as `inbound.yourdomain`.
2. Add the MX record Postmark shows:

   | Type | Name | Priority | Value |
   |------|------|----------|-------|
   | MX | `inbound` | 10 | `inbound.postmarkapp.com` |

3. In the inbound stream settings, check **Include raw email content in JSON
   payload** and set the webhook URL to your relay.
4. The relay maps Postmark's payload to ours. `RawEmail` is the full RFC 822
   message as text:

```js
// POST /hooks/postmark -> relay
const body = await request.json();
await fetch(`${CATPHISH_URL}/api/inbound/email`, {
  method: "POST",
  headers: { "Content-Type": "application/json",
             "X-Inbound-Secret": INBOUND_SHARED_SECRET },
  body: JSON.stringify({ raw: body.RawEmail, encoding: "text" }),
});
```

Postmark cannot add a custom `X-Inbound-Secret` header, so the relay is
required (HTTP Basic auth in the webhook URL does not replace it).

## Built in, with Resend

No relay is needed. Resend tells the app that an email arrived, the app reads
it, checks the message, and emails the answer back to the person who sent it.
They can forward an email, paste a message into a new one, or attach a
screenshot. They see the same three answers as on the website, and
get the same checks as a guest there, AI included when it is set up.

1. In Resend, open **Emails → Receiving** and copy your receiving address (it
   ends in `.resend.app`). You need no domain for this.
2. Add a webhook for `email.received` that points to
   `https://yourdomain/api/inbound/resend`, and copy its signing secret.
3. Make an API key that can read received mail. A key that can only send is
   not enough.
4. Fill in the app's `.env` and restart:

```bash
REPORTIT_RESEND_WEBHOOK_SECRET=whsec_...
REPORTIT_RESEND_READ_KEY=re_...
REPORTIT_FORWARD_TO=name@example.resend.app
REPORTIT_FORWARD_ONLY=you@example.com        # who gets an answer
# the REPORTIT_SMTP_* settings send the answers
```

If any of these is missing, the route is off and returns 503. Start with only
your own address in `REPORTIT_FORWARD_ONLY`. The word `everyone` opens it to
all.

Good to know:

- People only get an answer when their own mail provider vouches for the
  address they wrote from. Anyone else gets silence, so nobody can make the
  app write to a stranger.
- Automatic mail, mailing lists and bounces are never answered.
- The app does not keep the email. Resend keeps its own copy of received and
  sent mail for a while, and offers no way to delete one sooner. Say so in
  your privacy page.
- Resend counts received and sent mail together. If sign-in emails go through
  the same account, a public address can use up what they need. Receive with a
  separate account before you open it to everyone, and put that account's key
  in `REPORTIT_RESEND_READ_KEY`.
- To use an address on your own domain, forward it to the receiving address
  and list both in `REPORTIT_FORWARD_TO`, or give Resend a subdomain. Do not
  replace the MX records of a domain that already gets mail.

## Operational notes for the relay

- Point the shared secret at a long random value and rotate it by updating
  both the app `.env` and the relay.
- The 120/hour cap is per source address and is only a backstop; the shared
  secret is the real access control.
- Forwarding changes the outer envelope and often breaks SPF/DKIM, which is
  why the scanner treats a forwarded message's auth failures as expected
  context rather than spoofing.
- If a provider lets you cap the forwarded message size, set it to 1.5 MB so
  oversize mail is rejected before it reaches the endpoint.
