/* Receives messages shared to CatPhish from Android's Share menu.

   Android sends the shared text or screenshot as a POST to /share. This
   worker answers it on the phone, so the message never reaches our server
   that way. It parks the message in this browser and opens the scan page,
   which shows it, deletes the parked copy, and waits for the person to tap
   Check it.

   It caches no pages and touches no other request: the site must always be
   the current version. */

const INBOX = "shared-message";   // same name in scan.html

self.addEventListener("install", (event) => {
  self.skipWaiting();
  // Every other request goes straight to the network, without waking this worker.
  if (event.addRoutes) event.addRoutes({ condition: { requestMethod: "GET" }, source: "network" });
});
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("fetch", (event) => {
  const { method, url } = event.request;
  if (method === "POST" && new URL(url).pathname === "/share") {
    event.respondWith(receive(event.request));
  }
});

async function receive(request) {
  try {
    const form = await request.formData();
    const field = (name) => String(form.get(name) || "").trim();
    // Android has no separate link field, so a link normally sits in the
    // text. The title is only used when it's all there is.
    let text = field("text");
    if (field("url") && !text.includes(field("url"))) text = `${text}\n${field("url")}`.trim();
    if (!text) text = field("title");

    const file = form.get("screenshot");
    const hasFile = file instanceof File && file.size > 0;
    if (!text && !hasFile) return open("empty");

    await caches.delete(INBOX);
    const inbox = await caches.open(INBOX);
    if (hasFile) {
      await inbox.put("/shared/screenshot",
        new Response(file, { headers: { "Content-Type": file.type } }));
    }
    await inbox.put("/shared/message", new Response(JSON.stringify({
      text, file: hasFile ? file.name : "", at: Date.now(),
    })));
    return open("1");
  } catch {
    return open("failed");
  }
}

// ref= lets the owner's stats page count shares, like any other tagged link.
function open(state) {
  return Response.redirect(`/scan?shared=${state}&ref=android-share`, 303);
}
