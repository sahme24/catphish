// Shows "Sign in with Microsoft" only once the server says it is set up.
// Until then the button would land on an error page. Any failure keeps it hidden.
// Sends no cookies and nothing about the person, only a request for the settings.
(async () => {
  const button = document.getElementById("signInMicrosoft");
  if (!button) return;
  try {
    const response = await fetch("https://catphishai.com/api/config", {
      credentials: "omit", redirect: "error", cache: "no-store",
    });
    if (!response.ok) return;
    const config = await response.json();
    if (config?.microsoft === true) button.hidden = false;
  } catch {
    // Offline, blocked or not JSON: leave it hidden.
  }
})();

// Signing in here signs in the extension too: the sign-in tab closes itself
// and comes back to this page. The links still work without the extension.
for (const [id, via] of [["signIn", "google"], ["signInMicrosoft", "microsoft"]]) {
  document.getElementById(id)?.addEventListener("click", event => {
    if (!event.isTrusted || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey) return;
    event.preventDefault();
    chrome.runtime.sendMessage({ type: "SIGN_IN", via }, () => void chrome.runtime.lastError);
  });
}

function showSignedIn(signedIn = true) {
  document.querySelector(".choices").hidden = signedIn;
  document.getElementById("signedIn").hidden = !signedIn;
}
chrome.runtime.onMessage.addListener((message, sender) => {
  if (sender.id === chrome.runtime.id && message?.type === "CATPHISH_SIGNED_IN") showSignedIn();
});
// Signing out from the toolbar, or a sign-in that has run out, brings the
// sign-in buttons back on a welcome tab that is already open.
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && "account" in changes) showSignedIn(Boolean(changes.account.newValue?.token));
});
chrome.storage.local.get("account").then(({ account }) => { if (account?.token) showSignedIn(); }, () => {});
