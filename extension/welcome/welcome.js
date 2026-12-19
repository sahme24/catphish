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
