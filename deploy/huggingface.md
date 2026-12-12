# Deploying CatPhish to Hugging Face Spaces

The single-container Space runs the web app without browser visits.
Use the [VM Compose deployment](README.md) for isolated browser checks.

Hugging Face reads its Space config from a YAML block at the very top of the
Space's `README.md`. The GitHub README no longer carries it, so put this at
the top of the README in your Space repo:

```yaml
---
title: CatPhish
emoji: 🐱
colorFrom: yellow
colorTo: red
sdk: docker
app_port: 8080
pinned: false
short_description: Paste a suspicious email, get an analyst-grade verdict
---
```

`app_port` must match the port the Dockerfile's uvicorn listens on.

---

## Why here

Cloud Run needs a live billing account, and Oracle wants a card at signup.
Both declined the same card. Spaces asks for neither.

---

## What you give up

- **Storage resets.** Free Spaces have no persistent disk, so the database
  starts empty after every rebuild and every wake-from-sleep. Users sign in
  again (Google OAuth, so nothing is lost but the row), scan history goes,
  and the dashboard's community counters restart at zero. Nothing else in
  the app depends on stored state.
- **It sleeps after 48 hours idle** and takes ~30s to wake. Far better than
  Render's 15 minutes, but a link shared cold can still be slow to open.
- **The Space is public.** The code is visible, and it sits in an
  ML-demo directory, which is an odd neighbourhood for a security tool.
  Sign-in still gates every scan, so nobody can use your API keys.

---

## Setup

**1. Create the Space.** At
[huggingface.co/new-space](https://huggingface.co/new-space):

- Owner: your account
- Space name: `catphish`
- License: whatever matches the repo
- SDK: **Docker** → *Blank*
- Hardware: CPU basic (free)
- Visibility: Public

Your URL will be `https://<your-username>-catphish.hf.space`.

**2. Register the OAuth callback.** Sign-in is Google-only, and the client
currently lives in the abandoned `exalted-pattern-502023-i8` project. If
Google deletes that project, sign-in breaks. Create a **new** GCP project —
OAuth clients need no billing — and add this redirect URI:

```
https://<your-username>-catphish.hf.space/auth/google/callback
```

**3. Add the secrets.** Space → *Settings* → *Variables and secrets*. As
**Secrets**, never Variables (Variables are publicly visible):

| Name | Value |
|---|---|
| `OAUTH_REDIRECT_URL` | `https://<user>-catphish.hf.space/auth/google/callback` |
| `GOOGLE_CLIENT_ID` | from the new project |
| `GOOGLE_CLIENT_SECRET` | from the new project |
| `ANTHROPIC_API_KEY` | optional — omit to run without the AI analyst |
| `VT_API_KEY` | optional |
| `ABUSEIPDB_API_KEY` | optional |
| `URLHAUS_API_KEY` | optional |

`OAUTH_REDIRECT_URL` does double duty: it's the OAuth callback *and* the
source of `_CANONICAL_HOST` in `app.py`, which redirects any request
arriving on a different hostname. If it's wrong, every request bounces
somewhere unexpected — that's the first thing to check if the Space loads
to a redirect loop.

**4. Push the code.**

```bash
git remote add space https://huggingface.co/spaces/<your-username>/catphish
git push space main
```

**5. Check it.** Watch the Logs tab, open the Space URL, sign in and scan a sample message. The standalone image has no Chromium worker.

---

## Afterwards

**Updating** is `git push space main`; the Space rebuilds automatically.
Keep GitHub as your primary remote and treat the Space as a deploy target.

**Live scan progress should work here.** Spaces proxies WebSockets — Gradio
depends on them — so the stage-by-stage progress that Firebase Hosting
silently dropped ought to run for the first time. Worth confirming: if the
stage list ticks along during a scan rather than sitting still until
results appear, the WebSocket path is live.

---

## Running it on a VM instead

If you ever get a working card, [`README.md`](README.md) in this directory
covers a plain-VM deployment with Docker Compose and Caddy, which gets you
persistent storage and no sleeping.
