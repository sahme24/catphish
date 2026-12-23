# Running CatPhish on your own VM

Written for Oracle Cloud's Always Free tier, but nothing here is
Oracle-specific except step 3. Any Ubuntu box with a public IP works.

Unlike Cloud Run, this is a machine you own: no per-request billing, no
scale-to-zero, no cold starts. The trade is that certificates, the
firewall and restarts are now yours to run.

---

## Before you start: three things that will block you

**1. Oracle asks for a credit card at signup.** It's an identity check:
they authorise about $1 and refund it, and the Always Free resources stay
free afterwards. If the card that's currently declining is declining
because of a problem at the *bank* rather than at Google, it will decline
here too. Find that out first, before doing any of the work below.

**2. The 24 GB ARM shape is often unavailable.** `VM.Standard.A1.Flex` is
the one worth having, and busy regions return "Out of capacity" for days.
Retry, or pick a quieter region at signup, because the home region can't be
changed later. Give the Playwright sandbox at least **2 GB of RAM**
(Chromium alone peaks near 1 GB, and the OS plus the app need the rest).
The always-available fallback (`VM.Standard.E2.1.Micro`) has only 1 GB, so
on that shape set `REPORTIT_SANDBOX=off` and you lose link detonation but
keep every other check.

**3. Your OAuth client is in a project you're abandoning.** Sign-in is
Google-only, and the existing client lives in the delinquent GCP project.
If Google suspends or deletes that project, nobody can sign in, wherever
the app is hosted. Fix it before it happens. OAuth clients cost nothing
and need no billing:

- Create a **new** GCP project (console.cloud.google.com, no billing needed)
- APIs & Services → OAuth consent screen → External → fill in the basics
- Credentials → Create credentials → OAuth client ID → Web application
- Authorised redirect URI: `https://YOUR_DOMAIN/auth/google/callback`
- Copy the new client ID and secret into `.env` below

---

## You need a domain name

Let's Encrypt will not issue a certificate for a bare IP address, and
Google OAuth will not redirect to a plain-http callback. So the VM's IP
alone is not enough.

If you don't want to buy one, [DuckDNS](https://duckdns.org) gives free
subdomains (`catphish.duckdns.org`). Sign in, pick a name, point it at the
VM's public IP. Caddy issues the certificate automatically from there.

---

## Steps

**1. Create the VM.** Ubuntu 22.04 or 24.04, `VM.Standard.A1.Flex`, 4 OCPU
/ 24 GB if you can get it. Save the SSH key it offers. There's no way to
retrieve it later.

**2. Get the code onto it.**

```bash
ssh -i your-key.pem ubuntu@YOUR_VM_IP
git clone https://github.com/sahme24/catphish.git catphish
cd catphish
sudo bash deploy/bootstrap.sh
```

**3. Open the firewall in the OCI console.** This is the step everyone
misses. Oracle has *two* firewalls and `bootstrap.sh` only configured the
one on the machine. In the console: Networking → Virtual Cloud Networks →
your VCN → Subnets → your subnet → Security Lists → Default → **Add Ingress
Rules**:

| Source CIDR | Protocol | Destination port |
|-------------|----------|------------------|
| `0.0.0.0/0` | TCP      | 80               |
| `0.0.0.0/0` | TCP      | 443              |

Symptom of skipping it: connections to the site hang forever rather than
refusing, and Caddy's certificate request times out.

**4. Point DNS at the VM.** An `A` record for your domain → the VM's public
IP. Confirm before continuing, because Caddy's first certificate request
will fail otherwise and Let's Encrypt rate-limits repeats:

```bash
dig +short YOUR_DOMAIN
```

**5. Write `.env` in the repo root** (not in `deploy/`):

```bash
CATPHISH_DOMAIN=catphish.duckdns.org
OAUTH_REDIRECT_URL=https://catphish.duckdns.org/auth/google/callback

GOOGLE_CLIENT_ID=...          # from the NEW project, see above
GOOGLE_CLIENT_SECRET=...
ANTHROPIC_API_KEY=...         # omit to run without the AI analyst
VT_API_KEY=...                # all three below are optional
ABUSEIPDB_API_KEY=...
URLHAUS_API_KEY=...

# Link detonation is on by default; it needs >= 2 GB RAM.
REPORTIT_SANDBOX=on

# On the 1 GB micro shape, use this instead -- Chromium will not fit:
# REPORTIT_SANDBOX=off
```

`OAUTH_REDIRECT_URL` does double duty: it's the OAuth callback *and* the
source of `_CANONICAL_HOST` in `app.py`, which redirects any request
arriving on a different hostname. Get it wrong and every request bounces
somewhere unexpected.

**Storage.** The database path comes from `REPORTIT_DB_PATH` (default
`threadline.db`). Compose pins it to `/data/threadline.db`, which is the
`catphish-data` named volume, so it survives rebuilds and reboots. Do not
point it at a path outside that volume unless you have mounted one there
yourself.

**6. Start it.**

```bash
cd deploy
docker compose up -d --build
```

First build takes 10–15 minutes, because it compiles dependencies and downloads
Chromium, on ARM.

**7. Check it worked.**

```bash
curl -sI https://YOUR_DOMAIN | head -1     # expect: HTTP/2 200
docker compose logs -f app                  # app output
docker compose logs caddy | grep -i certif  # certificate issuance
```

---

## Afterwards

**Updating:**

```bash
git pull && cd deploy && docker compose up -d --build
```

**Backups.** The database is on the `catphish-data` Docker named volume at
`/data/threadline.db` (the value of `REPORTIT_DB_PATH`). It survives
rebuilds and reboots but *not* `docker compose down -v`, a disk failure, or
the VM being reclaimed. `deploy/backup.sh` takes a consistent snapshot with
SQLite's `.backup` (safe while the app is writing), keeps the last 14, and
writes to `./backups` by default:

```bash
bash deploy/backup.sh                 # -> ./backups/threadline-YYYYMMDD-HHMM.db
bash deploy/backup.sh /mnt/external   # write the snapshot elsewhere
```

Run it on a daily cron, and copy the snapshots off the VM. A backup on the
same machine only protects against a bad deploy. Keep `threadline.db.erased`
beside the database when you restore an older snapshot (copy it off the VM
too): it lists erased accounts by number, and the app erases them again when
it starts.

**SpamAssassin and the Bayes model.** The app image runs SpamAssassin's
`spamd` next to the app (`deploy/start.sh`), with every network test off. It
adds about 98 MB to the image and about 105 MiB of memory. The Bayes word
model is never in git: copy it onto the data volume and set
`REPORTIT_BAYES_MODEL` as described in [base models](../docs/base-models.md).
Until then, the scan's list of checks says it isn't set up.

**WebSockets work here.** Firebase Hosting was dropping the upgrade, which
forced every scan onto the HTTP fallback. Caddy proxies WebSockets
natively, so live scan progress works on this setup. That was
never possible on the old domain.

## Verify browser isolation

Use Docker Compose on Linux with unprivileged user namespaces available to the worker. The web image has no browser. The dedicated worker runs one Chromium process per batch, uses a fresh context per URL and keeps Chromium's sandbox enabled. It runs as UID 10001 with all container capabilities dropped, a read-only root filesystem and a 448 MiB memory limit. The gateway has a separate 64 MiB limit. Monitor host memory and worker restarts, especially below 2 GB RAM.

The worker only has loopback. A separate gateway resolves and validates every outgoing TCP connection and limits destinations to public addresses on ports 80 and 443. It refuses UDP, private ranges, cloud metadata and Azure's platform IP. The worker receives a URL, visit profile, referrer flag and timeout. It never mounts the app's secrets, database, access logs or TLS data. Compose disables third-party proxies.

Two separate socket volumes are mounted as capped tmpfs filesystems with UID 10001 and mode 0700. Docker initializes these automatically. The app has read-only access to the browser socket. Only the worker has read-only access to the gateway socket. Existing SQLite ownership is handled separately by the volume-permissions service. Never remove the data volume to troubleshoot IPC.

From the deploy directory, run this smoke test against a benign page after an upgrade. No real email is needed.

```bash
docker compose --env-file ../.env exec -T browser sh -c 'id; ls /sys/class/net; grep -E "CapEff|NoNewPrivs|Seccomp" /proc/self/status'
docker compose --env-file ../.env exec -T app python - <<'PYTHON'
import asyncio
from threadline import sandbox
result = asyncio.run(sandbox.detonate_bounded("https://example.com/", timeout_ms=12000))
print(result["status"], result["landed_on"], bool(result["screenshot"]))
assert result["status"] == 200 and result["landed_on"] == "example.com"
PYTHON
```

Expect only `lo`, zero effective capabilities, `NoNewPrivs: 1`, `Seccomp: 2`, and a successful example.com load. The normal web health check alone cannot verify Chromium. The seccomp profile is adapted from [Playwright v1.66.0](https://github.com/microsoft/playwright/blob/v1.66.0/utils/docker/seccomp_profile.json). It allows the sandbox to change root in a child user namespace and returns ENOSYS for clone3 so glibc can use clone. No host capabilities are granted.

If the host's namespace policy prevents Chromium from starting, the app reports unavailable checks. Check the browser and egress service logs, verify that Docker is using the bundled profile and examine host policy or memory limits. Set `REPORTIT_SANDBOX=off` in the root .env and recreate the app to disable browser checks while addressing the cause. Keep the container protections enabled. The plain HTTP redirect tracer has separate controls and can be disabled with `REPORTIT_REDIRECTS=off`.
