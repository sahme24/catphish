FROM python:3.13-slim

WORKDIR /app

# Tesseract enables OCR of image-based phishing (threadline/ocr.py).
# SpamAssassin (spamd and its small client spamc) is a second opinion on
# emails (threadline/spamassassin.py). It runs on local rules only: see
# deploy/spamassassin.cf. sa-update fetches signed rule updates (gpg checks
# them) at build time only; if it can't, the package's own rules are used.
RUN apt-get update \
    && apt-get install -y --no-install-recommends tesseract-ocr spamd spamc gpg gpg-agent \
    && (sa-update || true) \
    && rm -rf /var/lib/apt/lists/*
COPY deploy/spamassassin.cf /etc/spamassassin/catphish.cf

# Layer-cache the dependencies separately from the app code.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Browsers only run in the separate worker (deploy/Dockerfile.browser).
# Minimal standalone images skip browser checks until a socket is configured.
RUN useradd --create-home --uid 10001 appuser
COPY --chown=appuser:appuser . .

# The SQLite database lives here. For local docker run, mount a volume:
#   docker run -p 8080:8080 -v reportit-data:/data --env-file .env reportit
# For Cloud Run, mount a Cloud Storage bucket instead (see README's Deploy
# section) so the database survives cold starts and redeploys.
ENV REPORTIT_DB_PATH=/data/threadline.db
RUN mkdir /data && chown appuser:appuser /data
VOLUME /data

USER appuser
EXPOSE 8080
# deploy/start.sh starts SpamAssassin's daemon, then the web app.
CMD ["sh", "deploy/start.sh"]
