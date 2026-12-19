#!/bin/sh
# Starts the app. If SpamAssassin is installed (it is in the Dockerfile), its
# daemon starts first on a private unix path in /tmp, with local tests only.
# Its log would name each message (sender, Message-ID), so it goes nowhere.
# If spamd can't start, scans still run and list SpamAssassin as skipped.
if command -v spamd >/dev/null 2>&1; then
    spamd --socketpath=/tmp/spamd.sock --socketmode=0600 --local --nouser-config \
        --max-children=2 --min-children=1 --min-spare=1 --max-spare=1 \
        --max-conn-per-child=500 --timeout-child=10 --syslog=null \
        --pidfile=/tmp/spamd.pid --daemonize >/dev/null 2>&1 || true
fi

# $PORT is honoured if the platform sets one (some PaaS hosts do). On Hugging
# Face Spaces nothing is injected and routing comes from `app_port` in
# README.md's frontmatter, which must match the 8080 default below.
#
# Every host this runs on terminates TLS at a proxy and forwards plain HTTP
# with X-Forwarded-Proto: https. Without --proxy-headers, uvicorn ignores
# that and app.py's request.base_url comes back as http://, which breaks the
# Google OAuth redirect_uri (it'll never match a registered https:// URI).
# --forwarded-allow-ips='*' is acceptable because the container is never
# reachable except through that proxy.
exec uvicorn app:app --host 0.0.0.0 --port "${PORT:-8080}" \
    --proxy-headers --forwarded-allow-ips='*' --no-access-log \
    --ws-max-size 6291456 --ws-max-queue 1 --ws-per-message-deflate false
