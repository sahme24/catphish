#!/usr/bin/env bash
# Build the Chrome Web Store upload archive containing only runtime files.
# Works from the repo root or from inside extension/.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 is required to build the zip" >&2
  exit 1
fi

VERSION="$(python3 -c 'import json; print(json.load(open("manifest.json", encoding="utf-8"))["version"])')"
OUT_DIR="dist"
OUT="$OUT_DIR/catphish-$VERSION.zip"

mkdir -p "$OUT_DIR"

python3 - "$OUT" <<'PY'
import json
from pathlib import Path
import sys
import zipfile

out = sys.argv[1]
# Allowlist runtime files so a stray backup, secret or developer build is
# never bundled into the public ZIP.
manifest = json.loads(Path("manifest.json").read_text())
api = "https://catphishai.com"
hosts = [
    "https://mail.google.com/*",
    "https://outlook.live.com/*",
    "https://outlook.office.com/*",
    "https://outlook.office365.com/*",
    "https://outlook.office.de/*",
    "https://outlook.cloud.microsoft/*",
]
if (manifest["host_permissions"] != hosts + [api + "/*"]
        or manifest["permissions"] != ["storage"]
        # Only the opt-in page guard, asked for when someone turns it on.
        or manifest.get("optional_permissions") != ["scripting"]
        or manifest.get("optional_host_permissions") != ["http://*/*", "https://*/*"]
        or [script["matches"] for script in manifest["content_scripts"]] != [hosts]
        or f'DEFAULT_API_BASE = "{api}"' not in Path("background/service-worker.js").read_text()):
    sys.exit("error: verify production permissions and API before packaging")
if len(manifest.get("description", "")) > 132:
    sys.exit("error: manifest description is over the Chrome Web Store's 132-character limit")

files = [
    "manifest.json", "background/service-worker.js", "content/privacy.js",
    "content/panel.js", "content/original.js", "content/mail.js", "content/clickfix-settings.js", "content/clickfix-hook.js",
    "content/clickfix-patterns.js", "content/clickfix-guard.js", "popup/popup.html", "popup/popup.css", "popup/popup.js",
    "welcome/welcome.html", "welcome/welcome.css", "welcome/welcome.js", "warning/warning.html", "warning/warning.css",
    "warning/warning.js", "theme.css",
    "fonts/figtree.woff2", "fonts/figtree-OFL.txt", "fonts/gabarito.woff2", "fonts/gabarito-OFL.txt",
    "art/cat-peek.svg", "art/moon.svg", "art/night-windows.svg",
    "icons/icon-16.png", "icons/icon-32.png", "icons/icon-48.png", "icons/icon-128.png",
]
for name in files:
    path = Path(name)
    if not path.is_file() or path.resolve() != path.absolute():
        sys.exit(f"error: missing or linked runtime file: {name}")

# Chrome Web Store build: same files, without the optional access behind the
# "paste this command" setting. The store wants a written reason for it that can
# only be typed on its website. The popup hides the setting in this build.
store = {k: v for k, v in manifest.items() if k not in ("optional_permissions", "optional_host_permissions")}
with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
    archive.writestr("manifest.json", json.dumps(store, indent=2, ensure_ascii=False) + "\n")
    for path in files:
        if path != "manifest.json":
            archive.write(path, path)

print(f"Wrote {out} ({len(files)} files)")

# Firefox (addons.mozilla.org) build: same files, manifest adjusted at build
# time. It keeps the optional access.
#  - Firefox runs MV3 background code as an event page, not a service
#    worker, so it needs background.scripts.
#  - AMO requires an add-on ID and, for new add-ons, a declaration of what
#    data leaves the browser: the message text and sender go to CatPhish.
firefox = json.loads(json.dumps(manifest))
worker = firefox["background"]["service_worker"]
firefox["background"] = {"scripts": [worker], "type": firefox["background"].get("type", "module")}
firefox["browser_specific_settings"] = {"gecko": {
    "id": "catphish@catphishai.com",
    "strict_min_version": "140.0",
    "data_collection_permissions": {
        "required": ["personalCommunications", "personallyIdentifyingInfo", "websiteContent"],
    },
},
    # Firefox for Android only supports data_collection_permissions from 142.
    "gecko_android": {"strict_min_version": "142.0"},
}
ff_out = out.replace("catphish-", "catphish-firefox-")
with zipfile.ZipFile(ff_out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
    archive.writestr("manifest.json", json.dumps(firefox, indent=2, ensure_ascii=False) + "\n")
    for path in files:
        if path != "manifest.json":
            archive.write(path, path)

print(f"Wrote {ff_out} ({len(files)} files)")
PY
