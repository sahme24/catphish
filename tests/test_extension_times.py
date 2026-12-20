"""Times in the extension's card and toolbar end their sentence once, in any
language. Canadian English writes "7:00 p.m.", which already ends in a full
stop. Runs the real extension helper in Node under each locale."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

PANEL = Path(__file__).resolve().parents[1] / "extension" / "content" / "panel.js"
SCRIPT = """
globalThis.chrome = { runtime: { getURL: path => "chrome-extension://test/" + path } };
require(process.argv[1]);
const { sentence, when } = globalThis.CatPhishPanel;
const at = new Date(); at.setHours(19, 0, 0, 0);
const later = new Date(at); later.setDate(at.getDate() + 1);
const week = new Date(at); week.setDate(at.getDate() + 3);
console.log(JSON.stringify([at, later, week].flatMap(time => [
  sentence(`Your next scan unlocks ${when(time.toISOString())}`),
  sentence(`AI scans are back ${when(time.toISOString())}`),
])));
"""

pytestmark = pytest.mark.skipif(not shutil.which("node"), reason="needs Node")


def sentences(locale):
    env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "LANG": f"{locale}.UTF-8", "LC_ALL": f"{locale}.UTF-8"}
    done = subprocess.run(["node", "-e", SCRIPT, str(PANEL)], env={**env, "PATH": str(Path(shutil.which("node")).parent) + ":" + env["PATH"]},
                          capture_output=True, text=True, check=True)
    return json.loads(done.stdout)


@pytest.mark.parametrize("locale, seven", [("en_CA", "7:00 p.m."), ("en_US", "7:00 PM"), ("en_GB", "19:00")])
def test_one_full_stop_after_a_time(locale, seven):
    lines = sentences(locale)
    assert lines[0] in (f"Your next scan unlocks at {seven}", f"Your next scan unlocks at {seven}.")
    assert lines[2].startswith(f"Your next scan unlocks tomorrow at {seven}")
    for line in lines:
        assert line.endswith(".") and not line.endswith("..") and ".." not in line, line


def test_sentence_adds_a_full_stop_only_when_missing():
    script = ('globalThis.chrome={runtime:{getURL:p=>p}};require(process.argv[1]);'
              'const s=globalThis.CatPhishPanel.sentence;'
              'console.log(JSON.stringify([s("Back at 7:00 p.m."), s("Back at 19:00"), s("Done!"), s("")]))')
    done = subprocess.run(["node", "-e", script, str(PANEL)], capture_output=True, text=True, check=True)
    assert json.loads(done.stdout) == ["Back at 7:00 p.m.", "Back at 19:00.", "Done!", ""]
