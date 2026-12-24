"""Marks the newest picture on the test phone as a screenshot, for a Mac where
the Simulator's own menu can't be used: python mark_screenshot.py Photos.sqlite"""

import re
import sqlite3
import subprocess
import sys

photos = sqlite3.connect(sys.argv[1], timeout=20)
for _ in range(20):
    try:
        photos.execute("update ZASSET set ZKINDSUBTYPE = 10 where Z_PK = (select max(Z_PK) from ZASSET)")
        break
    except sqlite3.OperationalError as problem:
        # The database calls functions that only exist inside Photos.
        missing = re.search(r"no such function: (\w+)", str(problem))
        if not missing:
            raise
        photos.create_function(missing[1], -1, lambda *_: None)
photos.commit()
subprocess.run(["pkill", "-x", "assetsd"], check=False)    # it starts again by itself
