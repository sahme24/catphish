"""Renew threadline/registers.json, the list of who to ask how old a website is.

    python tools/update_registers.py

It comes from IANA, which looks after all website endings. Once a year is plenty:
a register that moved is still found through rdap.org.
"""

import json
from pathlib import Path

import requests

SOURCE = "https://data.iana.org/rdap/dns.json"
TARGET = Path(__file__).resolve().parent.parent / "threadline" / "registers.json"


def compact(listed: dict) -> dict:
    """{address of the register: "its endings"}, only for addresses with https."""
    out = {}
    for endings, addresses in listed["services"]:
        address = next((a for a in addresses if a.startswith("https://")), None)
        if address:
            out[address.rstrip("/") + "/"] = " ".join(sorted({*out.get(address.rstrip("/") + "/", "").split(), *endings}))
    return dict(sorted(out.items()))


if __name__ == "__main__":
    answer = requests.get(SOURCE, timeout=30)
    answer.raise_for_status()
    registers = compact(answer.json())
    TARGET.write_text(json.dumps(registers, indent=0) + "\n", encoding="utf-8")
    print(f"{len(registers)} registers for {sum(len(e.split()) for e in registers.values())} endings")
