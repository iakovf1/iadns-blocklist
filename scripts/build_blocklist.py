#!/usr/bin/env python3
"""IaDNS Blocklist builder.

Downloads the upstream sources, merges them, applies the safety filter and the
trusted whitelist, and writes both published files:

    iadns-blocklist.txt   Adblock Plus format  (||domain^)
    iadns-domains.txt     plain domains format (one domain per line)

Run:  python3 scripts/build_blocklist.py
"""

import re
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SOURCES = {
    "phishing_army": "https://phishing.army/download/phishing_army_blocklist_extended.txt",
    "stevenblack": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    "adaway": "https://adaway.org/hosts.txt",
    "hagezi_tif": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt",
}

# Never block anything under these roots - protects everyday services.
PROTECTED = (
    "google.com",
    "youtube.com",
    "amazon.com",
    "apple.com",
    "microsoft.com",
)

# Operator-trusted advertising network (privacy-first, no tracking, no PII).
WHITELIST = (
    "a-ads.com",
    "acceptable.a-ads.com",
    "ad.a-ads.com",
    "static.a-ads.com",
    "click.a-ads.com",
)

# Test domains from the malware/phishing test suites - always include.
TEST_DOMAINS = (
    "ads.testcategory.com",
    "malware.testcategory.com",
    "tracking.testcategory.com",
)

DOMAIN_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]*\.)+[a-z]{2,}$")


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "iadns-blocklist-builder/1.0"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read().decode("utf-8", errors="replace")


def clean(dom: str):
    """Normalise a candidate domain; return None if it is not a valid domain."""
    d = dom.strip().lower().rstrip(".")
    if d.startswith("www."):
        d = d[4:] if d.count(".") >= 2 else d
    if not DOMAIN_RE.match(d):
        return None
    if "." not in d or d.replace(".", "").isdigit():
        return None
    return d


def parse_plain_domains(text: str) -> set:
    """Phishing Army: one plain domain per line, # comments."""
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        d = clean(line.split()[0])
        if d:
            out.add(d)
    return out


def parse_hosts(text: str) -> set:
    """Hosts files: 0.0.0.0 / 127.0.0.1 domain [# comment]."""
    out = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2 or parts[0] not in ("0.0.0.0", "127.0.0.1", "::1"):
            continue
        for host in parts[1:]:
            d = clean(host)
            if d and d not in ("localhost", "localhost.localdomain"):
                out.add(d)
    return out


def parse_adblock(text: str) -> set:
    """Adblock Plus format: ||domain^ (one per line)."""
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("||") and line.endswith("^"):
            d = clean(line[2:-1])
            if d:
                out.add(d)
    return out


def is_protected(d: str) -> bool:
    return any(d == root or d.endswith("." + root) for root in PROTECTED)


def build() -> list:
    print("fetching sources ...", flush=True)
    raw = {}
    for name, url in SOURCES.items():
        try:
            raw[name] = fetch(url)
            print(f"  {name}: {len(raw[name]):,} bytes", flush=True)
        except Exception as e:  # keep going with the other sources
            print(f"  {name}: FAILED ({e})", flush=True)

    domains = set()
    if "phishing_army" in raw:
        domains |= parse_plain_domains(raw["phishing_army"])
    if "stevenblack" in raw:
        domains |= parse_hosts(raw["stevenblack"])
    if "adaway" in raw:
        domains |= parse_hosts(raw["adaway"])
    if "hagezi_tif" in raw:
        domains |= parse_adblock(raw["hagezi_tif"])

    print(f"merged: {len(domains):,} domains", flush=True)

    before = len(domains)
    domains = {d for d in domains if not is_protected(d)}
    print(f"safety filter: removed {before - len(domains):,}", flush=True)

    domains -= set(WHITELIST)
    domains |= set(TEST_DOMAINS)

    out = sorted(domains)
    print(f"final: {len(out):,} domains", flush=True)
    return out


def write_files(domains: list) -> None:
    n = len(domains)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    header = (
        "! Title: IaDNS Blocklist\n"
        f"! Description: {n:,} blocked domains + trusted whitelist. Blocks ads, trackers, "
        "phishing, malware, scams, cryptojacking. Merged: Phishing Army (community), "
        "StevenBlack hosts (MIT), AdAway (CC-BY 3.0), "
        f"HaGeZi TIF {today} (MIT). Whitelisted: a-ads.com network (privacy-first ads - "
        "no tracking, no PII, operator-approved). Compatible: AdGuard Home, Pi-hole, "
        "Technitium, NextDNS, uBlock Origin.\n"
        "! Homepage: https://iadns.iakovf1.com\n"
        "! Licence: MIT (c) Iakov Fomin. Sources: phishing.army (community licence), "
        "github.com/StevenBlack/hosts (MIT, (c) Steven Black), adaway.org (CC-BY 3.0), "
        "github.com/hagezi/dns-blocklists (MIT, (c) HaGeZi)\n"
        "! Version: 2.5\n"
        f"! Last modified: {today}\n"
        "!\n"
        "! ==== WHITELIST (trusted by IaDNS operator) ====\n"
    )
    for w in WHITELIST:
        header += f"@@||{w}^\n"
    header += "!\n! ==== BLOCK RULES ====\n"

    with open(ROOT / "iadns-blocklist.txt", "w", encoding="utf-8", newline="\n") as f:
        f.write(header)
        f.writelines(f"||{d}^\n" for d in domains)

    with open(ROOT / "iadns-domains.txt", "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(domains) + "\n")

    print(f"wrote iadns-blocklist.txt and iadns-domains.txt ({n:,} domains)", flush=True)


if __name__ == "__main__":
    write_files(build())
