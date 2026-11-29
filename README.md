# IaDNS Blocklist

A lean, carefully curated blocklist for **ads, trackers, popup networks and malware** — built for the [IaDNS](https://iadns.iakovf1.com) public resolver, usable by anyone.

Curated by hand: every domain is verified before it goes in, so real websites never break. No aggressive categories (no TLD blocks, no social/gambling filters) — only proven ad, tracker and malware domains.

## Subscribe

**AdGuard Home / AdGuard / uBlock Origin / Technitium (Adblock Plus format):**

```
https://raw.githubusercontent.com/iakovf1/iadns-blocklist/main/iadns-blocklist.txt
```

**Pi-hole / NextDNS (plain domains format):**

```
https://raw.githubusercontent.com/iakovf1/iadns-blocklist/main/iadns-domains.txt
```

## Usage

| Software | Path |
|---|---|
| Technitium DNS | Settings → Blocking → Block List URLs |
| AdGuard Home | Filters → DNS blocklists |
| Pi-hole | Adlists → add the plain-domains URL |
| uBlock Origin | Filter lists → Import → the ABP URL |

## Verification

Tested with Blockmeter — control group must stay 8/8 (nothing broken).

## License

MIT — use it, fork it, ship it. No attribution required.
