# Fresh Resolvers

Daily validated lists of unmodified, unfiltered, DNSSEC-validating public DNS resolvers.

- **Last updated:** `2027-01-02T08:22:08+00:00`
- **Total validated resolvers:** **127** IPv4 across **3** countries
- **Format:** Plain newline-separated IPs (no `#` comment lines) — ready for direct use with `massdns`, `puredns`, `dnsx`, `shuffledns`, and `dig`.

## Quick Start

```bash
# Download all validated IPv4 resolvers
curl -fsSL https://raw.githubusercontent.com/threatpatrols/fresh-resolvers/main/resolvers/resolvers-ALL.txt -o resolvers.txt

# Or grab a single country (e.g. AU, GB, US) or region (EU, APAC, NA)
curl -fsSL https://raw.githubusercontent.com/threatpatrols/fresh-resolvers/main/resolvers/resolvers-AU.txt -o resolvers-AU.txt
curl -fsSL https://raw.githubusercontent.com/threatpatrols/fresh-resolvers/main/resolvers/resolvers-EU.txt -o resolvers-EU.txt

# Machine-readable metadata & latency stats
curl -fsSL https://raw.githubusercontent.com/threatpatrols/fresh-resolvers/main/resolvers/summary.json
```

## Aggregate & Regional Lists

| Bundle | Resolvers | Raw URL |
| --- | ---: | --- |
| **All IPv4** | 127 | [`resolvers-ALL.txt`](https://raw.githubusercontent.com/threatpatrols/fresh-resolvers/main/resolvers/resolvers-ALL.txt) |
| **APAC** | 4 | [`resolvers-APAC.txt`](https://raw.githubusercontent.com/threatpatrols/fresh-resolvers/main/resolvers/resolvers-APAC.txt) |
| **SA** | 23 | [`resolvers-SA.txt`](https://raw.githubusercontent.com/threatpatrols/fresh-resolvers/main/resolvers/resolvers-SA.txt) |

## Per-Country Lists

| Country | Code | Region | Resolvers | Median RTT | Raw URL |
| --- | :---: | :---: | ---: | ---: | --- |
| Argentina | `AR` | SA | 23 | 194.4 ms | [`resolvers-AR.txt`](https://raw.githubusercontent.com/threatpatrols/fresh-resolvers/main/resolvers/resolvers-AR.txt) |
| Australia | `AU` | APAC | 4 | 177.1 ms | [`resolvers-AU.txt`](https://raw.githubusercontent.com/threatpatrols/fresh-resolvers/main/resolvers/resolvers-AU.txt) |
| BD | `BD` | OTHER | 100 | 278.8 ms | [`resolvers-BD.txt`](https://raw.githubusercontent.com/threatpatrols/fresh-resolvers/main/resolvers/resolvers-BD.txt) |

## Validation Criteria

Candidate resolvers are sourced from [public-dns.info](https://public-dns.info) (reliability >= `0.95`) and strictly live-validated every day:

1. **Baseline accuracy & latency:** Resolves `one.one.one.one` accurately within `1000.0 ms`.
2. **Multi-TLD anti-hijack:** Returns genuine `NXDOMAIN` (no ISP wildcard/search-page redirects) for random nonexistent `.invalid` and `.com` queries.
3. **Anti-interference / unmodified resolution:** Verifies frequently disrupted/filtered canary domains (`bet365.com`, `thepiratebay.org`, `1337x.to`, `rutracker.org`, `torproject.org`, `mullvad.net`, `wikileaks.org`, `wikipedia.org`, `telegram.org`, `signal.org`, `reddit.com`, `pornhub.com`, `doubleclick.net`, `binance.com`) against unfiltered reference baselines (`1.1.1.1`, `8.8.8.8`, `9.9.9.10`) — rejecting resolvers that censor (`NXDOMAIN`/`REFUSED`/`SERVFAIL`), sinkhole (`0.0.0.0`/private IPs), return mismatched IPs on non-GeoDNS targets, or serve shared ISP blockpage IPs.
4. **Live DNSSEC validation:** Returns `AD=1` for signed `cloudflare.com` **and** `SERVFAIL` for intentionally broken `dnssec-failed.org`.
5. **Quality capping:** Keeps the fastest `100` validated resolvers per country, sorted numerically by IP.

## Branch Layout & Git History

- **`main`** publishes only the daily resolver lists (`resolvers/`), this generated `README.md`, and the scheduled trigger workflow with a flattened git history to keep clones small.
- **`runner`** holds the collector source code, tests, and full commit history.

### Attribution

Originally inspired by [BonJarber/fresh-resolvers](https://github.com/BonJarber/fresh-resolvers) and [vortexau/dnsvalidator](https://github.com/vortexau/dnsvalidator).
