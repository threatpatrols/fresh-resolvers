#!/usr/bin/env python3
"""Collect, validate, and publish fresh public DNSSEC DNS resolver lists.

Fetches candidate resolvers from public-dns.info, establishes an unfiltered
authoritative baseline across trusted resolvers (1.1.1.1, 8.8.8.8, 9.9.9.10)
against frequently disrupted/filtered canary domains (inspired by
vortexau/dnsvalidator), validates each candidate asynchronously with dnspython
(faithful resolution, anti-censorship/blockpage detection, multi-TLD NXDOMAIN
anti-hijack, live DNSSEC AD + SERVFAIL, and latency), and writes clean
comment-free per-country, regional, global, IPv6, summary.json, and README.md
outputs.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import ipaddress
import json
import random
import secrets
import shutil
import statistics
import sys
import tempfile
import time
import urllib.request
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import dns.asyncquery
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype

DEFAULT_SOURCE_URL = "https://public-dns.info/nameservers.csv"
REPO_SLUG = "threatpatrols/fresh-resolvers"
RAW_BASE_URL = f"https://raw.githubusercontent.com/{REPO_SLUG}/main/resolvers"

# Unfiltered reference resolvers used at startup to establish ground-truth A records.
# Note: 9.9.9.10 is Quad9's unfiltered/unsecured endpoint (unlike 9.9.9.9 which filters).
BASELINE_SERVERS: tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "9.9.9.10")

BASELINE_ANCHOR_DOMAIN = "one.one.one.one"
BASELINE_ANCHOR_EXPECTED_IPS = frozenset({"1.1.1.1", "1.0.0.1"})

# Frequently disrupted, filtered, or censored domains across all major DNS
# interference categories (gambling, P2P/torrent, privacy/VPN, press/reference,
# messaging/social, adult/family filters, ad/tracker blockers, and crypto).
# Resolvers we publish MUST NOT perform any filtering, sinkholing, or rewriting.
DEFAULT_CANARY_DOMAINS: tuple[str, ...] = (
    "bet365.com",  # gambling / ISP & court blocks
    "thepiratebay.org",  # P2P / copyright blocks
    "1337x.to",  # P2P / copyright blocks
    "rutracker.org",  # P2P / copyright blocks
    "torproject.org",  # privacy / circumvention
    "mullvad.net",  # VPN / corporate & state filters
    "wikileaks.org",  # whistleblower / geopolitical blocks
    "wikipedia.org",  # reference / state censorship
    "telegram.org",  # messaging / regional blocks
    "signal.org",  # messaging / regional blocks
    "reddit.com",  # social / regional blocks
    "pornhub.com",  # adult / family-filter & parental DNS
    "doubleclick.net",  # ad & tracker blockers (Pi-hole, AdGuard, NextDNS, ControlD)
    "binance.com",  # crypto / financial regulator blocks
)

# Domains known to be non-GeoDNS (returning the same IP set globally).
# Only these domains enforce strict exact-IP matching against the US-east
# runner's baselines; GeoDNS/CDN canaries still enforce NOERROR, global
# routable IPv4 (no 0.0.0.0/RFC1918 sinkholes), and cross-domain blockpage
# collision rejection without falsely penalizing non-US resolvers.
STRICT_EXACT_CANARY_DOMAINS: frozenset[str] = frozenset(
    {
        "bet365.com",
        "wikileaks.org",
        "mullvad.net",
        "rutracker.org",
    }
)
DNSSEC_VALID_DOMAIN = "cloudflare.com"
DNSSEC_BROKEN_DOMAIN = "dnssec-failed.org"

# ISO 3166-1 alpha-2 country names for common countries (falls back to CC).
COUNTRY_NAMES: dict[str, str] = {
    "AE": "United Arab Emirates",
    "AR": "Argentina",
    "AT": "Austria",
    "AU": "Australia",
    "BE": "Belgium",
    "BG": "Bulgaria",
    "BH": "Bahrain",
    "BR": "Brazil",
    "CA": "Canada",
    "CH": "Switzerland",
    "CL": "Chile",
    "CN": "China",
    "CO": "Colombia",
    "CZ": "Czechia",
    "DE": "Germany",
    "DK": "Denmark",
    "EE": "Estonia",
    "ES": "Spain",
    "FI": "Finland",
    "FR": "France",
    "GB": "United Kingdom",
    "GR": "Greece",
    "HK": "Hong Kong",
    "HR": "Croatia",
    "HU": "Hungary",
    "ID": "Indonesia",
    "IE": "Ireland",
    "IL": "Israel",
    "IN": "India",
    "IS": "Iceland",
    "IT": "Italy",
    "JP": "Japan",
    "KR": "South Korea",
    "LT": "Lithuania",
    "LU": "Luxembourg",
    "LV": "Latvia",
    "MX": "Mexico",
    "MY": "Malaysia",
    "NL": "Netherlands",
    "NO": "Norway",
    "NZ": "New Zealand",
    "PH": "Philippines",
    "PL": "Poland",
    "PT": "Portugal",
    "RO": "Romania",
    "RU": "Russia",
    "SA": "Saudi Arabia",
    "SE": "Sweden",
    "SG": "Singapore",
    "SI": "Slovenia",
    "SK": "Slovakia",
    "TH": "Thailand",
    "TR": "Turkey",
    "TW": "Taiwan",
    "UA": "Ukraine",
    "US": "United States",
    "VN": "Vietnam",
    "ZA": "South Africa",
}

REGIONS: dict[str, frozenset[str]] = {
    "APAC": frozenset(
        {"AU", "CN", "HK", "ID", "IN", "JP", "KR", "MY", "NZ", "PH", "SG", "TH", "TW", "VN"}
    ),
    "EU": frozenset(
        {
            "AT",
            "BE",
            "BG",
            "CH",
            "CZ",
            "DE",
            "DK",
            "EE",
            "ES",
            "FI",
            "FR",
            "GB",
            "GR",
            "HR",
            "HU",
            "IE",
            "IS",
            "IT",
            "LT",
            "LU",
            "LV",
            "NL",
            "NO",
            "PL",
            "PT",
            "RO",
            "SE",
            "SI",
            "SK",
            "UA",
        }
    ),
    "NA": frozenset({"CA", "MX", "US"}),
    "SA": frozenset({"AR", "BR", "CL", "CO", "PE", "UY"}),
    "MEA": frozenset({"AE", "BH", "EG", "IL", "KE", "NG", "QA", "SA", "TR", "ZA"}),
}


@dataclass(frozen=True)
class Candidate:
    ip: str
    country: str
    ip_version: int
    reliability: float


@dataclass(frozen=True)
class CanaryBaseline:
    domain: str
    expected_ips: frozenset[str]
    strict_exact_match: (
        bool  # True when all unfiltered baselines returned identical IPs (non-GeoDNS)
    )


@dataclass(frozen=True)
class ValidatedResolver:
    ip: str
    country: str
    ip_version: int
    latency_ms: float


def normalize_country_code(code: str) -> str:
    """Normalize ISO 3166-1 alpha-2 country code (mapping UK -> GB)."""
    cc = code.strip().upper()
    if cc == "UK":
        return "GB"
    return cc


def region_for_country(cc: str) -> str:
    for region, members in REGIONS.items():
        if cc in members:
            return region
    return "OTHER"


def generate_hlid(now: datetime | None = None) -> str:
    """Generate a UTC human-readable lexicographically sortable UUID-like ID."""
    dt = now or datetime.now(UTC)
    ten_thousandths = dt.microsecond // 100
    nonce = secrets.token_hex(6)
    return f"{dt:%Y%m%d}-{dt:%H%M}-00{dt:%S}-{ten_thousandths:04d}-{nonce}"


def fetch_csv_text(source_url: str, timeout: float = 30.0) -> str:
    req = urllib.request.Request(
        source_url,
        headers={
            "User-Agent": f"threatpatrols-fresh-resolvers/1.0 (+https://github.com/{REPO_SLUG})"
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - HTTPS default URL
        raw = resp.read()
    return raw.decode("utf-8", errors="replace")


def parse_candidates(
    csv_text: str,
    *,
    min_reliability: float = 0.95,
    require_csv_dnssec: bool = True,
    allowed_countries: set[str] | None = None,
    max_candidates_per_country: int = 256,
    rng: random.Random | None = None,
) -> list[Candidate]:
    """Parse public-dns.info CSV into deduplicated, capped per-country candidates."""
    reader = csv.DictReader(io.StringIO(csv_text))
    by_country_v4: dict[str, list[Candidate]] = defaultdict(list)
    by_country_v6: dict[str, list[Candidate]] = defaultdict(list)
    seen_ips: set[str] = set()

    for row in reader:
        ip_raw = (row.get("ip_address") or row.get("ip") or "").strip()
        if not ip_raw or ip_raw in seen_ips:
            continue

        try:
            ip_obj = ipaddress.ip_address(ip_raw)
        except ValueError:
            continue
        if not ip_obj.is_global:
            continue

        cc = normalize_country_code(row.get("country_code") or "")
        if len(cc) != 2 or not cc.isalpha():
            continue
        if allowed_countries is not None and cc not in allowed_countries:
            continue

        if require_csv_dnssec:
            dnssec_val = (row.get("dnssec") or "").strip().lower()
            if dnssec_val not in {"true", "1", "yes"}:
                continue

        rel_raw = (row.get("reliability") or "").strip()
        try:
            reliability = float(rel_raw)
        except ValueError:
            continue
        if reliability < min_reliability:
            continue

        normalized_ip = str(ip_obj)
        seen_ips.add(normalized_ip)
        cand = Candidate(
            ip=normalized_ip,
            country=cc,
            ip_version=ip_obj.version,
            reliability=reliability,
        )
        if ip_obj.version == 4:
            by_country_v4[cc].append(cand)
        else:
            by_country_v6[cc].append(cand)

    shuffler = rng or random.Random()
    selected: list[Candidate] = []
    for bucket in (by_country_v4, by_country_v6):
        for cc in sorted(bucket):
            items = bucket[cc]
            # Prefer highest reliability first, then randomize within ties so large
            # countries (e.g. US) are trimmed fairly without bias.
            shuffler.shuffle(items)
            items.sort(key=lambda c: c.reliability, reverse=True)
            selected.extend(items[:max_candidates_per_country])

    return selected


async def _udp_query(
    ip: str,
    qname: str,
    *,
    rdtype: dns.rdatatype.RdataType = dns.rdatatype.A,
    dnssec: bool = False,
    timeout: float = 2.0,
) -> tuple[dns.message.Message, float]:
    query = dns.message.make_query(qname, rdtype, want_dnssec=dnssec)
    t0 = time.perf_counter()
    resp = await dns.asyncquery.udp(query, ip, timeout=timeout)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return resp, elapsed_ms


def _extract_a_records(resp: dns.message.Message) -> set[str]:
    ips: set[str] = set()
    for rrset in resp.answer:
        if rrset.rdtype == dns.rdatatype.A:
            for item in rrset:
                ips.add(item.to_text())
    return ips


def _all_global_ipv4(ips: set[str]) -> bool:
    """Return True iff ips is non-empty and every IP is a globally routable IPv4 address."""
    if not ips:
        return False
    for raw in ips:
        try:
            addr = ipaddress.IPv4Address(raw)
        except ValueError:
            return False
        if not addr.is_global:
            return False
    return True


async def build_canary_baselines(
    domains: tuple[str, ...] = DEFAULT_CANARY_DOMAINS,
    *,
    baseline_servers: tuple[str, ...] = BASELINE_SERVERS,
    strict_domains: frozenset[str] = STRICT_EXACT_CANARY_DOMAINS,
    timeout: float = 3.0,
    query_fn: Any = _udp_query,
) -> list[CanaryBaseline]:
    """Query unfiltered reference resolvers to establish ground-truth canary answers.

    A domain enters strict exact-match mode only when it is in strict_domains
    (known non-GeoDNS) AND all responding baseline servers return the identical
    global IPv4 set. GeoDNS/CDN domains enter global-IP and cross-domain
    blockpage-collision mode so faithful non-US resolvers are not rejected for
    returning their regional CDN IP. Domains unreachable on at least 2 baselines
    are skipped so an upstream outage cannot break the run.
    """

    async def _probe_domain(domain: str) -> CanaryBaseline | None:
        async def _probe_server(server: str) -> frozenset[str] | None:
            try:
                resp, _ = await query_fn(
                    server, domain, rdtype=dns.rdatatype.A, dnssec=False, timeout=timeout
                )
            except Exception:
                return None
            if resp.rcode() != dns.rcode.NOERROR:
                return None
            ips = _extract_a_records(resp)
            return frozenset(ips) if _all_global_ipv4(ips) else None

        raw_sets = await asyncio.gather(*(_probe_server(s) for s in baseline_servers))
        observed_sets = [s for s in raw_sets if s is not None]
        if len(observed_sets) < 2:
            return None

        union_ips = frozenset().union(*observed_sets)
        strict_exact = (domain in strict_domains) and (len(set(observed_sets)) == 1)
        return CanaryBaseline(
            domain=domain,
            expected_ips=union_ips,
            strict_exact_match=strict_exact,
        )

    results = await asyncio.gather(*(_probe_domain(d) for d in domains))
    return [b for b in results if b is not None]


async def validate_resolver(
    candidate: Candidate,
    *,
    canaries: list[CanaryBaseline] | None = None,
    timeout: float = 2.0,
    max_latency_ms: float = 500.0,
    query_fn: Any = _udp_query,
) -> ValidatedResolver | None:
    """Validate faithfulness, anti-censorship, anti-hijack, DNSSEC, and latency."""
    active_canaries = canaries or []
    try:
        # 1. Baseline anchor resolution + latency check
        resp_base, rtt_base = await query_fn(
            candidate.ip,
            BASELINE_ANCHOR_DOMAIN,
            rdtype=dns.rdatatype.A,
            dnssec=False,
            timeout=timeout,
        )
        if resp_base.rcode() != dns.rcode.NOERROR:
            return None
        if not (_extract_a_records(resp_base) & BASELINE_ANCHOR_EXPECTED_IPS):
            return None
        if rtt_base > max_latency_ms:
            return None

        # 2. Multi-TLD NXDOMAIN anti-hijack checks (.invalid + real .com/.org TLDs)
        # Catches ISPs that respect RFC 2606 (.invalid) but hijack real TLDs.
        nonce = secrets.token_hex(8)
        for bogus_domain in (f"nxcheck-{nonce}.invalid", f"nxcheck-{nonce}.com"):
            resp_nx, _ = await query_fn(
                candidate.ip, bogus_domain, rdtype=dns.rdatatype.A, dnssec=False, timeout=timeout
            )
            if resp_nx.rcode() != dns.rcode.NXDOMAIN or _extract_a_records(resp_nx):
                return None

        # 3. Strict anti-interference / faithful-resolution canary checks (concurrent)
        # Verifies frequently disrupted/filtered domains resolve faithfully without
        # NXDOMAIN/REFUSED blocking, 0.0.0.0/RFC1918 sinkholes, or ISP blockpages.
        canary_answers: list[tuple[CanaryBaseline, set[str]]] = []
        if active_canaries:
            canary_responses = await asyncio.gather(
                *(
                    query_fn(
                        candidate.ip,
                        canary.domain,
                        rdtype=dns.rdatatype.A,
                        dnssec=False,
                        timeout=timeout,
                    )
                    for canary in active_canaries
                )
            )
            for canary, (resp_c, _) in zip(active_canaries, canary_responses, strict=True):
                if resp_c.rcode() != dns.rcode.NOERROR:
                    return None
                ips = _extract_a_records(resp_c)
                if not _all_global_ipv4(ips):
                    return None
                if canary.strict_exact_match and not ips.issubset(canary.expected_ips):
                    return None
                canary_answers.append((canary, ips))

        # Cross-domain blockpage collision guard: if two unrelated canary domains
        # whose baselines are disjoint return an identical IP from this resolver,
        # it is serving a shared ISP blockpage/redirect IP.
        for i, (c1, ips1) in enumerate(canary_answers):
            for c2, ips2 in canary_answers[i + 1 :]:
                if c1.expected_ips.isdisjoint(c2.expected_ips) and not ips1.isdisjoint(ips2):
                    return None

        # 4. Positive DNSSEC validation (signed domain must return AD=1)
        resp_valid, rtt_valid = await query_fn(
            candidate.ip, DNSSEC_VALID_DOMAIN, rdtype=dns.rdatatype.A, dnssec=True, timeout=timeout
        )
        if resp_valid.rcode() != dns.rcode.NOERROR:
            return None
        if not bool(resp_valid.flags & dns.flags.AD):
            return None

        # 5. Negative DNSSEC validation (broken DNSSEC domain must return SERVFAIL)
        resp_broken, _ = await query_fn(
            candidate.ip, DNSSEC_BROKEN_DOMAIN, rdtype=dns.rdatatype.A, dnssec=True, timeout=timeout
        )
        if resp_broken.rcode() != dns.rcode.SERVFAIL:
            return None

        latency_ms = round((rtt_base + rtt_valid) / 2.0, 1)
        if latency_ms > max_latency_ms:
            return None

        return ValidatedResolver(
            ip=candidate.ip,
            country=candidate.country,
            ip_version=candidate.ip_version,
            latency_ms=latency_ms,
        )
    except Exception:
        return None


async def validate_all(
    candidates: list[Candidate],
    *,
    canaries: list[CanaryBaseline] | None = None,
    concurrency: int = 128,
    timeout: float = 2.0,
    max_latency_ms: float = 500.0,
    query_fn: Any = _udp_query,
) -> list[ValidatedResolver]:
    sem = asyncio.Semaphore(concurrency)

    async def _bounded(cand: Candidate) -> ValidatedResolver | None:
        async with sem:
            return await validate_resolver(
                cand,
                canaries=canaries,
                timeout=timeout,
                max_latency_ms=max_latency_ms,
                query_fn=query_fn,
            )

    results = await asyncio.gather(*(_bounded(c) for c in candidates))
    return [r for r in results if r is not None]


def sort_ips(ips: list[str]) -> list[str]:
    return sorted(set(ips), key=lambda s: ipaddress.ip_address(s))


def build_summary_and_outputs(
    validated: list[ValidatedResolver],
    *,
    source_url: str,
    canaries: list[CanaryBaseline] | None = None,
    max_per_country: int,
    min_per_country: int,
    min_reliability: float,
    max_latency_ms: float,
    now: datetime | None = None,
) -> tuple[dict[str, list[str]], dict[str, Any]]:
    """Group validated resolvers into file payloads and summary metadata."""
    dt = now or datetime.now(UTC)
    timestamp = dt.replace(microsecond=0).isoformat()
    hlid = generate_hlid(dt)

    v4_by_country: dict[str, list[ValidatedResolver]] = defaultdict(list)
    v6_all: list[ValidatedResolver] = []

    for r in validated:
        if r.ip_version == 4:
            v4_by_country[r.country].append(r)
        else:
            v6_all.append(r)

    files: dict[str, list[str]] = {}
    countries_meta: dict[str, dict[str, Any]] = {}
    region_ips: dict[str, list[str]] = defaultdict(list)
    all_v4_ips: list[str] = []

    for cc in sorted(v4_by_country):
        # Keep lowest-latency resolvers up to max_per_country, then sort numerically by IP.
        ranked = sorted(v4_by_country[cc], key=lambda r: (r.latency_ms, r.ip))[:max_per_country]
        if len(ranked) < min_per_country:
            continue

        ips = sort_ips([r.ip for r in ranked])
        filename = f"resolvers-{cc}.txt"
        files[filename] = ips
        all_v4_ips.extend(ips)

        region = region_for_country(cc)
        if region in REGIONS:
            region_ips[region].extend(ips)

        countries_meta[cc] = {
            "name": COUNTRY_NAMES.get(cc, cc),
            "region": region,
            "count": len(ips),
            "median_latency_ms": round(statistics.median(r.latency_ms for r in ranked), 1),
            "file": filename,
        }

    all_v4_sorted = sort_ips(all_v4_ips)
    if all_v4_sorted:
        files["resolvers-ALL.txt"] = all_v4_sorted

    regions_meta: dict[str, dict[str, Any]] = {}
    for region in sorted(REGIONS):
        rips = sort_ips(region_ips.get(region, []))
        if rips:
            rfile = f"resolvers-{region}.txt"
            files[rfile] = rips
            regions_meta[region] = {"count": len(rips), "file": rfile}

    v6_sorted = sort_ips([r.ip for r in v6_all])
    if v6_sorted:
        files["resolvers-v6.txt"] = v6_sorted

    summary: dict[str, Any] = {
        "timestamp": timestamp,
        "hlid": hlid,
        "source_url": source_url,
        "criteria": {
            "min_reliability": min_reliability,
            "max_latency_ms": max_latency_ms,
            "max_per_country": max_per_country,
            "min_per_country": min_per_country,
            "dnssec_verified": True,
            "nxdomain_hijack_checked": True,
            "canary_domains_checked": [c.domain for c in (canaries or [])],
            "strict_exact_canaries": [c.domain for c in (canaries or []) if c.strict_exact_match],
        },
        "totals": {
            "ipv4": len(all_v4_sorted),
            "ipv6": len(v6_sorted),
            "countries": len(countries_meta),
        },
        "regions": regions_meta,
        "countries": countries_meta,
    }
    return files, summary


def render_readme(summary: dict[str, Any]) -> str:
    """Render an up-to-date README.md with direct raw URLs and live counts."""
    ts = summary["timestamp"]
    totals = summary["totals"]
    criteria = summary["criteria"]
    regions = summary["regions"]
    countries = summary["countries"]
    canaries = criteria.get("canary_domains_checked") or []

    lines: list[str] = [
        "# Fresh Resolvers",
        "",
        "Daily validated lists of faithful, unfiltered, DNSSEC-validating public DNS resolvers maintained by **Threat Patrols Pty Ltd**.",
        "",
        f"- **Last updated:** `{ts}`",
        f"- **Total validated resolvers:** **{totals['ipv4']}** IPv4 across **{totals['countries']}** countries"
        + (f" (+ **{totals['ipv6']}** IPv6)" if totals["ipv6"] else ""),
        "- **Format:** Plain newline-separated IPs (no `#` comment lines) — ready for direct use with `massdns`, `puredns`, `dnsx`, `shuffledns`, and `dig`.",
        "",
        "## Quick Start",
        "",
        "```bash",
        "# Download all validated IPv4 resolvers",
        f"curl -fsSL {RAW_BASE_URL}/resolvers-ALL.txt -o resolvers.txt",
        "",
        "# Or grab a single country (e.g. AU, GB, US) or region (EU, APAC, NA)",
        f"curl -fsSL {RAW_BASE_URL}/resolvers-AU.txt -o resolvers-AU.txt",
        f"curl -fsSL {RAW_BASE_URL}/resolvers-EU.txt -o resolvers-EU.txt",
        "",
        "# Machine-readable metadata & latency stats",
        f"curl -fsSL {RAW_BASE_URL}/summary.json",
        "```",
        "",
        "## Aggregate & Regional Lists",
        "",
        "| Bundle | Resolvers | Raw URL |",
        "| --- | ---: | --- |",
        f"| **All IPv4** | {totals['ipv4']} | [`resolvers-ALL.txt`]({RAW_BASE_URL}/resolvers-ALL.txt) |",
    ]

    for region, meta in regions.items():
        lines.append(
            f"| **{region}** | {meta['count']} | [`{meta['file']}`]({RAW_BASE_URL}/{meta['file']}) |"
        )
    if totals["ipv6"]:
        lines.append(
            f"| **All IPv6** | {totals['ipv6']} | [`resolvers-v6.txt`]({RAW_BASE_URL}/resolvers-v6.txt) |"
        )

    lines.extend(
        [
            "",
            "## Per-Country Lists",
            "",
            "| Country | Code | Region | Resolvers | Median RTT | Raw URL |",
            "| --- | :---: | :---: | ---: | ---: | --- |",
        ]
    )

    for cc, meta in countries.items():
        lines.append(
            f"| {meta['name']} | `{cc}` | {meta['region']} | {meta['count']} "
            f"| {meta['median_latency_ms']} ms | [`{meta['file']}`]({RAW_BASE_URL}/{meta['file']}) |"
        )

    canary_note = ", ".join(f"`{d}`" for d in canaries) if canaries else "none"
    lines.extend(
        [
            "",
            "## Validation Criteria",
            "",
            f"Candidate resolvers are sourced from [public-dns.info](https://public-dns.info) (reliability >= `{criteria['min_reliability']}`) and strictly live-validated every day:",
            "",
            f"1. **Baseline accuracy & latency:** Resolves `{BASELINE_ANCHOR_DOMAIN}` accurately within `{criteria['max_latency_ms']} ms`.",
            "2. **Multi-TLD anti-hijack:** Returns genuine `NXDOMAIN` (no ISP wildcard/search-page redirects) for random nonexistent `.invalid` and `.com` queries.",
            f"3. **Anti-interference / faithful resolution:** Verifies frequently disrupted/filtered canary domains ({canary_note}) against unfiltered reference baselines (`1.1.1.1`, `8.8.8.8`, `9.9.9.10`) — rejecting resolvers that censor (`NXDOMAIN`/`REFUSED`/`SERVFAIL`), sinkhole (`0.0.0.0`/private IPs), return mismatched IPs on non-GeoDNS targets, or serve shared ISP blockpage IPs.",
            f"4. **Live DNSSEC validation:** Returns `AD=1` for signed `{DNSSEC_VALID_DOMAIN}` **and** `SERVFAIL` for intentionally broken `{DNSSEC_BROKEN_DOMAIN}`.",
            f"5. **Quality capping:** Keeps the fastest `{criteria['max_per_country']}` validated resolvers per country, sorted numerically by IP.",
            "",
            "## Branch Layout & Git History",
            "",
            "- **`main`** publishes only the daily resolver lists (`resolvers/`), this generated `README.md`, and the scheduled trigger workflow with a flattened git history to keep clones small.",
            "- **`runner`** holds the collector source code, tests, and full commit history.",
            "",
            "### Attribution",
            "",
            "Originally inspired by [BonJarber/fresh-resolvers](https://github.com/BonJarber/fresh-resolvers) and [vortexau/dnsvalidator](https://github.com/vortexau/dnsvalidator). Maintained by **Threat Patrols Pty Ltd** (`contact@threatpatrols.com`).",
            "",
        ]
    )
    return "\n".join(lines)


def write_outputs_atomically(
    output_dir: Path,
    files: dict[str, list[str]],
    summary: dict[str, Any],
    readme_path: Path | None = None,
) -> None:
    """Stage all outputs in a temp dir before replacing output_dir cleanly."""
    with tempfile.TemporaryDirectory(prefix="fresh-resolvers-") as tmp:
        stage = Path(tmp) / "resolvers"
        stage.mkdir(parents=True, exist_ok=True)
        for filename, ips in files.items():
            (stage / filename).write_text("\n".join(ips) + "\n", encoding="utf-8")
        (stage / "summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )

        if output_dir.exists():
            shutil.rmtree(output_dir)
        shutil.copytree(stage, output_dir)

    if readme_path is not None:
        readme_path.write_text(render_readme(summary), encoding="utf-8")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path("resolvers"))
    parser.add_argument("--readme", type=Path, default=None)
    parser.add_argument("--source-url", default=DEFAULT_SOURCE_URL)
    parser.add_argument("--source-file", type=Path, default=None)
    parser.add_argument("--min-reliability", type=float, default=0.95)
    parser.add_argument("--max-candidates-per-country", type=int, default=256)
    parser.add_argument("--max-per-country", type=int, default=100)
    parser.add_argument("--min-per-country", type=int, default=3)
    parser.add_argument("--min-total", type=int, default=50)
    parser.add_argument("--max-latency-ms", type=float, default=1000.0)
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--concurrency", type=int, default=128)
    parser.add_argument("--countries", nargs="+", default=None)
    parser.add_argument("--canary-domains", nargs="+", default=list(DEFAULT_CANARY_DOMAINS))
    parser.add_argument("--min-canaries", type=int, default=10)
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


async def _run_pipeline(
    candidates: list[Candidate],
    *,
    canary_domains: tuple[str, ...],
    min_canaries: int,
    concurrency: int,
    timeout: float,
    max_latency_ms: float,
) -> tuple[list[CanaryBaseline], list[ValidatedResolver]]:
    canaries = await build_canary_baselines(canary_domains, timeout=max(timeout, 3.0))
    if len(canaries) < min_canaries:
        raise RuntimeError(
            f"Only {len(canaries)} canary baseline(s) established (minimum required: {min_canaries}). "
            "Refusing to run without faithful-resolution baseline."
        )
    strict_count = sum(1 for c in canaries if c.strict_exact_match)
    print(
        f"Established {len(canaries)} canary baselines ({strict_count} strict exact-IP): "
        + ", ".join(c.domain for c in canaries),
        file=sys.stderr,
    )
    validated = await validate_all(
        candidates,
        canaries=canaries,
        concurrency=concurrency,
        timeout=timeout,
        max_latency_ms=max_latency_ms,
    )
    return canaries, validated


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    allowed_countries = (
        {normalize_country_code(c) for c in args.countries} if args.countries else None
    )

    if args.source_file is not None:
        csv_text = args.source_file.read_text(encoding="utf-8")
    else:
        print(f"Fetching {args.source_url} ...", file=sys.stderr)
        csv_text = fetch_csv_text(args.source_url)

    candidates = parse_candidates(
        csv_text,
        min_reliability=args.min_reliability,
        allowed_countries=allowed_countries,
        max_candidates_per_country=args.max_candidates_per_country,
    )
    print(f"Selected {len(candidates)} candidate resolvers for live validation.", file=sys.stderr)

    if not candidates:
        canaries: list[CanaryBaseline] = []
        validated: list[ValidatedResolver] = []
    else:
        try:
            canaries, validated = asyncio.run(
                _run_pipeline(
                    candidates,
                    canary_domains=tuple(args.canary_domains),
                    min_canaries=args.min_canaries,
                    concurrency=args.concurrency,
                    timeout=args.timeout,
                    max_latency_ms=args.max_latency_ms,
                )
            )
        except RuntimeError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    files, summary = build_summary_and_outputs(
        validated,
        source_url=args.source_url,
        canaries=canaries,
        max_per_country=args.max_per_country,
        min_per_country=args.min_per_country,
        min_reliability=args.min_reliability,
        max_latency_ms=args.max_latency_ms,
    )

    total_v4 = summary["totals"]["ipv4"]
    total_v6 = summary["totals"]["ipv6"]
    total_countries = summary["totals"]["countries"]
    print(
        f"Validated {total_v4} IPv4 resolvers across {total_countries} countries (+ {total_v6} IPv6).",
        file=sys.stderr,
    )

    if total_v4 < args.min_total:
        print(
            f"ERROR: Only {total_v4} validated IPv4 resolvers (minimum required: {args.min_total}). "
            "Refusing to overwrite published lists.",
            file=sys.stderr,
        )
        return 1

    if args.dry_run:
        print(json.dumps(summary, indent=2))
        return 0

    write_outputs_atomically(args.output_dir, files, summary, readme_path=args.readme)
    print(f"Wrote {len(files)} resolver lists + summary.json to {args.output_dir}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
