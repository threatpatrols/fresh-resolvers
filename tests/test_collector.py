from __future__ import annotations

import asyncio
import importlib.util
import json
import random
import sys
from datetime import UTC, datetime
from pathlib import Path

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "bin" / "collect-resolvers.py"
SPEC = importlib.util.spec_from_file_location("collect_resolvers", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
mod = importlib.util.module_from_spec(SPEC)
sys.modules["collect_resolvers"] = mod
SPEC.loader.exec_module(mod)


SAMPLE_CSV = """\
ip_address,name,as_number,as_org,country_code,city,version,error,dnssec,reliability,checked_at,created_at
1.1.1.1,one.one.one.one,13335,"Cloudflare, Inc.",US,,0,,true,1.00,2026-12-30T00:00:00Z,2020-01-01T00:00:00Z
8.8.8.8,dns.google,15169,"Google LLC, Mountain View",US,,0,,true,0.99,2026-12-30T00:00:00Z,2020-01-01T00:00:00Z
192.168.1.1,private,,Private,US,,0,,true,1.00,2026-12-30T00:00:00Z,2020-01-01T00:00:00Z
9.9.9.9,dns.quad9.net,19281,Quad9,GB,,0,,true,0.97,2026-12-30T00:00:00Z,2020-01-01T00:00:00Z
149.112.112.112,dns.quad9.net,19281,Quad9,UK,,0,,true,0.96,2026-12-30T00:00:00Z,2020-01-01T00:00:00Z
203.0.113.5,lowrel,,LowRel,AU,,0,,true,0.50,2026-12-30T00:00:00Z,2020-01-01T00:00:00Z
202.138.73.149,au1,,ISP,AU,,0,,true,0.98,2026-12-30T00:00:00Z,2020-01-01T00:00:00Z
202.138.73.150,nodnssec,,ISP,AU,,0,,false,1.00,2026-12-30T00:00:00Z,2020-01-01T00:00:00Z
2606:4700:4700::1111,v6,,Cloudflare,US,,0,,true,1.00,2026-12-30T00:00:00Z,2020-01-01T00:00:00Z
"""


def _make_response(
    qname: str,
    *,
    rcode: dns.rcode.Rcode = dns.rcode.NOERROR,
    ips: list[str] | None = None,
    ad: bool = False,
) -> dns.message.Message:
    q = dns.message.make_query(qname, dns.rdatatype.A)
    resp = dns.message.make_response(q)
    resp.set_rcode(rcode)
    if ad:
        resp.flags |= dns.flags.AD
    if ips:
        rrset = dns.rrset.from_text(qname, 60, "IN", "A", *ips)
        resp.answer.append(rrset)
    return resp


def test_parse_candidates_handles_quoted_csv_uk_to_gb_and_caps() -> None:
    cands = mod.parse_candidates(
        SAMPLE_CSV,
        min_reliability=0.95,
        max_candidates_per_country=1,
        rng=random.Random(42),
    )
    ips = {c.ip for c in cands}
    assert "192.168.1.1" not in ips
    assert "203.0.113.5" not in ips
    assert "202.138.73.150" not in ips
    assert "202.138.73.149" in ips
    assert "2606:4700:4700::1111" in ips
    gb_cands = [c for c in cands if c.country == "GB"]
    assert len(gb_cands) == 1
    assert gb_cands[0].ip == "9.9.9.9"  # highest reliability (0.97 > 0.96)


def test_build_canary_baselines_distinguishes_exact_vs_geodns() -> None:
    async def fake_baseline_query(ip, qname, *, rdtype=dns.rdatatype.A, dnssec=False, timeout=3.0):
        if qname == "bet365.com":
            return _make_response(qname, ips=["5.226.180.16"]), 10.0
        if qname == "torproject.org":
            # Different CDN IPs per baseline -> GeoDNS mode (strict_exact_match=False)
            cdn_ip = {
                "1.1.1.1": "95.216.163.36",
                "8.8.8.8": "116.202.120.165",
                "9.9.9.10": "204.8.99.144",
            }[ip]
            return _make_response(qname, ips=[cdn_ip]), 10.0
        if qname == "dead.example":
            return _make_response(qname, rcode=dns.rcode.SERVFAIL), 10.0
        raise AssertionError(f"unexpected baseline query: {qname}")

    baselines = asyncio.run(
        mod.build_canary_baselines(
            ("bet365.com", "torproject.org", "dead.example"),
            query_fn=fake_baseline_query,
        )
    )
    by_domain = {b.domain: b for b in baselines}
    assert set(by_domain) == {"bet365.com", "torproject.org"}
    assert by_domain["bet365.com"].strict_exact_match is True
    assert by_domain["bet365.com"].expected_ips == frozenset({"5.226.180.16"})
    assert by_domain["torproject.org"].strict_exact_match is False


def test_validate_resolver_rejects_censorship_sinkholes_blockpages_and_hijacks() -> None:
    canaries = [
        mod.CanaryBaseline("bet365.com", frozenset({"5.226.180.16"}), strict_exact_match=True),
        mod.CanaryBaseline(
            "torproject.org", frozenset({"95.216.163.36"}), strict_exact_match=False
        ),
        mod.CanaryBaseline("wikileaks.org", frozenset({"195.35.109.53"}), strict_exact_match=False),
    ]
    candidates = [
        mod.Candidate("1.1.1.1", "US", 4, 1.0),  # good
        mod.Candidate("2.2.2.2", "US", 4, 1.0),  # hijacks .com NXDOMAIN
        mod.Candidate("3.3.3.3", "US", 4, 1.0),  # fails broken DNSSEC
        mod.Candidate("4.4.4.4", "US", 4, 1.0),  # slow (> 500ms)
        mod.Candidate("5.5.5.5", "US", 4, 1.0),  # censors bet365.com with NXDOMAIN
        mod.Candidate("6.6.6.6", "US", 4, 1.0),  # sinkholes bet365.com to 0.0.0.0
        mod.Candidate("7.7.7.7", "US", 4, 1.0),  # poisons exact-match bet365.com to wrong public IP
        mod.Candidate(
            "8.8.8.8", "US", 4, 1.0
        ),  # serves shared ISP public blockpage IP across GeoDNS canaries
    ]

    async def fake_query(ip, qname, *, rdtype=dns.rdatatype.A, dnssec=False, timeout=2.0):
        if ip == "4.4.4.4":
            return _make_response(qname, ips=["1.1.1.1"]), 900.0
        if qname == mod.BASELINE_ANCHOR_DOMAIN:
            return _make_response(qname, ips=["1.1.1.1"]), 20.0
        if qname.startswith("nxcheck-"):
            if ip == "2.2.2.2" and qname.endswith(".com"):
                return _make_response(qname, rcode=dns.rcode.NOERROR, ips=["5.6.7.8"]), 20.0
            return _make_response(qname, rcode=dns.rcode.NXDOMAIN), 20.0
        if qname == "bet365.com":
            if ip == "5.5.5.5":
                return _make_response(qname, rcode=dns.rcode.NXDOMAIN), 20.0
            if ip == "6.6.6.6":
                return _make_response(qname, ips=["0.0.0.0"]), 20.0
            if ip == "7.7.7.7":
                return _make_response(qname, ips=["198.51.100.99"]), 20.0
            return _make_response(qname, ips=["5.226.180.16"]), 20.0
        if qname in {"torproject.org", "wikileaks.org"}:
            if ip == "8.8.8.8":
                # Shared public ISP blockpage IP for both unrelated domains
                return _make_response(qname, ips=["203.0.113.42"]), 20.0
            if qname == "torproject.org":
                return _make_response(qname, ips=["116.202.120.165"]), 20.0
            return _make_response(qname, ips=["195.35.109.53"]), 20.0
        if qname == mod.DNSSEC_VALID_DOMAIN:
            return _make_response(qname, ips=["104.16.132.229"], ad=True), 30.0
        if qname == mod.DNSSEC_BROKEN_DOMAIN:
            if ip == "3.3.3.3":
                return _make_response(qname, rcode=dns.rcode.NOERROR, ips=["9.9.9.9"]), 20.0
            return _make_response(qname, rcode=dns.rcode.SERVFAIL), 20.0
        raise AssertionError(f"unexpected query: {qname}")

    results = asyncio.run(
        mod.validate_all(
            candidates,
            canaries=canaries,
            max_latency_ms=500.0,
            query_fn=fake_query,
        )
    )
    assert [r.ip for r in results] == ["1.1.1.1"]
    assert results[0].latency_ms == 25.0


def test_outputs_ip_sorting_regions_and_readme(tmp_path: Path) -> None:
    validated = [
        mod.ValidatedResolver("1.10.0.1", "AU", 4, 40.0),
        mod.ValidatedResolver("1.2.0.1", "AU", 4, 15.0),
        mod.ValidatedResolver("9.9.9.9", "GB", 4, 22.0),
        mod.ValidatedResolver("8.8.8.8", "GB", 4, 18.0),
        mod.ValidatedResolver("2606:4700:4700::1111", "US", 6, 12.0),
    ]
    canaries = [
        mod.CanaryBaseline("bet365.com", frozenset({"5.226.180.16"}), strict_exact_match=True),
    ]
    fixed_now = datetime(2026, 12, 31, 1, 35, 0, tzinfo=UTC)
    files, summary = mod.build_summary_and_outputs(
        validated,
        source_url=mod.DEFAULT_SOURCE_URL,
        canaries=canaries,
        max_per_country=100,
        min_per_country=2,
        min_reliability=0.95,
        max_latency_ms=500.0,
        now=fixed_now,
    )
    assert files["resolvers-AU.txt"] == ["1.2.0.1", "1.10.0.1"]
    assert files["resolvers-GB.txt"] == ["8.8.8.8", "9.9.9.9"]
    assert files["resolvers-APAC.txt"] == ["1.2.0.1", "1.10.0.1"]
    assert files["resolvers-EU.txt"] == ["8.8.8.8", "9.9.9.9"]
    assert files["resolvers-ALL.txt"] == ["1.2.0.1", "1.10.0.1", "8.8.8.8", "9.9.9.9"]
    assert files["resolvers-v6.txt"] == ["2606:4700:4700::1111"]

    out_dir = tmp_path / "resolvers"
    readme = tmp_path / "README.md"
    mod.write_outputs_atomically(out_dir, files, summary, readme_path=readme)

    au_lines = (out_dir / "resolvers-AU.txt").read_text(encoding="utf-8").splitlines()
    assert au_lines == ["1.2.0.1", "1.10.0.1"]

    loaded_summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert loaded_summary["totals"] == {"ipv4": 4, "ipv6": 1, "countries": 2}
    assert loaded_summary["countries"]["GB"]["name"] == "United Kingdom"
    assert loaded_summary["criteria"]["canary_domains_checked"] == ["bet365.com"]

    readme_text = readme.read_text(encoding="utf-8")
    assert "United Kingdom" in readme_text
    assert "bet365.com" in readme_text
    assert "resolvers-ALL.txt" in readme_text


def test_min_total_guard_refuses_overwrite(tmp_path: Path) -> None:
    out_dir = tmp_path / "resolvers"
    out_dir.mkdir()
    sentinel = out_dir / "resolvers-AU.txt"
    sentinel.write_text("1.1.1.1\n", encoding="utf-8")

    empty_csv = tmp_path / "empty.csv"
    empty_csv.write_text("ip_address,country_code,dnssec,reliability\n", encoding="utf-8")

    rc = mod.main(
        [
            "--source-file",
            str(empty_csv),
            "--output-dir",
            str(out_dir),
            "--min-total",
            "10",
        ]
    )
    assert rc == 1
    assert sentinel.read_text(encoding="utf-8") == "1.1.1.1\n"
