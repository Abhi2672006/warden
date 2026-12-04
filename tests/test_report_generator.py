"""
test_report_generator.py
==========================
Unit tests for report_generator.py, covering Objective 3:
"Prioritised Human-Readable Remediation Report" -- specifically that
findings are coloured by severity and ranked so the highest-risk items
come first.

Run:
    pytest tests/test_report_generator.py -v
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from report_generator import (
    sev_badge,
    kev_badge,
    possible_badge,
    confirmed_badge,
    build_findings_table,
    build_summary,
    SEV_COLOR,
)


def _finding(port, severity, cvss=0.0, kev_count=0, incidents=None):
    return {
        "port": port, "product": f"service-{port}", "version": "1.0",
        "severity": severity,
        "known_exploited_count": kev_count,
        "cves": [{"id": f"CVE-{port}", "cvss": cvss}] if cvss else [],
        "incidents": incidents or [],
    }


# ═══════════════════════════════════════════════════════════════
# Colour-coding
# ═══════════════════════════════════════════════════════════════

def test_each_severity_has_a_distinct_colour():
    colors = set(SEV_COLOR.values())
    assert len(colors) == len(SEV_COLOR), "two severities share the same colour"


def test_sev_badge_embeds_the_correct_colour():
    html = sev_badge("CRITICAL")
    assert SEV_COLOR["CRITICAL"] in html
    assert "CRITICAL" in html


def test_sev_badge_unknown_severity_does_not_crash():
    # Defensive: an unexpected severity string must still render something
    html = sev_badge("SOMETHING_NEW")
    assert "SOMETHING_NEW" in html


def test_kev_badge_and_possible_confirmed_badges_are_distinct_html():
    badges = [kev_badge(), possible_badge(), confirmed_badge()]
    assert len(set(badges)) == 3


# ═══════════════════════════════════════════════════════════════
# Ranking by effective severity + exploitability (O3's core requirement)
# ═══════════════════════════════════════════════════════════════

def _ports_in_rendered_order(findings):
    """
    Extract the order ports appear in the rendered table HTML, by
    scanning for the '<b>{port}</b>' cells build_findings_table emits.
    This verifies the actual rendered output order, not just an
    internal sort step that might not reach the HTML.
    """
    html = build_findings_table(findings)
    import re
    return re.findall(r"<b>(\d+)</b>", html)


def test_critical_findings_rank_above_high_and_info():
    findings = [
        _finding("1", "INFO"),
        _finding("2", "CRITICAL", cvss=9.8),
        _finding("3", "HIGH", cvss=7.0),
    ]
    order = _ports_in_rendered_order(findings)
    assert order == ["2", "3", "1"]


def test_kev_actively_exploited_outranks_same_severity_without_kev():
    # Two CRITICAL findings, same severity tier -- the one that's
    # actively exploited in the wild (KEV) must be ranked first.
    findings = [
        _finding("10", "CRITICAL", cvss=9.0, kev_count=0),
        _finding("20", "CRITICAL", cvss=9.0, kev_count=1),
    ]
    order = _ports_in_rendered_order(findings)
    assert order == ["20", "10"]


def test_higher_cvss_outranks_lower_within_same_severity_and_kev():
    findings = [
        _finding("30", "HIGH", cvss=7.1, kev_count=0),
        _finding("40", "HIGH", cvss=8.9, kev_count=0),
    ]
    order = _ports_in_rendered_order(findings)
    assert order == ["40", "30"]


def test_finding_with_no_cves_does_not_crash_ranking():
    # A port with zero CVEs (e.g. INFO severity) must still sort cleanly
    findings = [_finding("50", "INFO", cvss=0.0), _finding("60", "CRITICAL", cvss=9.8)]
    order = _ports_in_rendered_order(findings)
    assert order == ["60", "50"]


def test_priority_numbers_are_sequential_starting_at_one():
    findings = [_finding("1", "HIGH", cvss=7.0), _finding("2", "CRITICAL", cvss=9.0)]
    html = build_findings_table(findings)
    assert ">1<" in html and ">2<" in html


# ═══════════════════════════════════════════════════════════════
# Executive summary totals (the "at a glance" prioritisation view)
# ═══════════════════════════════════════════════════════════════

def test_summary_counts_critical_and_high_separately():
    findings = [
        _finding("1", "CRITICAL", cvss=9.0),
        _finding("2", "CRITICAL", cvss=9.5),
        _finding("3", "HIGH", cvss=7.0),
    ]
    html = build_summary(findings, chains=[], target="10.0.0.1", scan_time="t")
    assert ">2<" in html   # 2 critical
    assert ">1<" in html   # 1 high


def test_summary_sums_kev_count_across_findings():
    findings = [
        _finding("1", "CRITICAL", cvss=9.0, kev_count=2),
        _finding("2", "HIGH", cvss=7.0, kev_count=1),
    ]
    html = build_summary(findings, chains=[], target="10.0.0.1", scan_time="t")
    assert ">3<" in html   # 2 + 1 = 3 total KEV-flagged CVEs
