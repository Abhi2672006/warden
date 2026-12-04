"""
test_enricher.py
==================
Unit tests for enricher.py, covering Objective 1:
"Automated Vulnerability Scanning with Live Threat Intelligence" --
specifically the CVE-retrieval and CISA-KEV-flagging logic.

All NVD/CISA network calls are mocked with unittest.mock -- these tests
never make a real HTTP request, so they run instantly and work in CI
with no internet access and no real API key.

Run:
    pytest tests/test_enricher.py -v
"""

import sys
import os
from unittest.mock import patch, Mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# enricher.py does `from config import NVD_API_KEY` at import time, so a
# config.py (real or dummy) must exist before this import succeeds.
from enricher import (
    clean_version,
    parse_cve_response,
    filter_and_limit,
    cpe_is_too_generic,
    get_cves_by_cpe,
    get_cves_by_keyword,
    load_kev_ids,
    enrich_findings,
)


# ═══════════════════════════════════════════════════════════════
# clean_version()
# ═══════════════════════════════════════════════════════════════

def test_clean_version_strips_distro_suffix():
    assert clean_version("5.0.51a-3ubuntu5") == "5.0.51a"


def test_clean_version_strips_everything_after_space():
    assert clean_version("4.7p1 Debian 8ubuntu1") == "4.7p1"


def test_clean_version_range_is_unknown():
    assert clean_version("3.X - 4.X") == ""


def test_clean_version_already_clean_passes_through():
    assert clean_version("2.3.4") == "2.3.4"
    assert clean_version("1.3.1") == "1.3.1"


def test_clean_version_unknown_and_empty():
    assert clean_version("Unknown") == ""
    assert clean_version("") == ""
    assert clean_version(None) == ""


def test_clean_version_too_short_is_discarded():
    assert clean_version("v1") == ""
    assert clean_version("1") == ""


# ═══════════════════════════════════════════════════════════════
# parse_cve_response() -- handles all four CVSS metric versions NVD uses
# ═══════════════════════════════════════════════════════════════

def _nvd_response(cve_id, description, metrics):
    return {
        "vulnerabilities": [{
            "cve": {
                "id": cve_id,
                "descriptions": [{"lang": "en", "value": description}],
                "metrics": metrics
            }
        }]
    }


def test_parse_cve_response_cvss_v31():
    data = _nvd_response("CVE-2011-2523", "vsftpd backdoor", {
        "cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]
    })
    result = parse_cve_response(data)
    assert result == [{"id": "CVE-2011-2523", "cvss": 9.8, "description": "vsftpd backdoor"}]


def test_parse_cve_response_cvss_v2_fallback():
    # Older CVEs (pre-2015) often only have a CVSS v2 score
    data = _nvd_response("CVE-2007-2447", "Samba RCE", {
        "cvssMetricV2": [{"cvssData": {"baseScore": 10.0}}]
    })
    result = parse_cve_response(data)
    assert result[0]["cvss"] == 10.0


def test_parse_cve_response_prefers_v40_over_older():
    data = _nvd_response("CVE-2099-0001", "newest metric wins", {
        "cvssMetricV40": [{"cvssData": {"baseScore": 7.0}}],
        "cvssMetricV31": [{"cvssData": {"baseScore": 5.0}}],
    })
    result = parse_cve_response(data)
    assert result[0]["cvss"] == 7.0


def test_parse_cve_response_no_metrics_is_na():
    data = _nvd_response("CVE-1999-9999", "no score available", {})
    result = parse_cve_response(data)
    assert result[0]["cvss"] == "N/A"


def test_parse_cve_response_empty_vulnerabilities_list():
    assert parse_cve_response({"vulnerabilities": []}) == []
    assert parse_cve_response({}) == []


# ═══════════════════════════════════════════════════════════════
# filter_and_limit() -- the noise-reduction step (Samba's 216 CVEs → 15)
# ═══════════════════════════════════════════════════════════════

def test_filter_and_limit_drops_low_cvss():
    cves = [{"id": "A", "cvss": 2.0}, {"id": "B", "cvss": 9.8}]
    result = filter_and_limit(cves, min_score=4.0)
    assert [c["id"] for c in result] == ["B"]


def test_filter_and_limit_sorts_highest_first():
    cves = [{"id": "A", "cvss": 5.0}, {"id": "B", "cvss": 9.8}, {"id": "C", "cvss": 7.0}]
    result = filter_and_limit(cves, min_score=4.0)
    assert [c["id"] for c in result] == ["B", "C", "A"]


def test_filter_and_limit_caps_at_max_results():
    cves = [{"id": str(i), "cvss": 9.0} for i in range(30)]
    result = filter_and_limit(cves, min_score=4.0, max_results=15)
    assert len(result) == 15


def test_filter_and_limit_skips_malformed_cvss():
    cves = [{"id": "A", "cvss": "N/A"}, {"id": "B", "cvss": 9.0}]
    result = filter_and_limit(cves, min_score=4.0)
    assert [c["id"] for c in result] == ["B"]


# ═══════════════════════════════════════════════════════════════
# cpe_is_too_generic() -- avoids the OpenSSH-returns-linux_kernel-CVEs bug
# ═══════════════════════════════════════════════════════════════

def test_generic_linux_kernel_cpe_is_rejected():
    assert cpe_is_too_generic("cpe:/o:linux:linux_kernel", "OpenSSH") is True


def test_specific_product_cpe_is_accepted():
    assert cpe_is_too_generic("cpe:/a:vsftpd:vsftpd:2.3.4", "vsftpd") is False


def test_missing_cpe_is_too_generic():
    assert cpe_is_too_generic("Unknown", "anything") is True
    assert cpe_is_too_generic("", "anything") is True


# ═══════════════════════════════════════════════════════════════
# get_cves_by_cpe() / get_cves_by_keyword() -- mocked HTTP, no real calls
# ═══════════════════════════════════════════════════════════════

@patch("enricher.requests.get")
def test_get_cves_by_cpe_parses_successful_response(mock_get):
    mock_get.return_value = Mock(
        status_code=200,
        json=lambda: _nvd_response("CVE-2011-2523", "d", {
            "cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]
        })
    )
    result = get_cves_by_cpe("cpe:/a:vsftpd:vsftpd:2.3.4")
    assert len(result) == 1
    assert result[0]["id"] == "CVE-2011-2523"


@patch("enricher.requests.get")
def test_get_cves_by_cpe_handles_http_error_gracefully(mock_get):
    mock_get.return_value = Mock(status_code=403)
    result = get_cves_by_cpe("cpe:/a:some:product:1.0")
    assert result == []


@patch("enricher.requests.get")
def test_get_cves_by_cpe_handles_network_exception(mock_get):
    mock_get.side_effect = ConnectionError("network down")
    result = get_cves_by_cpe("cpe:/a:some:product:1.0")
    assert result == []   # must not raise -- a network blip can't crash the scan


@patch("enricher.requests.get")
def test_get_cves_by_keyword_uses_product_name_map(mock_get):
    mock_get.return_value = Mock(status_code=200, json=lambda: {"vulnerabilities": []})
    get_cves_by_keyword("Apache httpd", "2.2.8")
    sent_params = mock_get.call_args.kwargs["params"]
    # "Apache httpd" must be translated via PRODUCT_NAME_MAP, not sent raw
    assert "Apache HTTP Server" in sent_params["keywordSearch"]


@patch("enricher.requests.get")
def test_get_cves_by_keyword_drops_vague_version_from_query(mock_get):
    mock_get.return_value = Mock(status_code=200, json=lambda: {"vulnerabilities": []})
    get_cves_by_keyword("Samba smbd", "3.X - 4.X")
    sent_params = mock_get.call_args.kwargs["params"]
    # the vague range must not pollute the keyword search
    assert "X" not in sent_params["keywordSearch"]


# ═══════════════════════════════════════════════════════════════
# load_kev_ids() -- CISA KEV catalog loader
# ═══════════════════════════════════════════════════════════════

@patch("enricher.requests.get")
def test_load_kev_ids_parses_catalog(mock_get):
    mock_get.return_value = Mock(json=lambda: {
        "vulnerabilities": [{"cveID": "CVE-2011-2523"}, {"cveID": "CVE-2007-2447"}]
    })
    kev_ids = load_kev_ids()
    assert kev_ids == {"CVE-2011-2523", "CVE-2007-2447"}


@patch("enricher.requests.get")
def test_load_kev_ids_fails_safe_to_empty_set(mock_get):
    # If CISA's feed is unreachable, the pipeline must continue with
    # zero KEV flags rather than crash the whole enrichment stage.
    mock_get.side_effect = ConnectionError("CISA unreachable")
    assert load_kev_ids() == set()


# ═══════════════════════════════════════════════════════════════
# enrich_findings() -- ties CVE lookup + KEV flag + sort order together
# ═══════════════════════════════════════════════════════════════

@patch("enricher.time.sleep")   # skip the real 1s NVD rate-limit pause in tests
@patch("enricher.get_cves")
def test_enrich_findings_flags_known_exploited_cves(mock_get_cves, mock_sleep):
    mock_get_cves.return_value = [
        {"id": "CVE-2011-2523", "cvss": 9.8, "description": "d"}
    ]
    findings = [{"port": "21", "product": "vsftpd", "version": "2.3.4", "cpe": "Unknown"}]
    kev_ids = {"CVE-2011-2523"}

    result = enrich_findings(findings, kev_ids)

    assert result[0]["cves"][0]["known_exploited"] is True
    assert result[0]["known_exploited_count"] == 1


@patch("enricher.time.sleep")
@patch("enricher.get_cves")
def test_enrich_findings_sorts_cves_highest_cvss_first(mock_get_cves, mock_sleep):
    mock_get_cves.return_value = [
        {"id": "LOW", "cvss": 4.5, "description": "d"},
        {"id": "HIGH", "cvss": 9.8, "description": "d"},
    ]
    findings = [{"port": "80", "product": "Apache httpd", "version": "2.2.8", "cpe": "Unknown"}]

    result = enrich_findings(findings, set())

    assert result[0]["cves"][0]["id"] == "HIGH"


@patch("enricher.time.sleep")
@patch("enricher.get_cves")
def test_enrich_findings_not_exploited_when_not_in_kev(mock_get_cves, mock_sleep):
    mock_get_cves.return_value = [{"id": "CVE-9999-0001", "cvss": 5.0, "description": "d"}]
    findings = [{"port": "99", "product": "X", "version": "1.0", "cpe": "Unknown"}]

    result = enrich_findings(findings, {"CVE-OTHER-0000"})

    assert result[0]["cves"][0]["known_exploited"] is False
    assert result[0]["known_exploited_count"] == 0
