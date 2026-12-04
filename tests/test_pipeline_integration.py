"""
test_pipeline_integration.py
==============================
Integration test: runs incident_matcher.py -> attack_paths.py ->
report_generator.py as REAL subprocesses (not imported functions) against
a fixed, version-controlled mock scan, inside an isolated temp directory.

This is different from test_attack_paths.py / test_incident_matcher.py,
which test individual functions in isolation. This test instead asks:
"If I run the actual scripts, in order, exactly the way run_all.py does,
does the pipeline produce a valid, non-empty report.html without
crashing?" It catches integration bugs that unit tests miss -- e.g. one
stage writing a JSON key the next stage doesn't expect.

It does NOT test scanner.py or enricher.py, since those need a live
target and network/NVD access respectively -- those stages are only
covered by the manual validation log (see MANUAL_VALIDATION.md).

Run:
    pytest tests/test_pipeline_integration.py -v
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

# The scripts this test runs, in pipeline order
SCRIPTS = ["incident_matcher.py", "attack_paths.py", "report_generator.py"]


def _cve(cve_id, cvss, known_exploited=False):
    return {
        "id": cve_id,
        "cvss": cvss,
        "description": "Mock CVE description for integration testing." * 5,
        "known_exploited": known_exploited,
    }


# A small, fixed mock scan covering: a CONFIRMED chain (vsftpd exact
# version), an UNCONFIRMED chain (Samba with an Nmap version range,
# same shape as the real Metasploitable2 output), a port with no CVEs,
# and a port with no incident/chain relevance at all -- i.e. a
# realistic cross-section of what scan_findings_enriched.json looks like.
MOCK_ENRICHED_FINDINGS = {
    "target": "10.0.0.99",
    "scan_time": "integration-test-fixture",
    "findings": [
        {
            "port": "21", "product": "vsftpd", "version": "2.3.4",
            "state": "open", "cpe": "cpe:/a:vsftpd:vsftpd:2.3.4",
            "cves": [_cve("CVE-2011-2523", 9.8, known_exploited=True)],
            "known_exploited_count": 1,
        },
        {
            "port": "445", "product": "Samba smbd", "version": "3.X - 4.X",
            "state": "open", "cpe": "Unknown",
            "cves": [_cve("CVE-2007-2447", 9.8, known_exploited=True)],
            "known_exploited_count": 1,
        },
        {
            "port": "22", "product": "OpenSSH", "version": "4.7p1 Debian",
            "state": "open", "cpe": "Unknown",
            "cves": [],
            "known_exploited_count": 0,
        },
        {
            "port": "9999", "product": "Totally Unrelated Service",
            "version": "1.0", "state": "open", "cpe": "Unknown",
            "cves": [_cve("CVE-0000-0000", 2.0)],
            "known_exploited_count": 0,
        },
    ],
}


@pytest.fixture
def pipeline_dir():
    """
    Build an isolated temp directory containing copies of the three
    scripts plus incident_dataset.json and the mock scan input, so the
    test never touches or depends on real scan output in the repo.
    """
    tmp = tempfile.mkdtemp(prefix="vapt_integration_")
    try:
        for script in SCRIPTS:
            shutil.copy(os.path.join(PROJECT_ROOT, script), tmp)
        shutil.copy(os.path.join(PROJECT_ROOT, "incident_dataset.json"), tmp)

        with open(os.path.join(tmp, "scan_findings_enriched.json"), "w") as f:
            json.dump(MOCK_ENRICHED_FINDINGS, f)

        yield tmp
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run(script, cwd):
    result = subprocess.run(
        [sys.executable, script],
        cwd=cwd, capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, (
        f"{script} exited with code {result.returncode}\n"
        f"--- stdout ---\n{result.stdout}\n--- stderr ---\n{result.stderr}"
    )
    return result


def test_full_pipeline_runs_without_crashing(pipeline_dir):
    for script in SCRIPTS:
        _run(script, cwd=pipeline_dir)

    assert os.path.exists(os.path.join(pipeline_dir, "master_report.json"))
    assert os.path.exists(os.path.join(pipeline_dir, "final_report.json"))
    assert os.path.exists(os.path.join(pipeline_dir, "report.html"))


def test_master_report_has_expected_shape(pipeline_dir):
    _run("incident_matcher.py", cwd=pipeline_dir)

    with open(os.path.join(pipeline_dir, "master_report.json")) as f:
        master = json.load(f)

    assert master["target"] == "10.0.0.99"
    assert len(master["findings"]) == 4
    for finding in master["findings"]:
        assert "severity" in finding
        assert "incidents" in finding


def test_vsftpd_confirmed_chain_survives_full_pipeline(pipeline_dir):
    for script in ("incident_matcher.py", "attack_paths.py"):
        _run(script, cwd=pipeline_dir)

    with open(os.path.join(pipeline_dir, "final_report.json")) as f:
        final = json.load(f)

    chain_ids = {c["chain_id"]: c for c in final["attack_chains"]}
    assert "CHAIN-002" in chain_ids
    assert chain_ids["CHAIN-002"]["confidence"] == "CONFIRMED"
    # The rendered step text must contain the REAL target/port, not a
    # leftover hardcoded placeholder from the chain definition.
    steps_text = " ".join(chain_ids["CHAIN-002"]["steps"])
    assert "10.0.0.99" in steps_text
    assert "21" in steps_text


def test_samba_range_version_chain_marked_unconfirmed_not_dropped(pipeline_dir):
    for script in ("incident_matcher.py", "attack_paths.py"):
        _run(script, cwd=pipeline_dir)

    with open(os.path.join(pipeline_dir, "final_report.json")) as f:
        final = json.load(f)

    chain_ids = {c["chain_id"]: c for c in final["attack_chains"]}
    # Regression coverage, end-to-end: a real "3.X - 4.X" Nmap range
    # must still produce an (unconfirmed) chain, not silently vanish.
    assert "CHAIN-003" in chain_ids
    assert "UNCONFIRMED" in chain_ids["CHAIN-003"]["confidence"]


def test_report_html_is_non_empty_and_well_formed(pipeline_dir):
    for script in SCRIPTS:
        _run(script, cwd=pipeline_dir)

    report_path = os.path.join(pipeline_dir, "report.html")
    with open(report_path) as f:
        html = f.read()

    assert len(html) > 1000, "report.html looks suspiciously small/empty"
    assert "<html" in html.lower()
    assert "vsftpd" in html
    # confidence badges introduced during the chain-confidence fix
    assert "CONFIRMED" in html or "POSSIBLE MATCH" in html


def test_pipeline_fails_loudly_on_missing_input(pipeline_dir):
    # Remove the stage-2 output before running stage-3, simulating a
    # broken/incomplete run -- the script should exit non-zero, not
    # silently write a garbage report.
    os.remove(os.path.join(pipeline_dir, "scan_findings_enriched.json"))
    result = subprocess.run(
        [sys.executable, "incident_matcher.py"],
        cwd=pipeline_dir, capture_output=True, text=True, timeout=30
    )
    assert result.returncode != 0
