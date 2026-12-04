# Objective Traceability Matrix

This maps each of the project's three objectives to the component that
implements it and the automated tests that verify it. All tests are
in `tests/` and run via `pytest tests/ -v` (and automatically on every
push via `.github/workflows/tests.yml`).

---

## O1. Automated Vulnerability Scanning with Live Threat Intelligence

**Implemented by:** `scanner.py` (Nmap port/service scan), `enricher.py`
(NVD CVE lookup + CISA KEV flagging)

| Requirement | Verified by | Test file |
|---|---|---|
| Identifies open ports + service versions | Manual validation against Metasploitable2 (23/23 known services detected correctly) | See `MANUAL_VALIDATION.md` |
| Retrieves CVEs per service from NVD | `test_get_cves_by_cpe_parses_successful_response`, `test_get_cves_by_keyword_uses_product_name_map` | `tests/test_enricher.py` |
| Handles NVD CPE search returning zero results → falls back to keyword search | Manual run log (`[Strategy 1] 0 results → keyword fallback`) + `test_get_cves_by_keyword_drops_vague_version_from_query` | `tests/test_enricher.py` |
| Cleans messy Nmap version strings before querying NVD | `test_clean_version_strips_distro_suffix`, `test_clean_version_strips_everything_after_space`, `test_clean_version_range_is_unknown` | `tests/test_enricher.py` |
| Filters CVE noise (e.g. Samba's 216 raw results) to the most relevant | `test_filter_and_limit_drops_low_cvss`, `test_filter_and_limit_sorts_highest_first`, `test_filter_and_limit_caps_at_max_results` | `tests/test_enricher.py` |
| Avoids false CVE matches from overly generic CPEs (e.g. OpenSSH → linux_kernel) | `test_generic_linux_kernel_cpe_is_rejected` | `tests/test_enricher.py` |
| Flags CVEs that are actively exploited (CISA KEV) | `test_load_kev_ids_parses_catalog`, `test_enrich_findings_flags_known_exploited_cves`, `test_enrich_findings_not_exploited_when_not_in_kev` | `tests/test_enricher.py` |
| Degrades gracefully when NVD/CISA is unreachable (does not crash the scan) | `test_get_cves_by_cpe_handles_http_error_gracefully`, `test_get_cves_by_cpe_handles_network_exception`, `test_load_kev_ids_fails_safe_to_empty_set` | `tests/test_enricher.py` |

---

## O2. Real-World Incident Correlation Engine

**Implemented by:** `incident_matcher.py`

| Requirement | Verified by | Test file |
|---|---|---|
| Matches findings to documented real-world attacks by exact CVE ID | `test_exact_cve_match_is_confirmed` | `tests/test_incident_matcher.py` |
| Falls back to product-name matching when the exact CVE wasn't returned, clearly marked as a lower-confidence "possible" match (not asserted as fact) | `test_product_name_fallback_is_possible_not_confirmed` | `tests/test_incident_matcher.py` |
| Does not falsely attribute a Windows-only incident to a Linux service sharing a product name (WannaCry/EternalBlue vs. Linux Samba) | `test_wannacry_does_not_false_positive_on_linux_samba` | `tests/test_incident_matcher.py` |
| Provides threat actor attribution, historical context, Metasploit module reference, and remediation per incident | `incident_dataset.json` schema (10 curated incidents, each with `threat_actors`, `description`, `metasploit_module`, `remediation`, `reference`) + manual validation (3 of 4 tested chains gave real root shells via the cited Metasploit module) | `MANUAL_VALIDATION.md` |
| Assigns an effective severity per finding, prioritising active exploitation over raw CVSS | `test_severity_kev_is_always_critical`, `test_severity_high_cvss`, `test_severity_uses_highest_cvss_among_several_cves` | `tests/test_incident_matcher.py` |
| Does not crash on malformed/missing CVSS data | `test_severity_handles_malformed_cvss_gracefully` | `tests/test_incident_matcher.py` |
| Correctly detects multi-step attack chains across findings on the same target | `test_confirmed_vsftpd_chain_activates`, `test_missing_required_product_means_no_chain` | `tests/test_attack_paths.py` |
| Does not falsely confirm a chain when the service is actually a patched version | `test_patched_vsftpd_does_not_activate_chain` | `tests/test_attack_paths.py` |
| Correctly handles Nmap's imprecise version reporting (ranges/unknowns) without silently dropping a real finding | `test_nmap_range_version_activates_as_unconfirmed_not_dropped`, `test_unknown_version_activates_as_unconfirmed` | `tests/test_attack_paths.py` |

---

## O3. Prioritised Human-Readable Remediation Report

**Implemented by:** `report_generator.py`

| Requirement | Verified by | Test file |
|---|---|---|
| Colour-codes findings by severity | `test_each_severity_has_a_distinct_colour`, `test_sev_badge_embeds_the_correct_colour` | `tests/test_report_generator.py` |
| Ranks findings by effective severity (not raw CVSS alone) | `test_critical_findings_rank_above_high_and_info` | `tests/test_report_generator.py` |
| Prioritises actively-exploited (KEV) findings above others of the same severity tier | `test_kev_actively_exploited_outranks_same_severity_without_kev` | `tests/test_report_generator.py` |
| Breaks ties within the same severity/KEV tier by CVSS score, highest first | `test_higher_cvss_outranks_lower_within_same_severity_and_kev` | `tests/test_report_generator.py` |
| Visually distinguishes confirmed vs. unconfirmed ("possible") findings so an analyst doesn't over-trust an uncertain result | `test_kev_badge_and_possible_confirmed_badges_are_distinct_html` | `tests/test_report_generator.py` |
| Produces an executive summary with accurate aggregate counts | `test_summary_counts_critical_and_high_separately`, `test_summary_sums_kev_count_across_findings` | `tests/test_report_generator.py` |
| Is self-contained and renders correctly end-to-end from a full pipeline run | `test_report_html_is_non_empty_and_well_formed` | `tests/test_pipeline_integration.py` |

---

## Cross-cutting: Pipeline integrity (all three objectives together)

| Requirement | Verified by |
|---|---|
| The five stages run in sequence and produce valid output without crashing | `test_full_pipeline_runs_without_crashing` |
| A broken/incomplete prior stage is caught, not silently passed through | `test_pipeline_fails_loudly_on_missing_input` |
| The confirmed vsftpd chain (O1+O2) survives unchanged through to the final HTML (O3) | `test_vsftpd_confirmed_chain_survives_full_pipeline` |

## Manual (live-target) validation

Automated tests above use mocked HTTP responses and fixed mock scan data —
by design, since CI has no network access and no real NVD key. The claims
that the *actual* exploits work against a *real* target were separately
verified by hand against a live Metasploitable2 VM:

| Finding | Tool's confidence (O2) | Manually confirmed |
|---|---|---|
| vsftpd 2.3.4 backdoor | CONFIRMED | ✅ Root shell via `exploit/unix/ftp/vsftpd_234_backdoor` |
| Samba usermap_script RCE | UNCONFIRMED (possible) | ✅ Root shell via `exploit/multi/samba/usermap_script` |
| UnrealIRCd backdoor | UNCONFIRMED (possible) | ✅ Root shell via `exploit/unix/irc/unreal_ircd_3281_backdoor` |
| ProFTPD mod_copy chain | UNCONFIRMED (possible) | ❌ Not exploitable — `mod_copy` module absent on this build, confirmed via FTP `FEAT` command |

This result is the key empirical evidence for O2's confidence labeling:
the engine correctly distinguished two real vulnerabilities it couldn't
version-confirm from one false lead, rather than treating all
product-name matches as equally certain.
