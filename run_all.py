"""
run_all.py - Runs the whole VAPT pipeline in one go.

  python run_all.py                    # scan default target, then everything
  python run_all.py 192.168.56.101     # scan a specific target
  python run_all.py --start-at match   # re-run from a later stage (no re-scan)

Stages: scan -> enrich -> match -> chains -> report
"""
import os, sys, shutil, subprocess, argparse

STAGES = [
    ("scan",   "scanner.py",          "scan_findings.json"),
    ("enrich", "enricher.py",         "scan_findings_enriched.json"),
    ("match",  "incident_matcher.py", "master_report.json"),
    ("chains", "attack_paths.py",     "final_report.json"),
    ("report", "report_generator.py", "report.html"),
]
NAMES = [s[0] for s in STAGES]

def preflight(start):
    ok = True
    def need(cond, msg):
        nonlocal ok
        if not cond:
            print(f"  [X] {msg}"); ok = False
        else:
            print(f"  [OK] {msg.split(' ')[0]} found/installed")
    for _, script, _ in STAGES[NAMES.index(start):]:
        need(os.path.exists(script), f"{script} missing")
    if start in ("scan", "enrich"):
        need(os.path.exists("config.py"), "config.py missing - needs NVD_API_KEY")
    if start == "scan":
        need(shutil.which("nmap") is not None, "nmap not installed - sudo apt install nmap")
        try: import nmap  # noqa
        except ImportError: need(False, "python-nmap missing - pip install python-nmap")
    if start in ("scan", "enrich"):
        try: import requests  # noqa
        except ImportError: need(False, "requests missing - pip install requests")
    if NAMES.index(start) <= NAMES.index("match"):
        need(os.path.exists("incident_dataset.json"), "incident_dataset.json missing - matcher needs it")
    if start != "scan":
        prev_out = STAGES[NAMES.index(start) - 1][2]
        need(os.path.exists(prev_out), f"{prev_out} missing - run an earlier stage first")
    return ok

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", default=None)
    ap.add_argument("--start-at", choices=NAMES, default="scan")
    a = ap.parse_args()

    print("Preflight checks:")
    if not preflight(a.start_at):
        print("\nFix the [X] items above and re-run."); sys.exit(1)

    for name, script, out in STAGES[NAMES.index(a.start_at):]:
        print(f"\n{'#'*60}\n# STAGE: {name}  ({script})\n{'#'*60}")
        if os.path.exists(out): os.remove(out)      # never trust stale output
        cmd = [sys.executable, script]
        if name == "scan" and a.target: cmd.append(a.target)
        rc = subprocess.call(cmd)
        if rc != 0 or not os.path.exists(out):
            print(f"\n[FAILED] Stage '{name}' did not produce {out}. Stopping.")
            sys.exit(1)
        print(f"[PASSED] {name} -> {out}")

    print("\nALL STAGES PASSED. Open report.html in your browser.")

if __name__ == "__main__":
    main()
