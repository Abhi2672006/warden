"""
run_all.py - Runs the whole VAPT pipeline in one go.

  python run_all.py                    # recon + scan default target, then everything
  python run_all.py gndec.ac.in        # enumerate subdomains of a domain, then scan all of them
  python run_all.py 192.168.56.101     # recon passes the IP straight through, then scan it
  python run_all.py --start-at match   # re-run from a later stage (no re-scan)

Stages: recon -> scan -> enrich -> match -> chains -> report
"""
import os, sys, shutil, subprocess, argparse, time, webbrowser

STAGES = [
    ("recon",  "recon.py",            "recon_findings.json"),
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
        nonlocal ok # function local variable
        if not cond:
            print(f"  [X] {msg}"); ok = False # if condition not met then
        else:
            print(f"  [OK] {msg.split(' ')[0]} found/installed") # if condition met then print ok scanner.py found
    for _, script, _ in STAGES[NAMES.index(start):]:
        need(os.path.exists(script), f"{script} missing") # check if file path available in the current folder
    if start in ("scan", "enrich"): 
        need(os.path.exists("config.py"), "config.py missing - needs NVD_API_KEY")
    if start == "scan":
        need(shutil.which("nmap") is not None, "nmap not installed - sudo apt install nmap")
        try: import nmap  # noqa
        except ImportError: need(False, "python-nmap missing - pip install python-nmap")
    if start in ("recon", "scan", "enrich"):
        try: import requests  # noqa
        except ImportError: need(False, "requests missing - pip install requests")
    if NAMES.index(start) <= NAMES.index("match"):
        need(os.path.exists("incident_dataset.json"), "incident_dataset.json missing - matcher needs it")
    if start != "scan":
        prev_out = STAGES[NAMES.index(start) - 1][2]
        need(os.path.exists(prev_out), f"{prev_out} missing - run an earlier stage first") # requires and earlier stage file
        
    return ok

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", default=None)
    ap.add_argument("--start-at", choices=NAMES, default="recon")
    ap.add_argument("--no-open", action="store_true", help="do not open report.html after completion")
    a = ap.parse_args()

    if not os.path.exists("config.py") and os.path.exists("config.py.example"):
        shutil.copy("config.py.example", "config.py")
        print("[Setup] Created config.py from config.py.example")
        print("[Setup] Add a real NVD API key to config.py for higher rate limits.")

    print("Preflight checks:")
    if not preflight(a.start_at):
        print("\nFix the [X] items above and re-run."); sys.exit(1)

    for name, script, out in STAGES[NAMES.index(a.start_at):]:
        print(f"\n{'#'*60}\n# STAGE: {name}  ({script})\n{'#'*60}")
        if os.path.exists(out): os.remove(out)      # never trust stale output
        cmd = [sys.executable, script]
        if name == "recon" and a.target: cmd.append(a.target)
        start = time.time()
        rc = subprocess.call(cmd)
        duration = time.time() - start
        if rc != 0 or not os.path.exists(out):
            print(f"\n[FAILED] Stage '{name}' did not produce {out}. Stopping.")
            sys.exit(1)
        print(f"[PASSED] {name} -> {out} ({duration:.1f}s)")

    print("\nALL STAGES PASSED.")
    if not a.no_open:
        webbrowser.open("report.html", new=2)

if __name__ == "__main__":
    main()
