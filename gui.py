"""
gui.py  —  Graphical front-end for the VAPT Intelligence Tool
================================================================
Wraps run_all.py's exact pipeline (recon -> scan -> enrich -> match ->
chains -> report) in a desktop window, so the three project objectives
    O1: Automated scanning + live NVD/KEV threat intel   (scanner+enricher)
    O2: Real-world incident correlation                  (incident_matcher)
    O3: Prioritised HTML remediation report               (report_generator)
can be run and monitored without touching a terminal.

This file does NOT reimplement any pipeline logic -- it simply calls
the same scripts as run_all.py, one at a time, as subprocesses, and
streams their output into the window live. Nothing about scanning,
enrichment, matching or reporting changes.

Run:    python gui.py
Needs:  Python's built-in tkinter (already included with Python on
        most systems; on Kali: sudo apt install python3-tk)
"""

import ipaddress
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import tkinter as tk
from urllib.parse import urlsplit
import webbrowser
from tkinter import ttk, messagebox, filedialog

# tkinterweb renders real HTML/CSS inside a Tkinter widget, so report.html
# can be shown right inside this window instead of only opening a browser.
# It's a third-party package (not part of the Python standard library):
#     pip install tkinterweb
# If it isn't installed, the Report tab still works -- it just falls back
# to an "Open in browser" button instead of an inline preview.
try:
    from tkinterweb import HtmlFrame
    HAVE_TKINTERWEB = True
except ImportError:
    HAVE_TKINTERWEB = False

STAGES = [
    ("recon",  "recon.py",            "recon_findings.json",          "Information Gathering"),
    ("scan",   "scanner.py",          "scan_findings.json",           "Network Scanning"),
    ("enrich", "enricher.py",         "scan_findings_enriched.json",  "CVE Enrichment (NVD + KEV)"),
    ("match",  "incident_matcher.py", "master_report.json",           "Incident Correlation"),
    ("chains", "attack_paths.py",     "final_report.json",            "Attack Chain Analysis"),
    ("report", "report_generator.py", "report.html",                  "Report Generation"),
]

BG        = "#0f1117"
PANEL     = "#161a23"
ACCENT    = "#3b82f6"
GREEN     = "#22c55e"
RED       = "#ef4444"
GREY      = "#6b7280"
TEXT      = "#e5e7eb"
MONO      = ("Consolas", 10) if sys.platform == "win32" else ("DejaVu Sans Mono", 10)


def normalize_target(value):
    """Return a validated IP/domain, accepting an optional HTTP(S) URL."""
    target = value.strip()
    if not target:
        raise ValueError("Target cannot be empty")

    if "://" in target:
        parsed = urlsplit(target)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError("Only HTTP(S) URLs with a hostname are supported")
        if parsed.username or parsed.password:
            raise ValueError("Credentials are not allowed in a target URL")
        try:
            parsed.port  # Validate the optional port syntax.
        except ValueError as exc:
            raise ValueError("Invalid port in target URL") from exc
        target = parsed.hostname

    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        labels = target.rstrip(".").split(".")
        if len(labels) < 2 or len(target) > 253 or any(
            not label
            or len(label) > 63
            or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
            for label in labels
        ):
            raise ValueError("Target must be an IP address, FQDN, or HTTP(S) URL")
        return ".".join(labels).lower()


class StageRow(ttk.Frame):
    """One row in the stage tracker: a status dot, stage name, and script file."""

    def __init__(self, parent, index, label, script):
        super().__init__(parent, style="Panel.TFrame")
        self.dot = tk.Label(self, text="●", font=("Arial", 14), fg=GREY, bg=PANEL)
        self.dot.grid(row=0, column=0, padx=(10, 8), pady=6)

        name = tk.Label(self, text=f"{index}. {label}", font=("Segoe UI", 11, "bold"),
                         fg=TEXT, bg=PANEL, anchor="w")
        name.grid(row=0, column=1, sticky="w")

        sub = tk.Label(self, text=script, font=("Segoe UI", 8), fg=GREY, bg=PANEL, anchor="w")
        sub.grid(row=1, column=1, sticky="w", pady=(0, 6))

        self.status_lbl = tk.Label(self, text="pending", font=("Segoe UI", 9),
                                    fg=GREY, bg=PANEL)
        self.status_lbl.grid(row=0, column=2, rowspan=2, padx=12, sticky="e")

        self.columnconfigure(1, weight=1)

    def set_status(self, status):
        colors = {"pending": GREY, "running": ACCENT, "passed": GREEN, "failed": RED}
        self.dot.config(fg=colors.get(status, GREY))
        self.status_lbl.config(text=status, fg=colors.get(status, GREY))


class VAPTGui(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("VAPT Intelligence Tool")
        self.geometry("980x700")
        self.configure(bg=BG)
        self.minsize(860, 600)

        self.proc = None
        self.log_queue = queue.Queue()
        self.running = False

        self._build_style()
        self._build_header()
        self._build_body()
        self.after(100, self._drain_log_queue)

    # ── UI construction ──────────────────────────────────────────
    def _build_style(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Panel.TFrame", background=PANEL)
        style.configure("Root.TFrame", background=BG)
        style.configure("TEntry", fieldbackground="#1f2430", foreground=TEXT,
                         insertcolor=TEXT, bordercolor=PANEL)
        style.configure("TCombobox", fieldbackground="#1f2430", foreground=TEXT)
        style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"))

    def _build_header(self):
        header = tk.Frame(self, bg=BG)
        header.pack(fill="x", padx=24, pady=(20, 10))

        tk.Label(header, text="🛡  VAPT Intelligence Tool", font=("Segoe UI", 20, "bold"),
                 fg=TEXT, bg=BG).pack(side="left")
        tk.Label(header, text="Scan \u2192 Enrich \u2192 Correlate \u2192 Report",
                 font=("Segoe UI", 10), fg=GREY, bg=BG).pack(side="left", padx=16)

    def _build_body(self):
        style = ttk.Style(self)
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=PANEL, foreground=TEXT,
                         padding=(16, 8), font=("Segoe UI", 10, "bold"))
        style.map("TNotebook.Tab", background=[("selected", ACCENT)])

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=24, pady=(0, 10))

        pipeline_tab = tk.Frame(self.notebook, bg=BG)
        report_tab = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(pipeline_tab, text="  Pipeline  ")
        self.notebook.add(report_tab, text="  Report  ")

        self._build_pipeline_tab(pipeline_tab)
        self._build_report_tab(report_tab)

    def _build_pipeline_tab(self, body):
        body.columnconfigure(0, weight=0)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        # ── Left: controls + stage tracker ──
        left = tk.Frame(body, bg=BG, width=300)
        left.grid(row=0, column=0, sticky="ns", padx=(0, 16))

        ctrl = tk.Frame(left, bg=PANEL)
        ctrl.pack(fill="x", pady=(0, 14), ipady=10, ipadx=10)

        tk.Label(ctrl, text="Target (domain or IP)", font=("Segoe UI", 9, "bold"),
                 fg=TEXT, bg=PANEL).grid(row=0, column=0, sticky="w", padx=10, pady=(10, 2))
        self.target_var = tk.StringVar()
        ttk.Entry(ctrl, textvariable=self.target_var, width=28).grid(
            row=1, column=0, padx=10, sticky="we")

        tk.Label(ctrl, text="Start at stage", font=("Segoe UI", 9, "bold"),
                 fg=TEXT, bg=PANEL).grid(row=2, column=0, sticky="w", padx=10, pady=(12, 2))
        self.start_var = tk.StringVar(value=STAGES[0][0])
        ttk.Combobox(ctrl, textvariable=self.start_var, state="readonly",
                     values=[s[0] for s in STAGES], width=26).grid(
            row=3, column=0, padx=10, sticky="we")

        self.authorized_var = tk.BooleanVar(value=False)
        tk.Checkbutton(ctrl, text="I am authorized to test this target",
                       variable=self.authorized_var, bg=PANEL, fg=TEXT,
                       selectcolor="#1f2430", activebackground=PANEL,
                       activeforeground=TEXT).grid(row=4, column=0, sticky="w", padx=10, pady=(10, 0))

        btn_row = tk.Frame(ctrl, bg=PANEL)
        btn_row.grid(row=5, column=0, pady=16, padx=10, sticky="we")
        self.run_btn = tk.Button(btn_row, text="▶  Run Pipeline", command=self.start_pipeline,
                                  bg=ACCENT, fg="white", font=("Segoe UI", 10, "bold"),
                                  relief="flat", activebackground="#2563eb", cursor="hand2")
        self.run_btn.pack(fill="x", ipady=6)

        self.stop_btn = tk.Button(btn_row, text="■  Stop", command=self.stop_pipeline,
                                   bg="#374151", fg="white", font=("Segoe UI", 9),
                                   relief="flat", state="disabled", cursor="hand2")
        self.stop_btn.pack(fill="x", ipady=4, pady=(6, 0))

        ctrl.columnconfigure(0, weight=1)

        tk.Label(left, text="PIPELINE STAGES", font=("Segoe UI", 9, "bold"),
                 fg=GREY, bg=BG).pack(anchor="w", pady=(4, 6))

        tracker = tk.Frame(left, bg=PANEL)
        tracker.pack(fill="x")
        self.stage_rows = []
        for i, (key, script, out, label) in enumerate(STAGES, start=1):
            row = StageRow(tracker, i, label, script)
            row.pack(fill="x")
            self.stage_rows.append(row)

        self.open_report_btn = tk.Button(
            left, text="📄  Open report.html", command=self.open_report,
            bg="#1f2430", fg=TEXT, font=("Segoe UI", 9, "bold"), relief="flat",
            state="disabled", cursor="hand2")
        self.open_report_btn.pack(fill="x", pady=(14, 0), ipady=6)

        # ── Right: live log ──
        right = tk.Frame(body, bg=PANEL)
        right.grid(row=0, column=1, sticky="nsew")
        right.rowconfigure(1, weight=1)
        right.columnconfigure(0, weight=1)

        tk.Label(right, text="LIVE OUTPUT", font=("Segoe UI", 9, "bold"),
                 fg=GREY, bg=PANEL).grid(row=0, column=0, sticky="w", padx=12, pady=(10, 4))

        self.log_text = tk.Text(right, bg="#0a0c10", fg="#c9d1d9", font=MONO,
                                 insertbackground=TEXT, relief="flat", wrap="word")
        self.log_text.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 12))
        self.log_text.tag_config("err", foreground=RED)
        self.log_text.tag_config("ok", foreground=GREEN)
        self.log_text.config(state="disabled")

        scrollbar = ttk.Scrollbar(right, command=self.log_text.yview)
        scrollbar.grid(row=1, column=1, sticky="ns", pady=(0, 12))
        self.log_text.config(yscrollcommand=scrollbar.set)

        self.status_bar = tk.Label(self, text="Ready.", font=("Segoe UI", 9),
                                    fg=GREY, bg=BG, anchor="w")
        self.status_bar.pack(fill="x", padx=24, pady=(0, 14))

    def _build_report_tab(self, parent):
        parent.rowconfigure(1, weight=1)
        parent.columnconfigure(0, weight=1)

        toolbar = tk.Frame(parent, bg=BG)
        toolbar.grid(row=0, column=0, sticky="we", pady=(10, 8))

        tk.Label(toolbar, text="report.html", font=("Segoe UI", 9, "bold"),
                 fg=GREY, bg=BG).pack(side="left")

        tk.Button(toolbar, text="⟳  Refresh", command=self.refresh_report,
                  bg="#1f2430", fg=TEXT, relief="flat", cursor="hand2",
                  font=("Segoe UI", 9)).pack(side="right", padx=4)
        tk.Button(toolbar, text="⧉  Open in Browser", command=self.open_report,
                  bg="#1f2430", fg=TEXT, relief="flat", cursor="hand2",
                  font=("Segoe UI", 9)).pack(side="right", padx=4)
        tk.Button(toolbar, text="⬇  Save Log", command=self.save_log,
                  bg="#1f2430", fg=TEXT, relief="flat", cursor="hand2",
                  font=("Segoe UI", 9)).pack(side="right", padx=4)
        tk.Button(toolbar, text="⬇  Export CSV", command=self.export_csv,
                  bg="#1f2430", fg=TEXT, relief="flat", cursor="hand2",
                  font=("Segoe UI", 9)).pack(side="right", padx=4)

        if HAVE_TKINTERWEB:
            self.report_frame = HtmlFrame(parent, messages_enabled=False)
            self.report_frame.grid(row=1, column=0, sticky="nsew", padx=2, pady=(0, 10))
            self.report_frame.load_html(
                "<body style='font-family:sans-serif;color:#888;padding:40px;'>"
                "No report yet -- run the pipeline, or click Refresh after generating one.</body>")
        else:
            placeholder = tk.Frame(parent, bg=PANEL)
            placeholder.grid(row=1, column=0, sticky="nsew", padx=2, pady=(0, 10))
            tk.Label(placeholder,
                     text="Inline preview needs the 'tkinterweb' package:\n\n"
                          "    pip install tkinterweb\n\n"
                          "Until then, use 'Open in Browser' above to view report.html.",
                     font=("Segoe UI", 10), fg=TEXT, bg=PANEL, justify="left").pack(
                         expand=True)
            self.report_frame = None

    def refresh_report(self):
        path = os.path.abspath("report.html")
        if not os.path.exists(path):
            messagebox.showinfo("No report", "report.html was not found in this folder yet.")
            return
        if self.report_frame is not None:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                html = f.read()
            self.report_frame.load_html(html, base_url=f"file://{os.path.dirname(path)}/")
        self.notebook.select(1)

    # ── Logging helpers ──────────────────────────────────────────
    def _log(self, line, tag=None):
        self.log_text.config(state="normal")
        self.log_text.insert("end", line + "\n", tag or ())
        self.log_text.see("end")
        self.log_text.config(state="disabled")

    def _drain_log_queue(self):
        try:
            while True:
                line = self.log_queue.get_nowait()
                tag = "err" if line.startswith("[FAILED]") else (
                      "ok" if line.startswith("[PASSED]") else None)
                self._log(line, tag)
        except queue.Empty:
            pass
        self.after(100, self._drain_log_queue)

    # ── Pipeline control ─────────────────────────────────────────
    def start_pipeline(self):
        if self.running:
            return

        target = self.target_var.get().strip()
        start_at = self.start_var.get()

        if not self.authorized_var.get():
            messagebox.showwarning("Authorization required",
                                   "Confirm that you are authorized to test this target before starting.")
            return

        if target:
            try:
                target = normalize_target(target)
                self.target_var.set(target)
            except ValueError:
                messagebox.showerror(
                    "Invalid target",
                    "Enter an IPv4/IPv6 address, a fully qualified domain name, "
                    "or an HTTP(S) URL (for example, https://example.com).",
                )
                return

        if start_at in ("recon", "scan") and not target:
            messagebox.showerror("Target required", "Enter a target when starting at Recon or Scan.")
            return

        self.running = True
        self.run_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.open_report_btn.config(state="disabled")
        for row in self.stage_rows:
            row.set_status("pending")
        self.log_text.config(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.config(state="disabled")

        threading.Thread(target=self._run_stages, args=(target, start_at), daemon=True).start()

    def stop_pipeline(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
        self.running = False
        self.run_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.status_bar.config(text="Stopped by user.")

    def _set_stage_status(self, index, status):
        self.stage_rows[index].set_status(status)

    def _run_stages(self, target, start_at):
        start_index = [s[0] for s in STAGES].index(start_at)

        for i, (key, script, out, label) in enumerate(STAGES):
            if i < start_index:
                continue
            if not self.running:
                break

            self.after(0, self._set_stage_status, i, "running")
            self.after(0, self.status_bar.config, {"text": f"Running: {label} ({script})..."})
            self.log_queue.put(f"\n{'#'*60}\n# STAGE: {key}  ({script})\n{'#'*60}")

            if os.path.exists(out):
                os.remove(out)

            cmd = [sys.executable, script]
            if key == "recon" and target:
                cmd.append(target)

            try:
                self.proc = subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, bufsize=1)
                for line in self.proc.stdout:
                    self.log_queue.put(line.rstrip("\n"))
                rc = self.proc.wait()
            except FileNotFoundError:
                self.log_queue.put(f"[FAILED] {script} not found in this folder.")
                self.after(0, self._set_stage_status, i, "failed")
                break

            if rc != 0 or not os.path.exists(out):
                self.log_queue.put(f"[FAILED] Stage '{key}' did not produce {out}.")
                self.after(0, self._set_stage_status, i, "failed")
                self.after(0, self.status_bar.config, {"text": f"Stopped: '{key}' failed."})
                break
            else:
                self.log_queue.put(f"[PASSED] {key} -> {out}")
                self.after(0, self._set_stage_status, i, "passed")
        else:
            self.log_queue.put("\nALL STAGES PASSED. Report ready.")
            self.after(0, self.status_bar.config, {"text": "All stages passed."})
            self.after(0, self.open_report_btn.config, {"state": "normal"})
            self.after(0, self.refresh_report)

        self.running = False
        self.after(0, self.run_btn.config, {"state": "normal"})
        self.after(0, self.stop_btn.config, {"state": "disabled"})

    def open_report(self):
        path = os.path.abspath("report.html")
        if os.path.exists(path):
            webbrowser.open(f"file://{path}")
        else:
            messagebox.showerror("Not found", "report.html was not found in this folder.")

    def save_log(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".txt", filetypes=[("Text files", "*.txt")],
            initialfile="vapt_scan_log.txt")
        if not path:
            return
        self.log_text.config(state="normal")
        content = self.log_text.get("1.0", "end")
        self.log_text.config(state="disabled")
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        messagebox.showinfo("Log saved", f"Saved scan log to {path}")

    def export_csv(self):
        source = os.path.abspath("findings.csv")
        if not os.path.exists(source):
            messagebox.showinfo("No CSV", "findings.csv will appear after the report stage completes.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV files", "*.csv")],
            initialfile="vapt_findings.csv")
        if not path:
            return
        shutil.copyfile(source, path)
        messagebox.showinfo("CSV exported", f"Exported findings to {path}")


if __name__ == "__main__":
    VAPTGui().mainloop()
