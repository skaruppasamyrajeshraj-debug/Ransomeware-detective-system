# ============================================================
#   RANSOMWARE DETECTION SYSTEM - Python Cybersecurity Tool
#   Technologies: watchdog, tkinter, sqlite3, matplotlib
#   Author: Security Project Demo
# ============================================================

import os
import sys
import time
import sqlite3
import logging
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from datetime import datetime
from collections import defaultdict, deque

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
except ImportError:
    os.system("pip install watchdog")
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler

try:
    import matplotlib
    matplotlib.use("TkAgg")
    import matplotlib.pyplot as plt
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    from matplotlib.figure import Figure
    MATPLOTLIB_OK = True
except ImportError:
    os.system("pip install matplotlib")
    MATPLOTLIB_OK = False

# ─────────────────────── CONSTANTS ───────────────────────────
SUSPICIOUS_EXTENSIONS = {
    ".locked", ".encrypted", ".enc", ".crypto", ".crypt",
    ".cerber", ".locky", ".zepto", ".thor", ".aaa", ".vvv",
    ".xyz", ".zzz", ".micro", ".MP3", ".WNCRY", ".WCRY",
    ".wannacry", ".petya", ".dharma", ".globe", ".ransom",
}

SAFE_EXTENSIONS = {
    ".py", ".txt", ".md", ".json", ".csv", ".log",
    ".jpg", ".png", ".mp3", ".mp4", ".pdf", ".docx",
}

RAPID_MOD_THRESHOLD   = 10   # files modified in window
RAPID_MOD_WINDOW      = 10   # seconds
RENAME_THRESHOLD      = 5    # renames in window
RENAME_WINDOW         = 10   # seconds
RISK_HIGH             = 75
RISK_MEDIUM           = 40
DB_PATH               = os.path.join(os.path.dirname(__file__), "ransomware_log.db")

# ─────────────────────── DATABASE SETUP ──────────────────────
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            event_type TEXT,
            file_path  TEXT,
            risk_level TEXT,
            risk_score INTEGER,
            details    TEXT
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            risk_level TEXT,
            risk_score INTEGER,
            reasons    TEXT,
            file_path  TEXT
        )
    """)
    conn.commit()
    conn.close()

def log_event(event_type, file_path, risk_level="LOW", risk_score=0, details=""):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        INSERT INTO events (timestamp, event_type, file_path, risk_level, risk_score, details)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), event_type,
          file_path, risk_level, risk_score, details))
    conn.commit()
    conn.close()

def log_alert(risk_level, risk_score, reasons, file_path):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        INSERT INTO alerts (timestamp, risk_level, risk_score, reasons, file_path)
        VALUES (?, ?, ?, ?, ?)
    """, (datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
          risk_level, risk_score, " | ".join(reasons), file_path))
    conn.commit()
    conn.close()

def fetch_recent_events(limit=200):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT timestamp, event_type, file_path, risk_level, risk_score FROM events ORDER BY id DESC LIMIT ?", (limit,))
    rows = c.fetchall()
    conn.close()
    return rows

def fetch_stats():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT risk_level, COUNT(*) FROM events GROUP BY risk_level")
    risk_counts = dict(c.fetchall())
    c.execute("SELECT event_type, COUNT(*) FROM events GROUP BY event_type")
    type_counts = dict(c.fetchall())
    c.execute("SELECT COUNT(*) FROM alerts")
    total_alerts = c.fetchone()[0]
    conn.close()
    return risk_counts, type_counts, total_alerts

# ─────────────────────── DETECTION ENGINE ────────────────────
class DetectionEngine:
    def __init__(self):
        self.mod_times   = deque()   # timestamps of recent modifications
        self.rename_times = deque()  # timestamps of recent renames
        self.lock = threading.Lock()

    def _clean_old(self, dq, window):
        now = time.time()
        while dq and now - dq[0] > window:
            dq.popleft()

    def analyze(self, event_type, file_path):
        """Returns (risk_score, risk_level, reasons)"""
        reasons = []
        score   = 0
        ext     = os.path.splitext(file_path)[1].lower()

        with self.lock:
            now = time.time()

            if event_type in ("modified", "created"):
                self.mod_times.append(now)
                self._clean_old(self.mod_times, RAPID_MOD_WINDOW)
                if len(self.mod_times) >= RAPID_MOD_THRESHOLD:
                    reasons.append(f"Rapid file modifications ({len(self.mod_times)} in {RAPID_MOD_WINDOW}s)")
                    score += 40

            if event_type == "renamed":
                self.rename_times.append(now)
                self._clean_old(self.rename_times, RENAME_WINDOW)
                if len(self.rename_times) >= RENAME_THRESHOLD:
                    reasons.append(f"Mass file renaming ({len(self.rename_times)} in {RENAME_WINDOW}s)")
                    score += 35

            if ext in SUSPICIOUS_EXTENSIONS:
                reasons.append(f"Suspicious extension detected: {ext}")
                score += 50

            if ext and ext not in SAFE_EXTENSIONS and len(ext) > 6:
                reasons.append(f"Unusual file extension: {ext}")
                score += 15

            if event_type == "deleted":
                score += 5

        score = min(score, 100)
        if score >= RISK_HIGH:
            level = "HIGH"
        elif score >= RISK_MEDIUM:
            level = "MEDIUM"
        elif score > 0:
            level = "LOW"
        else:
            level = "SAFE"

        return score, level, reasons

# ─────────────────────── FILE SYSTEM HANDLER ─────────────────
class RansomwareHandler(FileSystemEventHandler):
    def __init__(self, engine, callback):
        super().__init__()
        self.engine   = engine
        self.callback = callback  # fn(event_type, path, score, level, reasons)

    def _process(self, event_type, path):
        if os.path.isdir(path):
            return
        score, level, reasons = self.engine.analyze(event_type, path)
        log_event(event_type, path, level, score, "; ".join(reasons))
        if reasons:
            log_alert(level, score, reasons, path)
        self.callback(event_type, path, score, level, reasons)

    def on_created(self, event):
        if not event.is_directory:
            self._process("created", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._process("modified", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._process("deleted", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._process("renamed", event.dest_path)

# ─────────────────────── COLOUR PALETTE ──────────────────────
BG        = "#0d1117"
PANEL     = "#161b22"
ACCENT    = "#58a6ff"
GREEN     = "#3fb950"
YELLOW    = "#d29922"
RED       = "#f85149"
TEXT      = "#e6edf3"
SUBTEXT   = "#8b949e"
BORDER    = "#30363d"

def risk_color(level):
    return {"HIGH": RED, "MEDIUM": YELLOW, "LOW": YELLOW, "SAFE": GREEN}.get(level, TEXT)

# ─────────────────────── MAIN GUI ────────────────────────────
class RansomwareDetectorApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("🛡  Ransomware Detection System")
        self.geometry("1200x720")
        self.configure(bg=BG)
        self.resizable(True, True)

        self.monitor_path  = tk.StringVar(value="Select a folder to monitor...")
        self.status_var    = tk.StringVar(value="⏸  Idle")
        self.total_events  = tk.IntVar(value=0)
        self.total_alerts  = tk.IntVar(value=0)
        self.observer      = None
        self.engine        = DetectionEngine()
        self._alert_shown  = set()  # avoid duplicate popups

        init_db()
        self._build_ui()
        self._refresh_log()

    # ── UI BUILD ──────────────────────────────────────────────
    def _build_ui(self):
        self._build_header()
        self._build_sidebar()
        self._build_main_area()
        self._build_statusbar()

    def _build_header(self):
        hdr = tk.Frame(self, bg=PANEL, height=64)
        hdr.pack(fill="x", side="top")
        hdr.pack_propagate(False)

        tk.Label(hdr, text="🛡", font=("Segoe UI Emoji", 28), bg=PANEL, fg=ACCENT
                 ).pack(side="left", padx=(18, 6), pady=6)
        tk.Label(hdr, text="Ransomware Detection System",
                 font=("Segoe UI", 20, "bold"), bg=PANEL, fg=TEXT
                 ).pack(side="left", pady=6)
        tk.Label(hdr, text="| Real-Time File Threat Monitor",
                 font=("Segoe UI", 12), bg=PANEL, fg=SUBTEXT
                 ).pack(side="left", pady=6, padx=8)

        # right-side counters
        for label, var, color in [
            ("Events", self.total_events, ACCENT),
            ("Alerts", self.total_alerts, RED),
        ]:
            f = tk.Frame(hdr, bg=PANEL)
            f.pack(side="right", padx=18)
            tk.Label(f, textvariable=var, font=("Consolas", 22, "bold"),
                     bg=PANEL, fg=color).pack()
            tk.Label(f, text=label, font=("Segoe UI", 9),
                     bg=PANEL, fg=SUBTEXT).pack()

    def _build_sidebar(self):
        side = tk.Frame(self, bg=PANEL, width=240)
        side.pack(fill="y", side="left", padx=(8, 0), pady=8)
        side.pack_propagate(False)

        # Folder selector
        tk.Label(side, text="📁  Monitor Folder", font=("Segoe UI", 11, "bold"),
                 bg=PANEL, fg=ACCENT).pack(anchor="w", padx=12, pady=(16, 4))
        path_frame = tk.Frame(side, bg=BORDER, bd=0)
        path_frame.pack(fill="x", padx=12, pady=(0, 8))
        tk.Entry(path_frame, textvariable=self.monitor_path,
                 font=("Consolas", 8), bg="#0d1117", fg=TEXT,
                 insertbackground=TEXT, relief="flat", bd=4
                 ).pack(fill="x")

        tk.Button(side, text="Browse Folder", command=self._browse,
                  bg=ACCENT, fg="#0d1117", font=("Segoe UI", 10, "bold"),
                  relief="flat", cursor="hand2", pady=6
                  ).pack(fill="x", padx=12, pady=(0, 12))

        # Start / Stop
        self.start_btn = tk.Button(side, text="▶  Start Monitoring",
                                   command=self._start_monitoring,
                                   bg=GREEN, fg="#0d1117",
                                   font=("Segoe UI", 11, "bold"),
                                   relief="flat", cursor="hand2", pady=8)
        self.start_btn.pack(fill="x", padx=12, pady=4)

        self.stop_btn = tk.Button(side, text="⏹  Stop Monitoring",
                                  command=self._stop_monitoring,
                                  bg=RED, fg="white",
                                  font=("Segoe UI", 11, "bold"),
                                  relief="flat", cursor="hand2", pady=8,
                                  state="disabled")
        self.stop_btn.pack(fill="x", padx=12, pady=4)

        ttk.Separator(side, orient="horizontal").pack(fill="x", padx=12, pady=12)

        # Utility buttons
        for label, cmd in [
            ("📊  View Report",    self._show_report),
            ("📈  Show Charts",    self._show_charts),
            ("🗑   Clear Logs",     self._clear_logs),
        ]:
            tk.Button(side, text=label, command=cmd,
                      bg=PANEL, fg=TEXT, font=("Segoe UI", 10),
                      relief="flat", cursor="hand2", pady=6,
                      activebackground=BORDER, activeforeground=ACCENT,
                      bd=1, highlightbackground=BORDER
                      ).pack(fill="x", padx=12, pady=3)

        ttk.Separator(side, orient="horizontal").pack(fill="x", padx=12, pady=12)

        # Status indicator
        tk.Label(side, text="System Status", font=("Segoe UI", 9),
                 bg=PANEL, fg=SUBTEXT).pack(anchor="w", padx=12)
        tk.Label(side, textvariable=self.status_var,
                 font=("Segoe UI", 11, "bold"), bg=PANEL, fg=YELLOW
                 ).pack(anchor="w", padx=12)

    def _build_main_area(self):
        main = tk.Frame(self, bg=BG)
        main.pack(fill="both", expand=True, padx=8, pady=8)

        # ── Threat feed (right panel) + live log (left panel)
        panes = tk.PanedWindow(main, orient="horizontal",
                               bg=BG, sashwidth=6, sashrelief="flat")
        panes.pack(fill="both", expand=True)

        # LEFT – activity log
        log_frame = tk.Frame(panes, bg=PANEL, bd=0)
        panes.add(log_frame, minsize=500)

        tk.Label(log_frame, text="📋  Live Activity Log",
                 font=("Segoe UI", 12, "bold"), bg=PANEL, fg=ACCENT
                 ).pack(anchor="w", padx=12, pady=(10, 4))

        cols = ("Time", "Event", "Risk", "Score", "File")
        self.tree = ttk.Treeview(log_frame, columns=cols, show="headings",
                                 height=22)
        widths = {"Time": 130, "Event": 80, "Risk": 70, "Score": 55, "File": 420}
        for c in cols:
            self.tree.heading(c, text=c)
            self.tree.column(c, width=widths[c], anchor="center" if c != "File" else "w")

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview",
                         background=PANEL, foreground=TEXT,
                         fieldbackground=PANEL, rowheight=24,
                         font=("Consolas", 9))
        style.configure("Treeview.Heading",
                         background=BORDER, foreground=ACCENT,
                         font=("Segoe UI", 10, "bold"))
        style.map("Treeview", background=[("selected", ACCENT)],
                  foreground=[("selected", "#0d1117")])

        # coloured tags
        for lvl, col in [("HIGH", RED), ("MEDIUM", YELLOW),
                         ("LOW", YELLOW), ("SAFE", GREEN)]:
            self.tree.tag_configure(lvl, foreground=col)

        sb = ttk.Scrollbar(log_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True, padx=(12, 0), pady=(0, 12))

        # RIGHT – alert panel
        alert_frame = tk.Frame(panes, bg=PANEL, bd=0)
        panes.add(alert_frame, minsize=280)

        tk.Label(alert_frame, text="🚨  Threat Alerts",
                 font=("Segoe UI", 12, "bold"), bg=PANEL, fg=RED
                 ).pack(anchor="w", padx=12, pady=(10, 4))

        self.alert_box = tk.Text(alert_frame, bg="#0d1117", fg=TEXT,
                                 font=("Consolas", 9), relief="flat",
                                 wrap="word", state="disabled")
        asb = ttk.Scrollbar(alert_frame, orient="vertical",
                            command=self.alert_box.yview)
        self.alert_box.configure(yscrollcommand=asb.set)
        asb.pack(side="right", fill="y")
        self.alert_box.pack(fill="both", expand=True, padx=(12, 0), pady=(0, 12))

        self.alert_box.tag_configure("HIGH",   foreground=RED)
        self.alert_box.tag_configure("MEDIUM", foreground=YELLOW)
        self.alert_box.tag_configure("LOW",    foreground=YELLOW)
        self.alert_box.tag_configure("head",   foreground=ACCENT,
                                     font=("Consolas", 9, "bold"))

    def _build_statusbar(self):
        bar = tk.Frame(self, bg=BORDER, height=24)
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)
        tk.Label(bar, text="Ransomware Detection System  v1.0  |  Defensive Security Tool",
                 font=("Segoe UI", 8), bg=BORDER, fg=SUBTEXT
                 ).pack(side="left", padx=12)
        tk.Label(bar, text="DB: " + DB_PATH,
                 font=("Segoe UI", 8), bg=BORDER, fg=SUBTEXT
                 ).pack(side="right", padx=12)

    # ── CONTROL ACTIONS ──────────────────────────────────────
    def _browse(self):
        path = filedialog.askdirectory(title="Select Folder to Monitor")
        if path:
            self.monitor_path.set(path)

    def _start_monitoring(self):
        path = self.monitor_path.get()
        if not os.path.isdir(path):
            messagebox.showerror("Invalid Folder",
                                 "Please select a valid folder first.")
            return
        if self.observer and self.observer.is_alive():
            messagebox.showinfo("Already Running", "Monitoring is already active.")
            return

        handler = RansomwareHandler(self.engine, self._on_event)
        self.observer = Observer()
        self.observer.schedule(handler, path, recursive=True)
        self.observer.start()

        self.status_var.set("🟢  Monitoring")
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self._append_alert(f"[{datetime.now().strftime('%H:%M:%S')}] Monitoring started: {path}\n",
                           "head")

    def _stop_monitoring(self):
        if self.observer:
            self.observer.stop()
            self.observer.join()
            self.observer = None
        self.status_var.set("⏹  Stopped")
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self._append_alert(
            f"[{datetime.now().strftime('%H:%M:%S')}] Monitoring stopped.\n", "head")

    def _on_event(self, event_type, path, score, level, reasons):
        """Called from watchdog thread – schedule UI update on main thread."""
        self.after(0, self._update_ui, event_type, path, score, level, reasons)

    def _update_ui(self, event_type, path, score, level, reasons):
        ts  = datetime.now().strftime("%H:%M:%S")
        short = os.path.basename(path)

        # insert into treeview
        iid = self.tree.insert("", 0,
                               values=(ts, event_type.upper(), level, score, short),
                               tags=(level,))
        self.tree.see(iid)

        self.total_events.set(self.total_events.get() + 1)

        if reasons:
            self.total_alerts.set(self.total_alerts.get() + 1)
            self._append_alert(
                f"─── {ts}  [{level}]  score={score} ───\n", "head")
            self._append_alert(
                f"File : {short}\n"
                f"Path : {path}\n", level)
            for r in reasons:
                self._append_alert(f"  ⚠  {r}\n", level)
            self._append_alert("\n", level)

            # popup only for HIGH
            key = (path, level)
            if level == "HIGH" and key not in self._alert_shown:
                self._alert_shown.add(key)
                self._show_popup(path, score, reasons)

    def _append_alert(self, msg, tag=""):
        self.alert_box.config(state="normal")
        self.alert_box.insert("end", msg, tag)
        self.alert_box.see("end")
        self.alert_box.config(state="disabled")

    # ── POPUP ALERT ──────────────────────────────────────────
    def _show_popup(self, path, score, reasons):
        popup = tk.Toplevel(self)
        popup.title("🚨 HIGH RISK ALERT")
        popup.geometry("480x320")
        popup.configure(bg=BG)
        popup.grab_set()

        tk.Label(popup, text="🚨  RANSOMWARE THREAT DETECTED",
                 font=("Segoe UI", 14, "bold"), bg=BG, fg=RED
                 ).pack(pady=(20, 4))

        tk.Label(popup, text=f"Risk Score: {score}/100  |  Level: HIGH",
                 font=("Segoe UI", 11), bg=BG, fg=YELLOW).pack()

        tk.Label(popup, text=f"File: {os.path.basename(path)}",
                 font=("Consolas", 9), bg=BG, fg=TEXT).pack(pady=4)

        box = tk.Text(popup, height=7, bg=PANEL, fg=RED,
                      font=("Consolas", 9), relief="flat")
        box.pack(fill="x", padx=20, pady=8)
        for r in reasons:
            box.insert("end", f"  ⚠  {r}\n")
        box.config(state="disabled")

        tk.Label(popup, text="⚡  Action: Investigate immediately and isolate affected files.",
                 font=("Segoe UI", 9), bg=BG, fg=YELLOW).pack(pady=4)

        tk.Button(popup, text="Acknowledge & Close",
                  command=popup.destroy,
                  bg=RED, fg="white",
                  font=("Segoe UI", 10, "bold"),
                  relief="flat", cursor="hand2", pady=6
                  ).pack(pady=8)

    # ── REPORT WINDOW ─────────────────────────────────────────
    def _show_report(self):
        risk_counts, type_counts, total_alerts = fetch_stats()
        rows = fetch_recent_events(50)

        win = tk.Toplevel(self)
        win.title("Security Report")
        win.geometry("700x540")
        win.configure(bg=BG)

        tk.Label(win, text="📊  Security Report",
                 font=("Segoe UI", 16, "bold"), bg=BG, fg=ACCENT
                 ).pack(pady=(16, 4))
        tk.Label(win, text=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                 font=("Segoe UI", 9), bg=BG, fg=SUBTEXT).pack()

        summary = tk.Frame(win, bg=PANEL, bd=0)
        summary.pack(fill="x", padx=20, pady=10)

        stats = [
            ("Total Events",  sum(risk_counts.values()), TEXT),
            ("Total Alerts",  total_alerts,               RED),
            ("HIGH Risk",     risk_counts.get("HIGH", 0), RED),
            ("MEDIUM Risk",   risk_counts.get("MEDIUM", 0), YELLOW),
            ("LOW / SAFE",
             risk_counts.get("LOW", 0) + risk_counts.get("SAFE", 0), GREEN),
        ]
        for i, (lbl, val, col) in enumerate(stats):
            f = tk.Frame(summary, bg=PANEL)
            f.grid(row=0, column=i, padx=18, pady=10)
            tk.Label(f, text=str(val), font=("Segoe UI", 20, "bold"),
                     bg=PANEL, fg=col).pack()
            tk.Label(f, text=lbl, font=("Segoe UI", 8),
                     bg=PANEL, fg=SUBTEXT).pack()

        tk.Label(win, text="Recent Events (last 50)",
                 font=("Segoe UI", 10, "bold"), bg=BG, fg=ACCENT
                 ).pack(anchor="w", padx=22, pady=(4, 2))

        cols = ("Time", "Event", "File", "Risk", "Score")
        t = ttk.Treeview(win, columns=cols, show="headings", height=14)
        for c in cols:
            t.heading(c, text=c)
            t.column(c, width=110 if c != "File" else 260, anchor="center")
        for lvl, col in [("HIGH", RED), ("MEDIUM", YELLOW),
                         ("LOW", YELLOW), ("SAFE", GREEN)]:
            t.tag_configure(lvl, foreground=col)
        for row in rows:
            ts, ev, fp, rl, rs = row
            t.insert("", "end",
                     values=(ts, ev, os.path.basename(fp), rl, rs),
                     tags=(rl,))
        sb2 = ttk.Scrollbar(win, orient="vertical", command=t.yview)
        t.configure(yscrollcommand=sb2.set)
        sb2.pack(side="right", fill="y", padx=(0, 20))
        t.pack(fill="both", expand=True, padx=(20, 0), pady=(0, 16))

    # ── CHARTS WINDOW ─────────────────────────────────────────
    def _show_charts(self):
        if not MATPLOTLIB_OK:
            messagebox.showerror("Matplotlib Missing",
                                 "Run: pip install matplotlib")
            return
        risk_counts, type_counts, _ = fetch_stats()

        if not risk_counts and not type_counts:
            messagebox.showinfo("No Data",
                                "No events logged yet. Start monitoring first.")
            return

        win = tk.Toplevel(self)
        win.title("📈  Analytics Charts")
        win.geometry("860x500")
        win.configure(bg=BG)

        fig = Figure(figsize=(10, 4.5), facecolor=BG)

        # PIE – risk distribution
        ax1 = fig.add_subplot(1, 2, 1)
        ax1.set_facecolor(BG)
        if risk_counts:
            labels = list(risk_counts.keys())
            sizes  = list(risk_counts.values())
            colors_map = {"HIGH": "#f85149", "MEDIUM": "#d29922",
                          "LOW": "#e3b341", "SAFE": "#3fb950"}
            clrs = [colors_map.get(l, ACCENT) for l in labels]
            ax1.pie(sizes, labels=labels, colors=clrs,
                    autopct="%1.0f%%", startangle=140,
                    textprops={"color": TEXT, "fontsize": 9})
            ax1.set_title("Risk Level Distribution",
                          color=TEXT, fontsize=11, pad=10)

        # BAR – event types
        ax2 = fig.add_subplot(1, 2, 2)
        ax2.set_facecolor(PANEL)
        if type_counts:
            et_labels = list(type_counts.keys())
            et_vals   = list(type_counts.values())
            bar_colors = [ACCENT] * len(et_labels)
            bars = ax2.bar(et_labels, et_vals, color=bar_colors, edgecolor=BORDER)
            ax2.set_title("Events by Type", color=TEXT, fontsize=11)
            ax2.tick_params(colors=TEXT)
            ax2.set_facecolor(PANEL)
            for spine in ax2.spines.values():
                spine.set_edgecolor(BORDER)
            for bar, val in zip(bars, et_vals):
                ax2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.3,
                         str(val), ha="center", color=TEXT, fontsize=9)

        fig.tight_layout(pad=2.5)
        canvas = FigureCanvasTkAgg(fig, master=win)
        canvas.draw()
        canvas.get_tk_widget().pack(fill="both", expand=True, padx=10, pady=10)

    # ── CLEAR LOGS ────────────────────────────────────────────
    def _clear_logs(self):
        if not messagebox.askyesno("Clear Logs",
                                   "This will delete all logged events and alerts.\nContinue?"):
            return
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("DELETE FROM events")
        c.execute("DELETE FROM alerts")
        conn.commit()
        conn.close()

        for item in self.tree.get_children():
            self.tree.delete(item)

        self.alert_box.config(state="normal")
        self.alert_box.delete("1.0", "end")
        self.alert_box.config(state="disabled")

        self.total_events.set(0)
        self.total_alerts.set(0)
        self._alert_shown.clear()
        self._append_alert("Logs cleared.\n", "head")

    # ── PERIODIC LOG REFRESH ──────────────────────────────────
    def _refresh_log(self):
        """Load persisted events into tree on startup."""
        rows = fetch_recent_events(100)
        for row in reversed(rows):
            ts, ev, fp, rl, rs = row
            self.tree.insert("", 0,
                             values=(ts, ev.upper(), rl, rs,
                                     os.path.basename(fp)),
                             tags=(rl,))
        stats = fetch_stats()
        _, _, total_alerts = stats
        risk_counts = stats[0]
        self.total_events.set(sum(risk_counts.values()))
        self.total_alerts.set(total_alerts)

    # ── CLEAN EXIT ────────────────────────────────────────────
    def on_close(self):
        if self.observer and self.observer.is_alive():
            self.observer.stop()
            self.observer.join()
        self.destroy()

# ─────────────────────── ENTRY POINT ─────────────────────────
if __name__ == "__main__":
    app = RansomwareDetectorApp()
    app.protocol("WM_DELETE_WINDOW", app.on_close)
    app.mainloop()
