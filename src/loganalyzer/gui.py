"""Graphical interface for the Security Log Analyzer (Tkinter).

Run from the repository root:

    python src/loganalyzer/gui.py

Choose a log file, click Analyze, and look at the summary, the alerts (click
one to see its reason and evidence) and the rejected lines. The alerts can be
saved to SQLite or exported to CSV, and compared with a labels file.
"""

import os
import sys
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from loganalyzer.alerts import SEVERITIES  # noqa: E402
from loganalyzer.config import ConfigError  # noqa: E402
from loganalyzer.engine import RULES  # noqa: E402
from loganalyzer.gui_logic import (  # noqa: E402
    analyze,
    evaluation_text,
    export_csv,
    filter_alerts,
    format_alert_details,
    format_summary,
    save_to_database,
)
from loganalyzer.parser import ParserError  # noqa: E402
from loganalyzer.storage import StorageError  # noqa: E402

ERRORS = (ConfigError, ParserError, StorageError, ValueError, OSError)
SEVERITY_COLOURS = {"High": "#f8d7da", "Medium": "#fff3cd", "Low": "#e2e3e5"}
ALERT_COLUMNS = [
    ("id", "ID", 80),
    ("rule", "Rule", 60),
    ("severity", "Severity", 80),
    ("time", "Time", 160),
    ("user", "User", 120),
    ("ip", "IP address", 120),
    ("events", "Events", 70),
]


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Security Log Analyzer")
        self.geometry("1100x720")
        self.result = None
        self.shown = []  # the alert dictionaries in the table, in the same order

        self.input_var = tk.StringVar()
        self.config_var = tk.StringVar(value="config.json")
        self.labels_var = tk.StringVar(value="data/labels.csv")
        self.severity_var = tk.StringVar(value="All")
        self.rule_var = tk.StringVar(value="All")
        self.summary_var = tk.StringVar(value="No file analysed yet.")
        self.status_var = tk.StringVar(value="Choose a log file and click Analyze.")
        self.build_widgets()

    # ---- layout ----------------------------------------------------------

    def build_widgets(self):
        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")
        self.file_row(top, 0, "Log file:", self.input_var, self.browse_input)
        self.file_row(top, 1, "Config file:", self.config_var, self.browse_config)
        top.columnconfigure(1, weight=1)

        buttons = ttk.Frame(self, padding=(8, 0))
        buttons.pack(fill="x")
        ttk.Button(buttons, text="Analyze", command=self.run_analysis).pack(side="left")
        ttk.Button(buttons, text="Save to database…", command=self.save_database).pack(side="left", padx=6)
        ttk.Button(buttons, text="Export alerts to CSV…", command=self.export_alerts).pack(side="left")

        ttk.Label(self, textvariable=self.summary_var, justify="left", padding=8).pack(fill="x")

        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=8, pady=4)
        self.build_alerts_tab()
        self.build_rejected_tab()
        self.build_evaluation_tab()

        ttk.Label(self, textvariable=self.status_var, relief="sunken", anchor="w", padding=4).pack(fill="x")

    def file_row(self, parent, row, text, variable, command):
        ttk.Label(parent, text=text).grid(row=row, column=0, sticky="w", pady=2)
        ttk.Entry(parent, textvariable=variable).grid(row=row, column=1, sticky="ew", padx=6)
        ttk.Button(parent, text="Browse…", command=command).grid(row=row, column=2)

    def build_alerts_tab(self):
        tab = ttk.Frame(self.tabs, padding=6)
        self.tabs.add(tab, text="Alerts")

        filters = ttk.Frame(tab)
        filters.pack(fill="x")
        ttk.Label(filters, text="Severity:").pack(side="left")
        severity_box = ttk.Combobox(
            filters, textvariable=self.severity_var, state="readonly", width=10,
            values=["All"] + list(reversed(SEVERITIES)),
        )
        severity_box.pack(side="left", padx=6)
        ttk.Label(filters, text="Rule:").pack(side="left")
        rule_box = ttk.Combobox(
            filters, textvariable=self.rule_var, state="readonly", width=8,
            values=["All"] + [rule.RULE_ID for rule, _ in RULES],
        )
        rule_box.pack(side="left", padx=6)
        for box in (severity_box, rule_box):
            box.bind("<<ComboboxSelected>>", lambda event: self.refresh_alerts())

        self.alert_table = ttk.Treeview(
            tab, columns=[name for name, _, _ in ALERT_COLUMNS], show="headings", height=12
        )
        for name, heading, width in ALERT_COLUMNS:
            self.alert_table.heading(name, text=heading)
            self.alert_table.column(name, width=width, anchor="w")
        for severity, colour in SEVERITY_COLOURS.items():
            self.alert_table.tag_configure(severity, background=colour)
        self.alert_table.pack(fill="both", expand=True, pady=6)
        self.alert_table.bind("<<TreeviewSelect>>", self.show_details)

        self.details = tk.Text(tab, height=10, wrap="none", font=("Courier New", 10), state="disabled")
        self.details.pack(fill="x")

    def build_rejected_tab(self):
        tab = ttk.Frame(self.tabs, padding=6)
        self.tabs.add(tab, text="Rejected lines")
        self.rejected_table = ttk.Treeview(tab, columns=("line", "reason"), show="headings")
        self.rejected_table.heading("line", text="Line")
        self.rejected_table.heading("reason", text="Reason")
        self.rejected_table.column("line", width=80, anchor="w")
        self.rejected_table.column("reason", width=800, anchor="w")
        self.rejected_table.pack(fill="both", expand=True)

    def build_evaluation_tab(self):
        tab = ttk.Frame(self.tabs, padding=6)
        self.tabs.add(tab, text="Evaluation")
        row = ttk.Frame(tab)
        row.pack(fill="x")
        row.columnconfigure(1, weight=1)
        self.file_row(row, 0, "Labels file:", self.labels_var, self.browse_labels)
        ttk.Button(tab, text="Run evaluation", command=self.run_evaluation).pack(anchor="w", pady=6)
        self.evaluation = tk.Text(tab, wrap="none", font=("Courier New", 10), state="disabled")
        self.evaluation.pack(fill="both", expand=True)

    # ---- actions -----------------------------------------------------------

    def browse_input(self):
        path = filedialog.askopenfilename(
            title="Choose a log file", filetypes=[("Log files", "*.csv *.json"), ("All files", "*.*")]
        )
        if path:
            self.input_var.set(path)

    def browse_config(self):
        path = filedialog.askopenfilename(title="Choose a config file", filetypes=[("JSON", "*.json")])
        if path:
            self.config_var.set(path)

    def browse_labels(self):
        path = filedialog.askopenfilename(title="Choose a labels file", filetypes=[("CSV", "*.csv")])
        if path:
            self.labels_var.set(path)

    def fail(self, error):
        self.status_var.set(f"Error: {error}")
        messagebox.showerror("Error", str(error))

    def run_analysis(self):
        path = self.input_var.get().strip()
        if not path:
            messagebox.showinfo("Analyze", "Please choose a log file first.")
            return
        try:
            self.result = analyze(path, self.config_var.get().strip())
        except ERRORS as error:
            self.fail(error)
            return
        self.summary_var.set(format_summary(self.result))
        self.refresh_alerts()
        self.refresh_rejected()
        self.set_text(self.evaluation, "")
        self.status_var.set(f"Analysed {path}: {self.result['summary']['total']} alerts.")

    def refresh_alerts(self):
        self.alert_table.delete(*self.alert_table.get_children())
        self.set_text(self.details, "")
        if not self.result:
            return
        self.shown = filter_alerts(
            self.result["alert_dicts"], self.severity_var.get(), self.rule_var.get()
        )
        for index, alert in enumerate(self.shown):
            self.alert_table.insert(
                "", "end", iid=str(index), tags=(alert["severity"],),
                values=(alert["alert_id"], alert["rule_id"], alert["severity"], alert["timestamp"],
                        alert["username"], alert["source_ip"], alert["event_count"]),
            )

    def refresh_rejected(self):
        self.rejected_table.delete(*self.rejected_table.get_children())
        for line_no, reason in self.result["errors"]:
            self.rejected_table.insert("", "end", values=(line_no, reason))

    def show_details(self, event=None):
        selection = self.alert_table.selection()
        if selection:
            self.set_text(self.details, format_alert_details(self.shown[int(selection[0])]))

    def need_result(self):
        if self.result is None:
            messagebox.showinfo("Nothing to save", "Analyze a log file first.")
        return self.result is not None

    def save_database(self):
        if not self.need_result():
            return
        path = filedialog.asksaveasfilename(
            title="Save to database", defaultextension=".db", initialfile="alerts.db",
            filetypes=[("SQLite database", "*.db")],
        )
        if path:
            try:
                save_to_database(self.result, path)
            except ERRORS as error:
                self.fail(error)
                return
            self.status_var.set(f"Saved events and alerts to {path}")

    def export_alerts(self):
        if not self.need_result():
            return
        path = filedialog.asksaveasfilename(
            title="Export alerts to CSV", defaultextension=".csv", initialfile="alerts.csv",
            filetypes=[("CSV", "*.csv")],
        )
        if path:
            try:
                count = export_csv(self.result, path)
            except ERRORS as error:
                self.fail(error)
                return
            self.status_var.set(f"Exported {count} alerts to {path}")

    def run_evaluation(self):
        if not self.need_result():
            return
        try:
            text = evaluation_text(self.result, self.labels_var.get().strip())
        except ERRORS as error:
            self.fail(error)
            return
        self.set_text(self.evaluation, text)
        self.status_var.set("Evaluation finished.")

    @staticmethod
    def set_text(widget, text):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.configure(state="disabled")


def main():
    App().mainloop()


if __name__ == "__main__":
    main()
