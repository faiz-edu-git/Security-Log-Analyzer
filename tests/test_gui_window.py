"""Smoke test of the window itself. Skipped when there is no screen (tkinter or a display)."""

from pathlib import Path

import pytest

tk = pytest.importorskip("tkinter")

from loganalyzer.gui import App  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def app():
    try:
        window = App()
    except tk.TclError:
        pytest.skip("no display available")
    window.withdraw()
    yield window
    window.destroy()


def test_window_01_analyze_fills_the_alert_table_and_the_rejected_table(app):
    app.input_var.set(str(ROOT / "data" / "synthetic_logs.csv"))
    app.config_var.set(str(ROOT / "config.json"))
    app.run_analysis()
    assert len(app.alert_table.get_children()) == 28
    assert len(app.rejected_table.get_children()) == 6
    assert "Alerts: 28" in app.summary_var.get()


def test_window_02_selecting_an_alert_shows_its_details(app):
    app.input_var.set(str(ROOT / "data" / "synthetic_logs.csv"))
    app.config_var.set(str(ROOT / "config.json"))
    app.run_analysis()
    app.alert_table.selection_set("0")
    app.show_details()
    assert "Reason:" in app.details.get("1.0", "end")


def test_window_03_the_filters_narrow_the_table(app):
    app.input_var.set(str(ROOT / "data" / "synthetic_logs.csv"))
    app.config_var.set(str(ROOT / "config.json"))
    app.run_analysis()
    app.severity_var.set("High")
    app.refresh_alerts()
    assert len(app.alert_table.get_children()) == 6


def test_window_04_the_evaluation_tab_shows_the_results(app):
    app.input_var.set(str(ROOT / "data" / "synthetic_logs.csv"))
    app.config_var.set(str(ROOT / "config.json"))
    app.labels_var.set(str(ROOT / "data" / "labels.csv"))
    app.run_analysis()
    app.run_evaluation()
    assert "Overall" in app.evaluation.get("1.0", "end")
