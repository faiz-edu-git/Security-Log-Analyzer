import csv
import sqlite3
from pathlib import Path

from loganalyzer.main import main

ROOT = Path(__file__).resolve().parent.parent
SYNTHETIC = str(ROOT / "data" / "synthetic_logs.csv")
SAMPLE = str(ROOT / "docs" / "sample_logs.csv")
CONFIG = str(ROOT / "config.json")


def test_full_run_on_synthetic_data(tmp_path, capsys):
    db = tmp_path / "out.db"
    code = main(["--input", SYNTHETIC, "--config", CONFIG, "--db", str(db)])
    out = capsys.readouterr().out
    assert code == 0
    assert "Lines read: 526" in out
    assert "Rejected:   6" in out
    assert "Alerts: 28" in out
    assert "A-0001" in out and "A-0028" in out

    conn = sqlite3.connect(db)
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 520
    ids = [row[0] for row in conn.execute("SELECT alert_id FROM alerts ORDER BY alert_id")]
    conn.close()
    assert ids == [f"A-{n:04d}" for n in range(1, 29)]


def test_rejected_lines_are_reported_with_line_numbers(tmp_path, capsys):
    code = main(["--input", SAMPLE, "--db", str(tmp_path / "o.db"), "--config", CONFIG])
    out = capsys.readouterr().out
    assert code == 0
    assert "line 58: invalid timestamp" in out
    assert "line 63: expected 6 columns" in out


def test_export_option_writes_csv(tmp_path, capsys):
    export = tmp_path / "alerts.csv"
    code = main(["--input", SYNTHETIC, "--config", CONFIG,
                 "--db", str(tmp_path / "o.db"), "--export", str(export)])
    assert code == 0
    with open(export, newline="", encoding="utf-8") as f:
        assert len(list(csv.DictReader(f))) == 28
    assert "exported to" in capsys.readouterr().out


def test_same_input_gives_same_alert_ids(tmp_path):
    for name in ("a.db", "b.db"):
        main(["--input", SYNTHETIC, "--config", CONFIG, "--db", str(tmp_path / name)])
    rows = []
    for name in ("a.db", "b.db"):
        conn = sqlite3.connect(tmp_path / name)
        rows.append(conn.execute(
            "SELECT alert_id, rule_id, username, timestamp FROM alerts ORDER BY alert_id"
        ).fetchall())
        conn.close()
    assert rows[0] == rows[1]


def test_missing_input_file_gives_clear_error(tmp_path, capsys):
    code = main(["--input", str(tmp_path / "nofile.csv"), "--config", CONFIG,
                 "--db", str(tmp_path / "o.db")])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.err.startswith("Error: Cannot read input file")
    assert "Traceback" not in captured.err


def test_invalid_json_input_gives_clear_error(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text('[ {"timestamp": ', encoding="utf-8")
    code = main(["--input", str(bad), "--config", CONFIG, "--db", str(tmp_path / "o.db")])
    assert code == 1
    assert "Invalid JSON" in capsys.readouterr().err


def test_missing_config_gives_clear_error(tmp_path, capsys):
    code = main(["--input", SAMPLE, "--config", str(tmp_path / "nope.json"),
                 "--db", str(tmp_path / "o.db")])
    assert code == 1
    assert "Config file not found" in capsys.readouterr().err


def test_bad_config_value_gives_clear_error(tmp_path, capsys):
    cfg = tmp_path / "cfg.json"
    cfg.write_text(Path(CONFIG).read_text().replace('"threshold": 5', '"threshold": 0'), encoding="utf-8")
    code = main(["--input", SAMPLE, "--config", str(cfg), "--db", str(tmp_path / "o.db")])
    assert code == 1
    assert "greater than 0" in capsys.readouterr().err


def test_unwritable_database_gives_clear_error(tmp_path, capsys):
    code = main(["--input", SAMPLE, "--config", CONFIG,
                 "--db", str(tmp_path / "no_folder" / "o.db")])
    assert code == 1
    assert "Cannot open database" in capsys.readouterr().err