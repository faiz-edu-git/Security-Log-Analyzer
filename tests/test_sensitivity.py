from pathlib import Path

from loganalyzer.config import load_config
from loganalyzer.evaluate import load_labels
from loganalyzer.parser import parse_csv
from loganalyzer.sensitivity import CHANGES, format_sensitivity, main, run_sensitivity

ROOT = Path(__file__).resolve().parent.parent
DATA = str(ROOT / "data" / "synthetic_logs.csv")
LABELS = str(ROOT / "data" / "labels.csv")
CONFIG = str(ROOT / "config.json")

EVENTS, _, _ = parse_csv(DATA)
ROWS = run_sensitivity(EVENTS, load_labels(LABELS), load_config(CONFIG))


def test_sensitivity_01_there_is_one_row_for_the_unchanged_config_and_one_per_change():
    assert len(ROWS) == len(CHANGES) + 1
    assert ROWS[0]["change"] == "Unchanged settings"


def test_sensitivity_02_the_unchanged_config_has_no_errors():
    counts = ROWS[0]["counts"]
    assert counts["FP"] == 0
    assert counts["FN"] == 0


def test_sensitivity_03_every_change_causes_false_positives_or_false_negatives():
    for row in ROWS[1:]:
        counts = row["counts"]
        assert counts["FP"] + counts["FN"] > 0, row["change"]


def test_sensitivity_04_the_row_names_show_the_old_and_new_value():
    names = [row["change"] for row in ROWS]
    assert "R1 threshold: 5 -> 4" in names
    assert "R3 enabled: True -> False" in names


def test_sensitivity_05_the_table_has_a_header_a_row_per_scenario_and_the_note():
    text = format_sensitivity(ROWS)
    assert "Precision" in text
    assert "Unchanged settings" in text
    assert "R1 threshold: 5 -> 6" in text
    assert "n/a = not applicable" in text


def test_sensitivity_cli_01_a_run_prints_the_table_and_returns_0(capsys):
    assert main(["--input", DATA, "--labels", LABELS, "--config", CONFIG]) == 0
    assert "Unchanged settings" in capsys.readouterr().out


def test_sensitivity_cli_02_a_missing_input_gives_an_error_and_returns_1(capsys):
    assert main(["--input", "no_such_file.csv", "--labels", LABELS, "--config", CONFIG]) == 1
    assert "Error:" in capsys.readouterr().err


def test_sensitivity_cli_03_output_writes_the_results_to_a_file(tmp_path):
    target = tmp_path / "evidence" / "sensitivity.txt"
    assert main(["--input", DATA, "--labels", LABELS, "--config", CONFIG, "--output", str(target)]) == 0
    assert "Unchanged settings" in target.read_text(encoding="utf-8")
