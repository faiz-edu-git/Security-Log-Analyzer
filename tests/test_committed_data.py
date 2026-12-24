import csv
from pathlib import Path

from loganalyzer.generate_logs import generate, write_files

ROOT = Path(__file__).resolve().parent.parent


def read_text(path):
    """Read a file and make the line endings the same (LF)."""
    text = Path(path).read_text(encoding="utf-8")
    return text.replace("\r\n", "\n")


def test_committed_files_match_the_generator(tmp_path):
    rows, labels = generate()
    log_path = tmp_path / "logs.csv"
    label_path = tmp_path / "labels.csv"
    write_files(rows, labels, str(log_path), str(label_path))

    assert read_text(ROOT / "data" / "synthetic_logs.csv") == read_text(log_path)
    assert read_text(ROOT / "data" / "labels.csv") == read_text(label_path)


def test_committed_labels_have_the_expected_counts():
    with open(ROOT / "data" / "labels.csv", newline="", encoding="utf-8") as f:
        kinds = [row["kind"] for row in csv.DictReader(f)]

    assert kinds.count("alert") == 28
    assert kinds.count("no_alert") == 22
    assert kinds.count("malformed") == 6
    assert len(kinds) == 56