import pytest

from loganalyzer.main import main

HEADER = "timestamp,source,event_type,username,source_ip,message\n"


@pytest.mark.parametrize("name, text", [
    ("empty.csv", ""),
    ("header_only.csv", HEADER),
    ("empty.json", "[]"),
])
def test_input_without_log_lines_gives_a_warning(tmp_path, capsys, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    code = main(["--input", str(path), "--config", "config.json",
                 "--db", str(tmp_path / "o.db")])
    captured = capsys.readouterr()
    assert code == 0
    assert "has no log lines" in captured.err
    assert "Alerts: 0" in captured.out


def test_input_with_log_lines_gives_no_such_warning(tmp_path, capsys):
    code = main(["--input", "docs/sample_logs.csv", "--config", "config.json",
                 "--db", str(tmp_path / "o.db")])
    assert code == 0
    assert "has no log lines" not in capsys.readouterr().err