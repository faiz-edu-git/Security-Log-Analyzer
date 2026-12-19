import pytest

from loganalyzer.benchmark import benchmark, format_report, main
from loganalyzer.config import load_config


def test_benchmark_runs_and_the_alerts_match_the_labels():
    results = benchmark([500, 1000], 2, load_config("config.json"))
    assert len(results) == 2
    for row, size in zip(results, (500, 1000)):
        assert abs(row["lines"] - size) <= max(5, size // 500)
        assert row["alerts"] == row["expected_alerts"] == 28
        assert row["total_min"] <= row["total_median"]
        assert row["total_median"] > 0


def test_report_is_a_markdown_table_with_one_row_per_size():
    results = benchmark([500], 1, load_config("config.json"))
    report = format_report(results, 1)
    assert report.startswith("# Performance")
    assert "| Lines | Parse | Rules |" in report
    assert report.count("\n| ") == 2  # header row and one data row
    assert "Warning" not in report


def test_report_warns_when_the_alert_count_is_wrong():
    results = benchmark([500], 1, load_config("config.json"))
    results[0]["alerts"] += 1
    assert "Warning" in format_report(results, 1)


def test_main_writes_the_report_file(tmp_path, capsys):
    out = tmp_path / "performance.md"
    main(["--sizes", "500", "--repeats", "1", "--out", str(out)])
    assert out.read_text(encoding="utf-8").startswith("# Performance")
    assert "Report written to" in capsys.readouterr().out


def test_main_rejects_sizes_that_are_too_small():
    with pytest.raises(SystemExit):
        main(["--sizes", "10"])