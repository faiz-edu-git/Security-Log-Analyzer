from loganalyzer.main import main

HEADER = "timestamp,source,event_type,username,source_ip,message\n"


def test_summary_lists_every_rule_and_severity_even_with_no_alerts(tmp_path, capsys):
    log = tmp_path / "quiet.csv"
    log.write_text(
        HEADER + "2026-11-15 09:00:01,auth-server,login_success,ali,10.0.0.5,ok\n",
        encoding="utf-8",
    )
    code = main(["--input", str(log), "--config", "config.json",
                 "--db", str(tmp_path / "o.db")])
    out = capsys.readouterr().out
    assert code == 0
    assert "Alerts: 0" in out
    for line in ("  High: 0", "  Medium: 0", "  Low: 0",
                 "  R1: 0", "  R2: 0", "  R3: 0", "  R4: 0", "  R5: 0"):
        assert line in out
        