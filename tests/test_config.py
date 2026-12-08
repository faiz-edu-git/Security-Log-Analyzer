from pathlib import Path

from loganalyzer.config import load_config

ROOT = Path(__file__).resolve().parent.parent


def test_real_config_loads():
    config = load_config(str(ROOT / "config.json"))
    assert config["r4_request_burst"]["threshold"] == 8


def test_sample_config_loads_and_has_small_thresholds():
    config = load_config(str(ROOT / "config_sample.json"))
    assert config["r1_failed_logins"]["threshold"] == 3
    assert config["r5_access_denied"]["threshold"] == 2