"""Load and validate the detection thresholds from a JSON config file.

The rules (R1 to R5) read their numbers from here, so a threshold can be
changed in config.json without editing any code.
"""

import json

# What each rule section must contain and what type each value must have.
# "int" values must be whole numbers greater than zero.
REQUIRED_SETTINGS = {
    "r1_failed_logins": {"threshold": "int", "window_seconds": "int"},
    "r2_success_after_failures": {
        "failed_threshold": "int",
        "window_seconds": "int",
        "success_within_seconds": "int",
    },
    "r3_privilege_change": {"enabled": "bool"},
    "r4_request_burst": {"threshold": "int", "window_seconds": "int"},
    "r5_access_denied": {"threshold": "int", "window_seconds": "int"},
}


class ConfigError(Exception):
    """Raised when the config file is missing, unreadable or has bad values."""


def load_config(path):
    """Read the JSON file at `path`, check it, and return it as a dictionary."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            config = json.load(f)
    except FileNotFoundError:
        raise ConfigError(f"Config file not found: {path}")
    except json.JSONDecodeError as error:
        raise ConfigError(f"Config file {path} is not valid JSON: {error}")
    except OSError as error:
        raise ConfigError(f"Cannot read config file {path}: {error}")

    validate_config(config)
    return config


def validate_config(config):
    """Check that every rule section and every setting is present and valid."""
    if not isinstance(config, dict):
        raise ConfigError("Config must be a JSON object with one section per rule")

    for section, settings in REQUIRED_SETTINGS.items():
        if section not in config:
            raise ConfigError(f"Missing section: {section}")
        if not isinstance(config[section], dict):
            raise ConfigError(f"Section {section} must be a JSON object")

        for name, kind in settings.items():
            if name not in config[section]:
                raise ConfigError(f"Missing setting: {section}.{name}")
            value = config[section][name]

            if kind == "bool":
                if not isinstance(value, bool):
                    raise ConfigError(f"{section}.{name} must be true or false")
            else:
                # bool is a kind of int in Python, so exclude it explicitly.
                if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                    raise ConfigError(
                        f"{section}.{name} must be a whole number greater than 0"
                    )


if __name__ == "__main__":
    # Quick manual check: python src/loganalyzer/config.py config.json
    import sys

    config_path = sys.argv[1] if len(sys.argv) > 1 else "config.json"
    try:
        loaded = load_config(config_path)
    except ConfigError as error:
        print(f"Config error: {error}")
        sys.exit(1)
    print("Config loaded and valid.")
    for rule, settings in loaded.items():
        print(f"  {rule}: {settings}")
