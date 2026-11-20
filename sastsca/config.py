from pathlib import Path
from .rules import RULES
import yaml

LEVELS = {"low": 1, "medium": 2, "high": 3, "critical": 4}
DEFAULT_EXCLUDES = [".git/", ".venv/", "venv/", "__pycache__/", "node_modules/",
                    "build/", "dist/", "release/", "storage/", "logs/", ".cache/",
                    ".osv-cache/", ".pytest_cache/", ".hypothesis/", "htmlcov/"]


def load_config(path: Path, fail_on=None):
    # Config is selected explicitly or read from the analyzer's working directory.
    data = yaml.safe_load(path.read_text(encoding="utf-8-sig")) if path.exists() else {}
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError("Config must be a YAML mapping")
    rules = data.get("rules", {})
    excludes = data.get("exclude", [])
    level = fail_on or data.get("fail_on", "high")
    if not isinstance(level, str) or level.lower() not in LEVELS:
        raise ValueError("Invalid fail_on severity")
    if not isinstance(rules, dict) or any(type(v) is not bool for v in rules.values()):
        raise ValueError("rules must map rule IDs to booleans")
    if set(rules) - {rule.RULE_ID for rule in RULES}:
        raise ValueError("Unknown rule ID in config")
    if not isinstance(excludes, list) or any(not isinstance(v, str) for v in excludes):
        raise ValueError("exclude must be a list of gitignore-style patterns")
    return {"fail_on": level.lower(), "rules": rules,
            "exclude": DEFAULT_EXCLUDES + excludes}
