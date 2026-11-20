"""Parse source and apply independent rules."""
import ast
import re
import tokenize
from .rules import RULES
from .walker import SOURCE_SUFFIXES

SUPPRESSION = re.compile(r"(?:#|//)\s*(?:nosec\b|sast-ignore(?:\s+(SAST-\d+))?\b)", re.I)


def scan_sources(root, files, config):
    findings, errors = [], []
    count = 0
    for file in files:
        if file.suffix.lower() not in SOURCE_SUFFIXES:
            continue
        rel = file.relative_to(root).as_posix()
        count += 1
        try:
            if file.suffix.lower() == ".py":
                with tokenize.open(file) as stream:
                    text = stream.read()
                tree = ast.parse(text, filename=rel)
            else:
                text = file.read_text(encoding="utf-8-sig")
                tree = None
            lines = text.splitlines()
            for rule in RULES:
                if not config["rules"].get(rule.RULE_ID, True):
                    continue
                for hit in rule.check(rel, text, tree):
                    marker = SUPPRESSION.search(lines[hit["line"] - 1])
                    if marker and (marker.group(1) is None or marker.group(1).upper() == hit["rule"]):
                        continue
                    findings.append(hit)
        except (OSError, UnicodeError, SyntaxError, ValueError) as exc:
            errors.append({"file": rel, "error": type(exc).__name__, "line": getattr(exc, "lineno", None)})
    findings.sort(key=lambda f: (f["file"], f["line"], f["column"], f["rule"]))
    return findings, errors, count
