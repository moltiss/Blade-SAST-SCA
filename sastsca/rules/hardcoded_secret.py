"""SAST-001: lexical detector; secret values never appear in this rule's snippet."""
import re

RULE_ID = "SAST-001"
PATTERN = re.compile(r'''(?i)\b([\w]*(?:password|passwd|secret|token|api_key|apikey)[\w]*)\s*[:=]\s*(["'])([^"'\r\n]{4,})\2''')
PLACEHOLDERS = {"none", "null", "changeme", "placeholder", "your_password", "your_token", "your_api_key"}


def check(path, text, tree=None):
    findings = []
    for line_no, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(("#", "//")):
            continue
        for match in PATTERN.finditer(line):
            if match.group(3).lower() in PLACEHOLDERS:
                continue
            findings.append({"type": "SAST", "rule": RULE_ID, "title": "Potential hardcoded secret",
                             "severity": "High", "cwe": "CWE-798", "confidence": "Medium",
                             "file": path, "line": line_no, "column": match.start() + 1,
                             "snippet": f'{match.group(1)} = "[REDACTED]"',
                             "recommendation": "Use an environment variable or protected secret storage."})
    return findings
