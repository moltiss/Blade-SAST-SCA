"""SAST-002: Python AST analysis and basic JavaScript pattern matching."""
import ast
import re
from pathlib import PurePosixPath

RULE_ID = "SAST-002"
JS_PATTERN = re.compile(r'\b(?:eval|Function)\s*\(|\b(?:child_process\.)?exec(?:Sync)?\s*\(')


def name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return name(node.value) + "." + node.attr
    return ""


def finding(path, line, column, call, method):
    return {"type": "SAST", "rule": RULE_ID, "title": "Potential unsafe call",
            "severity": "High", "confidence": "High" if method == "AST" else "Medium",
            "cwe": "CWE-78" if any(x in call for x in ("system", "subprocess", "execSync", "child_process")) else "CWE-95",
            "file": path, "line": line, "column": column,
            "snippet": call + "(...) [arguments omitted]", "method": method,
            "recommendation": "Avoid dynamic code execution and shell commands with untrusted input."}


def check(path, text, tree=None):
    findings = []
    if PurePosixPath(path).suffix.lower() == ".py":
        # AST ignores strings and comments; imported aliases are resolved approximately.
        aliases = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for item in node.names:
                    if item.asname:
                        aliases[item.asname] = item.name
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for item in node.names:
                    aliases[item.asname or item.name] = node.module + "." + item.name
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            raw = name(node.func)
            parts = raw.split(".", 1)
            call = aliases.get(parts[0], parts[0]) + ("." + parts[1] if len(parts) == 2 else "")
            shell = call.startswith("subprocess.") and any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)
            if call in {"eval", "exec", "builtins.eval", "builtins.exec", "os.system", "os.popen"} or shell:
                # Python AST column is a UTF-8 byte offset; convert to character position.
                source = text.splitlines()[node.lineno - 1]
                col = len(source.encode("utf-8")[:node.col_offset].decode("utf-8")) + 1
                findings.append(finding(path, node.lineno, col, call, "AST"))
    else:
        for i, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith("//"):
                continue
            for match in JS_PATTERN.finditer(line):
                findings.append(finding(path, i, match.start() + 1, match.group().rstrip("( "), "regex"))
    return findings
