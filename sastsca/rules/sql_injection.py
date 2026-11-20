"""Detect potentially unsafe SQL construction at call sites (no taint tracking)."""
import ast
import re
from ._common import column, hit, qualified_name

RULE_ID = "SAST-003"
SQL = re.compile(r"\b(?:select|insert|update|delete|replace|where|from|drop|alter|create|values)\b", re.I)
JS = re.compile(r"\b(?:query|execute|exec)\s*\(\s*(?:`[^`\n]*\$\{|(?:\"[^\"\n]*\"|'[^'\n]*')\s*\+)")


def dynamic_sql(node):
    # This is a heuristic: flag dynamically constructed SQL, not just any variable.
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not (isinstance(node.op, ast.Add) and all(isinstance(x, ast.Constant) and isinstance(x.value, str) for x in (node.left, node.right)))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {"format", "format_map"}:
        return True
    return False


def finding(path, line, col, method):
    return hit(RULE_ID, "Potential SQL injection", "High", "CWE-89", path, line, col,
               "SQL call with dynamically constructed query [arguments omitted]", method,
               "Use parameterized queries; allowlist dynamic identifiers.")


def check(path, text, tree=None):
    if tree is not None:
        result = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            if qualified_name(node.func).split(".")[-1] not in {"execute", "executemany", "executescript", "query"}:
                continue
            query = node.args[0]
            if dynamic_sql(query) and any(isinstance(n, ast.Constant) and isinstance(n.value, str) and SQL.search(n.value) for n in ast.walk(query)):
                result.append(finding(path, node.lineno, column(text, node), "AST"))
        return result
    return [finding(path, i, m.start()+1, "regex") for i, line in enumerate(text.splitlines(), 1)
            if not line.lstrip().startswith("//") for m in JS.finditer(line) if SQL.search(line)]
