"""Helpers for syntactic rules. No target code is executed."""
import ast


def qualified_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return qualified_name(node.value) + "." + node.attr
    return ""


def aliases_for(tree):
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.asname:
                    aliases[item.asname] = item.name
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for item in node.names:
                aliases[item.asname or item.name] = node.module + "." + item.name
    return aliases


def resolve(node, aliases):
    raw = qualified_name(node)
    first, dot, rest = raw.partition(".")
    return aliases.get(first, first) + dot + rest


def column(text, node):
    source = text.splitlines()[node.lineno - 1]
    return len(source.encode("utf-8")[:node.col_offset].decode("utf-8")) + 1


def hit(rule, title, severity, cwe, path, line, col, snippet, method, recommendation, confidence="Medium"):
    return dict(type="SAST", rule=rule, title=title, severity=severity, cwe=cwe,
                confidence=confidence, file=path, line=line, column=col,
                snippet=snippet, method=method, recommendation=recommendation)
