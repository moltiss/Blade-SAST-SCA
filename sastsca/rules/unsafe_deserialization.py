"""Detect risky deserializers; input trust must be assessed manually."""
import ast
import re
from ._common import aliases_for, resolve, column, hit

RULE_ID = "SAST-004"
JS = re.compile(r"\b(?:serialize\.unserialize|nodeSerialize\.unserialize|yaml\.unsafeLoad)\s*\(")


def finding(path, line, col, method, call):
    return hit(RULE_ID, "Potential unsafe deserialization", "High", "CWE-502", path, line, col,
               call + "(...) [arguments omitted]", method,
               "Do not deserialize untrusted data with unsafe loaders; prefer validated JSON or safe_load.")


def check(path, text, tree=None):
    if tree is not None:
        aliases = aliases_for(tree)
        result = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            call = resolve(node.func, aliases)
            unsafe = call in {"pickle.load", "pickle.loads", "_pickle.load", "_pickle.loads", "dill.load", "dill.loads", "yaml.unsafe_load", "yaml.unsafe_load_all"}
            if call in {"yaml.load", "yaml.load_all"}:
                loader = next((k.value for k in node.keywords if k.arg == "Loader"), node.args[1] if len(node.args)>1 else None)
                unsafe = resolve(loader, aliases) not in {"yaml.SafeLoader", "yaml.CSafeLoader"}
            if unsafe:
                result.append(finding(path, node.lineno, column(text,node), "AST", call))
        return result
    return [finding(path,i,m.start()+1,"regex",m.group().rstrip("( ")) for i,line in enumerate(text.splitlines(),1)
            if not line.lstrip().startswith("//") for m in JS.finditer(line)]
