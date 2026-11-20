"""Detect weak hashes, with context-dependent risk (not all uses are security uses)."""
import ast
import re
from ._common import aliases_for, resolve, column, hit

RULE_ID = "SAST-005"
JS = re.compile(r'''\b(?:createHash|createHmac)\s*\(\s*["'](?:md5|sha-?1)["']|\b(?:CryptoJS\.)?(?:MD5|SHA1)\s*\(''', re.I)


def finding(path, line, col, method):
    return hit(RULE_ID, "Weak cryptographic hash", "Medium", "CWE-327", path, line, col,
               "MD5 or SHA-1 call [arguments omitted]", method,
               "For security-sensitive hashing use SHA-256 or stronger; for passwords use a password KDF.")


def check(path, text, tree=None):
    if tree is not None:
        aliases = aliases_for(tree)
        result = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            call = resolve(node.func, aliases)
            weak = call in {"hashlib.md5", "hashlib.sha1"}
            if call == "hashlib.new":
                arg = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "name"), None)
                weak = isinstance(arg, ast.Constant) and isinstance(arg.value,str) and arg.value.lower() in {"md5","sha1","sha-1"}
            if weak:
                result.append(finding(path,node.lineno,column(text,node),"AST"))
        return result
    return [finding(path,i,m.start()+1,"regex") for i,line in enumerate(text.splitlines(),1)
            if not line.lstrip().startswith("//") for m in JS.finditer(line)]
