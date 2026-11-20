import argparse
import sys
from pathlib import Path
import yaml
from .config import LEVELS, load_config
from .walker import iter_files, MANIFEST_NAMES
from .engine import scan_sources
from .parsers.dependencies import resolve
from . import sca
from .reporters import json as json_reporter, markdown


def main(argv=None):
    parser = argparse.ArgumentParser(prog="sastsca")
    sub = parser.add_subparsers(dest="action", required=True)
    scan = sub.add_parser("scan", help="Scan source code and dependencies")
    scan.add_argument("--path", required=True, type=Path)
    scan.add_argument("--format", choices=("json", "md"), default="json")
    scan.add_argument("--fail-on", choices=tuple(LEVELS))
    scan.add_argument("--config", type=Path, default=Path(".sastsca.yml"))
    scan.add_argument("--output", type=Path)
    scan.add_argument("--sast-only", action="store_true")
    scan.add_argument("--offline", action="store_true", help="Use only fresh local OSV cache")
    scan.add_argument("--cache-dir", type=Path, default=Path(".osv-cache"))
    scan.add_argument("--python-site-packages", type=Path, help="Read target environment metadata without importing code")
    args = parser.parse_args(argv)
    try:
        if not args.path.is_dir():
            raise ValueError("Scan path is not a directory")
        root = args.path.resolve()
        config = load_config(args.config, args.fail_on)
        files = list(iter_files(root, config["exclude"]))
        hits, errors, count = scan_sources(root, files, config)
        deps, checked, sources = [], 0, {"online": 0, "cache": 0}
        status = "skipped"
        if not args.sast_only:
            deps, dep_errors = resolve(root, files, args.python_site_packages)
            sca_hits, sca_errors, checked, sources = sca.scan(deps, args.cache_dir, args.offline)
            hits.extend(sca_hits)
            errors.extend(dep_errors + sca_errors)
            status = "incomplete" if dep_errors or sca_errors else ("complete" if deps else "no_dependencies")
        summary = {k: 0 for k in LEVELS}
        for hit in hits:
            summary[hit["severity"].lower()] += 1
        code = 2 if errors else int(any(summary[k] and LEVELS[k] >= LEVELS[config["fail_on"]] for k in LEVELS))
        report = {"stage": 3, "source_files": count, "manifests": [p.relative_to(root).as_posix() for p in files if p.name in MANIFEST_NAMES],
                  "summary": summary, "findings": hits, "errors": errors,
                  "sca": {"status": status, "dependencies": deps, "checked": checked, "sources": sources}, "fail_on": config["fail_on"], "exit_code": code}
        result = (json_reporter if args.format == "json" else markdown).render(report)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(result + "\n", encoding="utf-8")
        else:
            # JSON contains no secrets from the hardcoded-secret rule.
            print(result)
        return code
    except (OSError, ValueError, yaml.YAMLError, UnicodeError) as exc:
        print(f"sastsca: {exc}", file=sys.stderr)
        return 2
