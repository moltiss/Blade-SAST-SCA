def cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ").replace("<", "&lt;")


def render(report):
    rows = ["# SAST/SCA scan — stage 1", "", "SCA is not implemented in this stage.", "",
            f"Scanned source files: {report['source_files']}", "",
            "| Severity | Rule | Location | Finding |", "|---|---|---|---|"]
    for f in report["findings"]:
        rows.append("| " + " | ".join(map(cell, (f['severity'], f['rule'], f"{f['file']}:{f['line']}:{f['column']}", f['title']))) + " |")
    rows += ["", f"Errors: {len(report['errors'])}", f"Exit code: {report['exit_code']}"]
    return "\n".join(rows)
