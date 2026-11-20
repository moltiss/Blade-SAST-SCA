import html


def cell(value):
    return html.escape(str(value), quote=False).replace('|', '\\|').replace('\n', ' ').replace('\r', ' ')


def row(*values):
    return '| ' + ' | '.join(map(cell, values)) + ' |'


def render(report):
    sca = report['sca']
    rows = ['# SAST/SCA scan — stage 3', '', f"Scanned source files: {report['source_files']}",
            f"SCA status: {sca['status']}; checked: {sca['checked']}/{len(sca['dependencies'])}",
            f"OSV sources: online={sca['sources']['online']}, cache={sca['sources']['cache']}", '',
            '## SAST findings', '', '| Severity | Rule | Location | Finding | CWE | Snippet |', '|---|---|---|---|---|---|']
    for f in report['findings']:
        if f['type'] == 'SAST':
            rows.append(row(f['severity'],f['rule'],f"{f['file']}:{f['line']}:{f['column']}",f['title'],f['cwe'],f['snippet']))
    rows += ['', '## SCA findings', '', '| Severity | Package | Version | Advisory | Candidate fix | Severity source |', '|---|---|---|---|---|---|']
    for f in report['findings']:
        if f['type'] == 'SCA':
            rows.append(row(f['severity'], f['package'],f['version'],f['id']+' '+', '.join(f['aliases']),f['recommended_version'] or 'Not listed',f['severity_source']))
    rows += ['', '## Dependencies', '', '| Ecosystem | Package | Version | Source | Scope |', '|---|---|---|---|---|']
    for d in sca['dependencies']:
        rows.append(row(d['ecosystem'],d['package'],d['version'],d['file'],d['scope']))
    rows += ['', '## Errors', '', f"Errors: {len(report['errors'])}"]
    for e in report['errors']:
        rows.append('- '+cell(e['file'])+': '+cell(e['error']))
    rows += ['', 'Candidate fixes refer to individual advisories; re-scan before upgrading.', f"Exit code: {report['exit_code']}"]
    return '\n'.join(rows)
