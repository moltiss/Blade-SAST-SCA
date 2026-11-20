"""OSV version queries, bounded local cache, advisory-specific remediation."""
import hashlib
import json
import math
import time
from pathlib import Path
from urllib.request import Request, urlopen
from .parsers.dependencies import version_key
from packaging.utils import canonicalize_name

URL = 'https://api.osv.dev/v1/query'
TTL = 86400


def _validate(data):
    if not isinstance(data, dict) or not isinstance(data.get('vulns', []), list):
        raise ValueError('Invalid OSV response')
    if 'error' in data or 'code' in data or not set(data).issubset({'vulns', 'next_page_token'}):
        raise ValueError('Unexpected OSV response')
    if any(not isinstance(v, dict) or not isinstance(v.get('id'), str) or not v['id'] for v in data.get('vulns', [])):
        raise ValueError('Invalid OSV advisory')
    return data


def _post(payload):
    req = Request(URL, data=json.dumps(payload).encode(), headers={'Content-Type':'application/json','User-Agent':'blade-sastsca/0.3'}, method='POST')
    with urlopen(req, timeout=15) as response:
        raw = response.read(16 * 1024 * 1024 + 1)
        if len(raw) > 16 * 1024 * 1024:
            raise ValueError('OSV response too large')
    return _validate(json.loads(raw))


def query(dep, cache_dir, offline=False):
    payload = {'package': {'name': dep['package'], 'ecosystem': dep['ecosystem']}, 'version': dep['version']}
    key = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    path = cache_dir / (key + '.json')
    if path.is_file():
        try:
            cached = json.loads(path.read_text(encoding='utf-8'))
            age = time.time() - cached['fetched_at']
            if cached['query'] == payload and 0 <= age <= TTL:
                return _validate(cached['response']).get('vulns', []), 'cache'
        except (OSError, ValueError, TypeError, KeyError):
            pass
    if offline:
        raise ValueError('No valid fresh OSV cache entry')
    vulns, tokens = {}, set()
    page = dict(payload)
    while True:
        result = _post(page)
        for record in result.get('vulns', []):
            vulns[record['id']] = record
        token = result.get('next_page_token')
        if not token:
            break
        if not isinstance(token, str) or token in tokens or len(tokens) >= 100:
            raise ValueError('OSV pagination incomplete')
        tokens.add(token)
        page['page_token'] = token
    cache_dir.mkdir(parents=True, exist_ok=True)
    # Each entry covers the full paginated response, including empty results.
    import tempfile
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=cache_dir, delete=False) as stream:
        temp = Path(stream.name)
        json.dump({'query':payload,'fetched_at':time.time(),'response':{'vulns':list(vulns.values())}}, stream)
    try:
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)
    return list(vulns.values()), 'online'


def cvss3(vector):
    # CVSS 3.x base score. Unsupported vectors remain unknown, never silently low.
    try:
        prefix, *parts = vector.split('/')
        if prefix not in ('CVSS:3.0', 'CVSS:3.1'):
            return None
        m = dict(p.split(':', 1) for p in parts)
        scope = m['S']
        if scope not in ('U','C'):
            return None
        av = {'N':.85,'A':.62,'L':.55,'P':.2}[m['AV']]
        ac = {'L':.77,'H':.44}[m['AC']]
        pr = ({'N':.85,'L':.62,'H':.27} if scope=='U' else {'N':.85,'L':.68,'H':.5})[m['PR']]
        ui = {'N':.85,'R':.62}[m['UI']]
        weights = {'H':.56,'L':.22,'N':0}
        isc = 1-math.prod(1-weights[m[k]] for k in ('C','I','A'))
        impact = 6.42*isc if scope=='U' else 7.52*(isc-.029)-3.25*(isc-.02)**15
        if impact <= 0:
            return 0.0
        total = (impact+8.22*av*ac*pr*ui)*(1 if scope=='U' else 1.08)
        return math.ceil(min(10,total)*10-1e-9)/10
    except (KeyError, ValueError, TypeError, AttributeError):
        return None


def finding(dep, vuln):
    ecosystem, name = dep['ecosystem'], dep['package']
    def same(affected):
        package = affected.get('package', {})
        other = package.get('name', '')
        return package.get('ecosystem') == ecosystem and (canonicalize_name(other)==canonicalize_name(name) if ecosystem=='PyPI' else other==name)
    affected = [a for a in vuln.get('affected', []) if same(a)]
    labels, scores, fixes = [], [], []
    levels = {'LOW':1,'MODERATE':2,'MEDIUM':2,'HIGH':3,'CRITICAL':4}
    for obj in [vuln, *affected]:
        label = obj.get('database_specific', {}).get('severity')
        if isinstance(label, str) and label.upper() in levels:
            labels.append(levels[label.upper()])
        for severity in obj.get('severity', []):
            if severity.get('type') == 'CVSS_V3':
                score = cvss3(severity.get('score', ''))
                if score is not None:
                    scores.append(score)
                    labels.append(4 if score>=9 else 3 if score>=7 else 2 if score>=4 else 1)
    current = version_key(ecosystem, dep['version'])
    # Report only listed fixes after current version; not a guarantee against other advisories.
    for a in affected:
        for r in a.get('ranges', []):
            if r.get('type') not in ('ECOSYSTEM', 'SEMVER'):
                continue
            for event in r.get('events', []):
                fixed = event.get('fixed')
                if fixed:
                    try:
                        if version_key(ecosystem, fixed) > current:
                            fixes.append(fixed)
                    except (ValueError, TypeError):
                        pass
    fixes = sorted(set(fixes), key=lambda x:version_key(ecosystem,x))
    severity = {1:'Low',2:'Medium',3:'High',4:'Critical'}[max(labels,default=3)]
    return {**dep, 'type':'SCA','rule':'SCA-001','id':vuln['id'],
            'aliases':vuln.get('aliases', []),'severity':severity,
            'severity_source':'OSV CVSS v3 / advisory labels' if labels else 'unknown; conservative High policy',
            'cvss_v3':max(scores,default=None),'fixed_versions':fixes,
            'recommended_version':fixes[0] if fixes else None,
            'title':vuln.get('summary') or vuln['id'],
            'recommendation':'Candidate fix for this advisory only; re-scan the selected version.' if fixes else 'No applicable fixed version listed; consult advisory.',
            'url':'https://osv.dev/vulnerability/'+vuln['id']}


def scan(deps, cache_dir, offline=False):
    findings, errors, checked, sources = [], [], 0, {'online':0,'cache':0}
    queries = {}
    for dep in deps:
        key = (dep['ecosystem'],dep['package'],dep['version'])
        try:
            if key not in queries:
                queries[key] = query(dep, cache_dir, offline)
            records, source = queries[key]
            hits = [finding(dep, v) for v in records if not v.get('withdrawn')]
            findings.extend(hits)
            checked += 1
            sources[source] += 1
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            errors.append({'file':dep['file'],'line':dep['line'],'error':f'OSV check failed for {dep["package"]} {dep["version"]}: {type(exc).__name__}'})
    return findings, errors, checked, sources
