"""Resolve declared versions; never import or install target dependencies."""
import json
import re
from importlib.metadata import distributions
from packaging.requirements import Requirement, InvalidRequirement
from packaging.utils import canonicalize_name
from packaging.version import Version, InvalidVersion
from semver import Version as SemVersion


def version_key(ecosystem, value):
    return Version(value) if ecosystem == 'PyPI' else SemVersion.parse(value)


def resolve(root, files, site_packages=None):
    deps, errors = [], []
    installed = {}
    if site_packages is not None:
        if not site_packages.is_dir():
            raise ValueError('Python site-packages path is not a directory')
        for dist in distributions(path=[str(site_packages)]):
            name = dist.metadata.get('Name')
            if name and dist.version:
                installed.setdefault(canonicalize_name(name), set()).add(dist.version)
    def add(name, version, ecosystem, source, line=None, scope='direct'):
        try:
            version_key(ecosystem, version)
        except (ValueError, TypeError):
            errors.append({'file': source, 'line': line, 'error': f'Unresolved version: {name}'})
            return
        deps.append(dict(package=name, version=version, ecosystem=ecosystem,
                         file=source, line=line, scope=scope))
    for path in files:
        source = path.relative_to(root).as_posix()
        try:
            if path.name in ('requirements.txt', 'requirements-dev.txt'):
                for lineno, raw in enumerate(path.read_text(encoding='utf-8-sig').splitlines(), 1):
                    line = re.split(r'\s+#', raw, maxsplit=1)[0].strip()
                    if not line or line.startswith('#'):
                        continue
                    try:
                        req = Requirement(line)
                    except InvalidRequirement:
                        errors.append({'file': source, 'line': lineno, 'error': 'Unsupported requirements entry (includes, URLs or pip options need manual resolution)'})
                        continue
                    if req.marker and not req.marker.evaluate():
                        continue
                    name = canonicalize_name(req.name)
                    spec = list(req.specifier)
                    exact = len(spec) == 1 and spec[0].operator == '==' and '*' not in spec[0].version and not req.url
                    versions = installed.get(name, set())
                    if exact:
                        add(name, spec[0].version, 'PyPI', source, lineno)
                    elif not req.url and len(versions) == 1 and req.specifier.contains(next(iter(versions)), prereleases=True):
                        add(name, next(iter(versions)), 'PyPI', source, lineno)
                    else:
                        errors.append({'file': source, 'line': lineno, 'error': f'Unresolved version: {name}; pin it or supply target site-packages'})
            elif path.name == 'package.json':
                manifest = json.loads(path.read_text(encoding='utf-8-sig'))
                if not isinstance(manifest, dict):
                    raise ValueError('Invalid package manifest')
                lock = path.with_name('package-lock.json')
                # Honor the same file-walker exclusions for lock files.
                lock_data = json.loads(lock.read_text(encoding='utf-8-sig')) if lock in files else {}
                for group in ('dependencies', 'devDependencies', 'optionalDependencies'):
                    entries = manifest.get(group, {})
                    if not isinstance(entries, dict):
                        raise ValueError('Invalid npm dependency mapping')
                    for name, declared in entries.items():
                        if not isinstance(declared, str):
                            raise ValueError('Invalid npm dependency version')
                        if declared.startswith(('npm:', 'file:', 'link:', 'workspace:', 'git', 'http:', 'https:', 'github:')) or '/' in declared:
                            errors.append({'file': source, 'error': f'Unsupported npm dependency source: {name}'})
                            continue
                        # Only use a lock if the root declaration agrees; no speculative range selection.
                        packages = lock_data.get('packages', {})
                        root_entry = packages.get('', {})
                        record = packages.get('node_modules/' + name, {})
                        if root_entry.get(group, {}).get(name) == declared and not record.get('link'):
                            version = record.get('version', declared)
                        else:
                            version = declared
                        add(name, version, 'npm', source)
        except (OSError, UnicodeError, ValueError, TypeError, AttributeError, InvalidVersion) as exc:
            errors.append({'file': source, 'error': f'Dependency manifest error: {type(exc).__name__}'})
    if site_packages is not None:
        for name, versions in sorted(installed.items()):
            for version in sorted(versions):
                if not any(d['ecosystem']=='PyPI' and d['package']==name and d['version']==version for d in deps):
                    add(name, version, 'PyPI', '<target site-packages>', scope='installed')
    return deps, errors
