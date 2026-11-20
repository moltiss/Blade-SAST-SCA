"""Read project file names without importing or executing project code."""
from pathlib import Path
from pathspec import GitIgnoreSpec

SOURCE_SUFFIXES = {".py", ".js", ".mjs", ".cjs"}
MANIFEST_NAMES = {"requirements.txt", "requirements-dev.txt", "package.json", "package-lock.json"}


def iter_files(root: Path, exclusions=()):
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Scan path must be a directory")
    configured = GitIgnoreSpec.from_lines(exclusions)

    def ignored(path, is_dir, specs):
        rel = path.relative_to(root).as_posix() + ("/" if is_dir else "")
        if configured.match_file(rel):
            return True
        result = False
        for base, spec in specs:
            local = path.relative_to(base).as_posix() + ("/" if is_dir else "")
            match = spec.check_file(local).include
            if match is not None:
                result = match
        return result

    def walk(folder, specs):
        ignore_file = folder / ".gitignore"
        if ignore_file.is_file() and not ignore_file.is_symlink():
            spec = GitIgnoreSpec.from_lines(ignore_file.read_text(encoding="utf-8-sig").splitlines())
            specs = [*specs, (folder, spec)]
        for path in sorted(folder.iterdir(), key=lambda p: p.name):
            # Avoid symlinks and Windows junctions that could leave the project.
            if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
                continue
            if not path.resolve().is_relative_to(root):
                continue
            is_dir = path.is_dir()
            if ignored(path, is_dir, specs):
                continue
            if is_dir:
                yield from walk(path, specs)
            elif path.is_file() and (path.suffix.lower() in SOURCE_SUFFIXES or path.name in MANIFEST_NAMES):
                yield path
    yield from walk(root, [])
