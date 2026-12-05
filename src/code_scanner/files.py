"""Find the project's files, skip junk, and fingerprint them so unchanged files are never re-scanned."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pathspec

from .config import CODESCAN_DIR, Config

DEFAULT_SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", CODESCAN_DIR, "node_modules", "bower_components", "jspm_packages",
    "vendor", "third_party", "dist", "build", "out", "target", ".next", ".nuxt", ".svelte-kit",
    ".output", ".turbo", ".parcel-cache", "coverage", ".nyc_output", "__pycache__", ".venv", "venv",
    ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".gradle", ".idea", "Pods",
    "Carthage", "DerivedData", ".terraform", ".serverless", ".cache", "site-packages", ".eggs",
    ".dart_tool", ".pub-cache", "elm-stuff", "_build", "deps", ".bundle", ".yarn", ".pnpm-store",
})

# Files the dependency scanners read. They may be large, so they bypass the size limit.
MANIFEST_NAMES = frozenset({
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
    "package.json", "requirements.txt", "Pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock",
    "pyproject.toml", "setup.py", "setup.cfg", "go.mod", "go.sum", "Cargo.lock", "Cargo.toml",
    "composer.lock", "composer.json", "Gemfile.lock", "Gemfile", "pom.xml", "build.gradle",
    "build.gradle.kts", "gradle.lockfile", "buildscript-gradle.lockfile", "mix.lock",
    "pubspec.lock", "packages.lock.json", "conan.lock", "renv.lock", "Package.resolved",
    "Podfile.lock", "deps.json", "packages.config",
})
_REQ_RE = re.compile(r"^requirements[\w.-]*\.(txt|in)$", re.I)

IAC_SUFFIXES = (".tf", ".tf.json", ".tfvars", ".hcl", ".yaml", ".yml", ".json", ".bicep", ".template")
_DOCKER_RE = re.compile(r"(^|[./-])(dockerfile|containerfile)([./-]|$)", re.I)

_TEST_RE = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs|testdata|test_data|fixtures?|mocks?|e2e|cypress)(/|$)"
    r"|(^|/)test_[^/]*\.py$|_test\.(go|py|rb|exs?)$|\.(test|spec)\.[cm]?[jt]sx?$|Tests?\.(java|cs|kt)$",
    re.I,
)
_MINIFIED_RE = re.compile(r"\.min\.(js|css|mjs)$|[.-]bundle\.js$|\.map$", re.I)

LANG_BY_EXT = {
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".vue": "javascript", ".svelte": "javascript",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".groovy": "java",
    ".go": "go", ".rs": "rust", ".rb": "ruby", ".php": "php", ".cs": "csharp",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp",
    ".swift": "swift", ".m": "c", ".mm": "cpp", ".dart": "dart",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell",
}


def is_manifest(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name in MANIFEST_NAMES or bool(_REQ_RE.match(name))


def is_iac(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return bool(_DOCKER_RE.search(name)) or name.lower().endswith(IAC_SUFFIXES)


def is_test_path(path: str) -> bool:
    return bool(_TEST_RE.search(path))


def language_of(path: str) -> str | None:
    return LANG_BY_EXT.get(os.path.splitext(path)[1].lower())


@dataclass
class FileInfo:
    size: int
    mtime: float
    hash: str
    binary: bool = False
    minified: bool = False


def _user_spec(cfg: Config) -> pathspec.PathSpec | None:
    return pathspec.PathSpec.from_lines("gitwildmatch", cfg.skip) if cfg.skip else None


def _git_files(root: Path) -> list[str] | None:
    if not shutil.which("git"):
        return None
    try:
        inside = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
            capture_output=True, text=True, timeout=20,
        )
        if inside.returncode != 0 or inside.stdout.strip() != "true":
            return None
        res = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "-co", "--exclude-standard"],
            capture_output=True, timeout=120,
        )
        if res.returncode != 0:
            return None
    except (OSError, subprocess.SubprocessError):
        return None
    return [p for p in res.stdout.decode("utf-8", "replace").split("\0") if p]


def _walk_files(root: Path) -> list[str]:
    ignore = None
    gi = root / ".gitignore"
    if gi.is_file():
        try:
            ignore = pathspec.PathSpec.from_lines("gitwildmatch", gi.read_text(encoding="utf-8", errors="replace").splitlines())
        except Exception:
            ignore = None
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir = "" if rel_dir == "." else rel_dir.replace(os.sep, "/") + "/"
        dirnames[:] = [
            d for d in dirnames
            if d not in DEFAULT_SKIP_DIRS and not (ignore and ignore.match_file(rel_dir + d + "/"))
        ]
        for f in filenames:
            rel = rel_dir + f
            if ignore and ignore.match_file(rel):
                continue
            out.append(rel)
    return out


def discover(root: Path, cfg: Config) -> list[str]:
    """All candidate files (relative, forward slashes), before content checks."""
    files = _git_files(root)
    if files is None:
        files = _walk_files(root)
    spec = _user_spec(cfg)
    out = []
    for rel in files:
        rel = rel.replace(os.sep, "/")
        parts = rel.split("/")
        if any(p in DEFAULT_SKIP_DIRS for p in parts[:-1]):
            continue
        if spec and spec.match_file(rel):
            continue
        out.append(rel)
    return sorted(set(out))


def snapshot(root: Path, cfg: Config, previous: dict[str, FileInfo]) -> tuple[dict[str, FileInfo], dict[str, int]]:
    """Fingerprint every file. Re-hashes only files whose size or modified-time changed."""
    max_bytes = cfg.max_file_kb * 1024
    result: dict[str, FileInfo] = {}
    skipped = {"too_large": 0, "unreadable": 0}
    for rel in discover(root, cfg):
        full = root / rel
        try:
            if full.is_symlink() or not full.is_file():
                continue
            st = full.stat()
        except OSError:
            skipped["unreadable"] += 1
            continue
        limit = 50 * 1024 * 1024 if is_manifest(rel) else max_bytes
        if st.st_size > limit:
            skipped["too_large"] += 1
            continue
        prev = previous.get(rel)
        if prev and prev.size == st.st_size and prev.mtime == st.st_mtime:
            result[rel] = prev
            continue
        try:
            data = full.read_bytes()
        except OSError:
            skipped["unreadable"] += 1
            continue
        binary = b"\0" in data[:8192]
        minified = bool(_MINIFIED_RE.search(rel))
        if not binary and not minified and rel.lower().endswith((".js", ".css", ".mjs", ".cjs")):
            head = data[:20000]
            lines = head.count(b"\n") + 1
            if len(head) / lines > 400:  # very long lines = minified/bundled code
                minified = True
        result[rel] = FileInfo(
            size=st.st_size,
            mtime=st.st_mtime,
            hash=hashlib.sha1(data).hexdigest(),
            binary=binary,
            minified=minified,
        )
    return result, skipped
