"""What every scanner adapter ("engine") looks like, plus shared helpers."""

from __future__ import annotations

import contextlib
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from ..config import Config
from ..files import FileInfo
from ..models import Finding, line_hash

log = logging.getLogger(__name__)


class EngineError(Exception):
    """An engine could not run. The message is shown to the user, so keep it short."""


@dataclass
class RunContext:
    root: Path
    cfg: Config
    files: dict[str, FileInfo]
    timeout: int
    notes: list[str] = field(default_factory=list)  # warnings shown in the scan summary

    @contextlib.contextmanager
    def stage(self, rel_paths: list[str], name: str = "stage") -> Iterator[Path]:
        """A temp folder holding exactly these files (hard-linked, or copied), outside any git repo.

        Scanning a staged copy means every engine sees the same filtered file set (no node_modules,
        no build output) and only the changed files on repeat scans.
        """
        tmp = Path(tempfile.mkdtemp(prefix=f"codescan-{name}-"))
        try:
            real_tmp = tmp.resolve()
            for rel in rel_paths:
                src = self.root / rel
                dst = real_tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                try:
                    os.link(src, dst)
                except OSError:
                    try:
                        shutil.copy2(src, dst)
                    except OSError:
                        continue
            yield real_tmp
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def finish(self, findings: list[Finding]) -> list[Finding]:
        """Fill in line hashes (used for stable IDs). Reads each file at most once."""
        cache: dict[str, list[str]] = {}
        for f in findings:
            if f.line_hash or not f.path or f.line <= 0:
                continue
            if f.path not in cache:
                try:
                    cache[f.path] = (self.root / f.path).read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    cache[f.path] = []
            lines = cache[f.path]
            text = lines[f.line - 1] if f.line <= len(lines) else ""
            f.line_hash = line_hash(text) if text.strip() else f"L{f.line}"
        return findings


def rel_from(stage: Path, reported: str) -> str:
    """Turn a path an engine reported (absolute or relative to the stage) into a project path."""
    p = reported.replace("\\", "/")
    s = str(stage).replace("\\", "/").rstrip("/") + "/"
    prefixes = [s, "/private" + s]
    if s.startswith("/private/"):
        prefixes.append(s[len("/private"):])  # macOS: /var is a link to /private/var
    for prefix in prefixes:
        if p.startswith(prefix):
            return p[len(prefix):]
    while p.startswith("./"):
        p = p[2:]
    return p.lstrip("/")


def run_cmd(
    args: list[str],
    *,
    cwd: Path | None = None,
    timeout: int = 600,
    ok_codes: tuple[int, ...] = (0,),
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    full_env = dict(os.environ)
    full_env.update({"NO_COLOR": "1", "TERM": "dumb"})
    if env:
        full_env.update(env)
    log.debug("run: %s", " ".join(args))
    try:
        res = subprocess.run(
            args, cwd=cwd, capture_output=True, text=True, timeout=timeout,
            env=full_env, stdin=subprocess.DEVNULL, errors="replace",
        )
    except subprocess.TimeoutExpired:
        raise EngineError(f"timed out after {timeout}s")
    except OSError as e:
        raise EngineError(f"could not start: {e}")
    if res.returncode not in ok_codes:
        tail = (res.stderr or res.stdout or "").strip().splitlines()[-3:]
        raise EngineError(f"exit code {res.returncode}: {' | '.join(tail)[:300]}")
    return res


class Engine:
    """Base class. Subclasses set the class attributes and implement run()."""

    name = ""
    kind = ""  # code | secrets | dependencies | infrastructure | files
    granularity = "file"  # "file": re-scan only changed files; "project": re-run when its inputs change
    exe = ""
    bundled = False  # installed together with code-scanner
    default_enabled = True
    description = ""
    install_hint = ""
    wants_binary = False  # most engines skip binary files

    _version: str | None = None

    def executable(self) -> str | None:
        if not self.exe:
            return None
        local = Path(sys.executable).parent / self.exe
        if local.exists():
            return str(local)
        return shutil.which(self.exe)

    def available(self) -> bool:
        return self.executable() is not None

    def version(self) -> str:
        if self._version is None:
            exe = self.executable()
            if not exe:
                self._version = ""
            else:
                try:
                    res = subprocess.run([exe, *self.version_args()], capture_output=True, text=True, timeout=60)
                    out = (res.stdout or res.stderr).strip().splitlines()
                    self._version = out[0].strip()[:60] if out else "?"
                except Exception:
                    self._version = "?"
        return self._version

    def version_args(self) -> list[str]:
        return ["--version"]

    def cache_signature(self, cfg: Config) -> str:
        """Changes when cached results for unchanged files must be thrown away (new version / rules)."""
        return self.version()

    def relevant(self, path: str, info: FileInfo) -> bool:
        return True

    def run(self, ctx: RunContext, files: list[str]) -> list[Finding]:
        raise NotImplementedError
