"""Run the engines: decide what needs scanning, run them in parallel, save results."""

from __future__ import annotations

import hashlib
import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .baseline import Baseline
from .config import Config
from .engines import Engine, EngineError, RunContext, all_engines
from .files import FileInfo, snapshot
from .issues import Issue, build_issues
from .store import Store
from .files import language_of
from .surface import TEMPLATE_EXT, analyze
from .surface import VERSION as SURFACE_VERSION

log = logging.getLogger(__name__)


@dataclass
class EngineStatus:
    name: str
    state: str  # ok | up-to-date | no-files | error | missing | disabled | queued | running
    detail: str = ""
    files: int = 0
    findings: int = 0
    seconds: float = 0.0


@dataclass
class ScanResult:
    root: str
    scope: str
    seconds: float
    files_total: int
    files_changed: int
    files_skipped: dict
    statuses: list[EngineStatus]
    notes: list[str] = field(default_factory=list)


def resolve_root(path: str | None, default: Path | None = None) -> Path:
    """Pick the folder to scan and refuse obviously wrong ones (/, home)."""
    if path:
        p = Path(path).expanduser()
        if not p.is_absolute() and default:
            p = default / p
        p = p.resolve()
        if not p.is_dir():
            raise ValueError(f"Folder not found: {p}")
        return p
    p = (default or Path.cwd()).resolve()
    if p == Path(p.anchor) or p == Path.home().resolve():
        raise ValueError(
            f"No project folder set (current folder is {p}). Pass path='/full/path/to/project', "
            "or start the server with --project."
        )
    return p


class ProjectScanner:
    """Everything about one project folder: config, cache, scanning, issues."""

    def __init__(self, root: Path):
        self.root = root
        self.cfg = Config.load(root)
        self.store = Store(root)
        self._engines = all_engines()

    def engines(self) -> list[Engine]:
        return self._engines

    # ------------------------------------------------------------------ scan
    def scan(
        self,
        scope: str = "changed",
        only: list[str] | None = None,
        on_status: Callable[[list[EngineStatus]], None] | None = None,
    ) -> ScanResult:
        t0 = time.time()
        self.cfg = Config.load(self.root)
        prev = self.store.get_files()
        files, skipped = snapshot(self.root, self.cfg, prev)
        deleted = [p for p in prev if p not in files]
        self.store.remove_paths(deleted)
        changed = sum(1 for p, f in files.items() if p not in prev or prev[p].hash != f.hash)
        notes: list[str] = []
        ctx = RunContext(root=self.root, cfg=self.cfg, files=files, timeout=self.cfg.engine_timeout, notes=notes)

        statuses: list[EngineStatus] = []
        jobs: list[tuple[Engine, EngineStatus, list[str], str | None, dict[str, str]]] = []
        wanted = {n.strip().lower() for n in only} if only else None
        for eng in self._engines:
            st = EngineStatus(eng.name, "queued")
            statuses.append(st)
            if wanted is not None and eng.name not in wanted:
                st.state, st.detail = "disabled", "not requested"
                continue
            if not self.cfg.engine_enabled(eng.name, eng.default_enabled):
                st.state, st.detail = "disabled", "turned off in config"
                continue
            if not eng.available():
                st.state, st.detail = "missing", eng.install_hint
                continue
            relevant = {
                p: f for p, f in files.items()
                if (eng.wants_binary or (not f.binary)) and eng.relevant(p, f)
            }
            sig = hashlib.sha1(eng.cache_signature(self.cfg).encode()).hexdigest()[:10]
            if eng.granularity == "project":
                key = hashlib.sha1(
                    ("\n".join(f"{p}:{relevant[p].hash}" for p in sorted(relevant)) + sig).encode()
                ).hexdigest()
                if not relevant:
                    self.store.replace_project_results(eng.name, key, [])
                    st.state, st.detail = "no-files", "nothing for it to scan"
                    continue
                if scope != "all" and self.store.project_key(eng.name) == key:
                    st.state = "up-to-date"
                    continue
                st.files = len(relevant)
                jobs.append((eng, st, sorted(relevant), key, {}))
            else:
                state = self.store.engine_state(eng.name)
                gone = [p for p in state if p not in relevant]
                if gone:
                    self.store.replace_file_results(eng.name, {p: "" for p in gone}, [])
                if not relevant:
                    st.state, st.detail = "no-files", "nothing for it to scan"
                    continue
                targets = sorted(relevant) if scope == "all" else sorted(
                    p for p, f in relevant.items() if state.get(p) != f"{sig}:{f.hash}"
                )
                if not targets:
                    st.state = "up-to-date"
                    continue
                st.files = len(targets)
                jobs.append((eng, st, targets, None, {p: f"{sig}:{relevant[p].hash}" for p in targets}))

        if on_status:
            on_status(statuses)

        def work(eng: Engine, targets: list[str]):
            t = time.time()
            found = eng.run(ctx, targets)
            return ctx.finish(found), time.time() - t

        if jobs:
            with ThreadPoolExecutor(max_workers=min(4, len(jobs))) as pool:
                futures = {}
                for eng, st, targets, key, hashes in jobs:
                    st.state = "running"
                    futures[pool.submit(work, eng, targets)] = (eng, st, key, hashes)
                if on_status:
                    on_status(statuses)
                self._update_surface(files, force=scope == "all")  # cheap; runs while the engines work
                for fut in as_completed(futures):
                    eng, st, key, hashes = futures[fut]
                    try:
                        found, secs = fut.result()
                        if key is not None:
                            self.store.replace_project_results(eng.name, key, found)
                        else:
                            self.store.replace_file_results(eng.name, hashes, found)
                        st.state, st.findings, st.seconds = "ok", len(found), round(secs, 1)
                    except EngineError as e:
                        st.state, st.detail = "error", str(e)
                    except Exception as e:  # an engine bug must not kill the whole scan
                        log.exception("engine %s crashed", eng.name)
                        st.state, st.detail = "error", f"{type(e).__name__}: {e}"[:300]
                    if on_status:
                        on_status(statuses)
        else:
            self._update_surface(files, force=scope == "all")

        self.store.set_files(files)
        result = ScanResult(
            root=str(self.root), scope=scope, seconds=round(time.time() - t0, 1),
            files_total=len(files), files_changed=changed, files_skipped=skipped,
            statuses=statuses, notes=list(dict.fromkeys(notes)),
        )
        self.store.set_meta("last_scan", {
            "time": time.time(), "seconds": result.seconds, "files": result.files_total,
            "statuses": [s.__dict__ for s in statuses],
        })
        return result

    def _update_surface(self, files: dict[str, FileInfo], force: bool = False) -> None:
        known = {} if force else self.store.surface_hashes()
        todo: dict[str, tuple[str, list]] = {}
        for p, f in files.items():
            key = f"{SURFACE_VERSION}:{f.hash}"
            if f.binary or f.minified or f.size > 512 * 1024 or known.get(p) == key:
                continue
            if not language_of(p) and os.path.splitext(p)[1].lower() not in TEMPLATE_EXT:
                continue
            try:
                text = (self.root / p).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            todo[p] = (key, analyze(p, text))
        if todo:
            self.store.set_surface(todo)

    # ---------------------------------------------------------------- issues
    def has_results(self) -> bool:
        return self.store.get_meta("last_scan") is not None

    def last_scan(self) -> dict | None:
        return self.store.get_meta("last_scan")

    def issues(self) -> list[Issue]:
        return build_issues(self.store.all_findings(), Baseline(self.root), self.store.all_surface())

    def surface(self) -> dict[str, list]:
        return self.store.all_surface()


# ---------------------------------------------------------------------------
# Background jobs, so a long first scan never hits the AI client's tool timeout.


class ScanJob:
    def __init__(self, scanner: ProjectScanner, scope: str, only: list[str] | None):
        self.scanner = scanner
        self.scope = scope
        self.started = time.time()
        self.statuses: list[EngineStatus] = []
        self.result: ScanResult | None = None
        self.error: str | None = None
        self.finished_at = float("inf")
        self.done = threading.Event()
        self._thread = threading.Thread(target=self._run, args=(only,), daemon=True, name="codescan-scan")
        self._thread.start()

    def _run(self, only):
        try:
            self.result = self.scanner.scan(self.scope, only, on_status=self._on_status)
        except Exception as e:
            log.exception("scan failed")
            self.error = f"{type(e).__name__}: {e}"
        finally:
            self.finished_at = time.time()
            self.done.set()

    def _on_status(self, statuses: list[EngineStatus]) -> None:
        self.statuses = [EngineStatus(**s.__dict__) for s in statuses]

    def progress(self) -> tuple[int, int, str]:
        active = [s for s in self.statuses if s.state in ("queued", "running", "ok", "error")]
        finished = [s for s in active if s.state in ("ok", "error")]
        running = [s.name for s in active if s.state == "running"]
        msg = f"running: {', '.join(running)}" if running else "preparing"
        return len(finished), max(1, len(active)), msg


class JobManager:
    def __init__(self):
        self._jobs: dict[str, ScanJob] = {}
        self._lock = threading.Lock()

    def start_or_join(self, scanner: ProjectScanner, scope: str, only: list[str] | None) -> tuple[ScanJob, bool]:
        key = str(scanner.root)
        with self._lock:
            job = self._jobs.get(key)
            # Join a running scan, or collect a finished one nobody has picked up yet
            # (e.g. the previous call returned "still running"), instead of starting over.
            if job and (not job.done.is_set() or time.time() - job.finished_at < 600):
                return job, False
            job = ScanJob(scanner, scope, only)
            self._jobs[key] = job
            return job, True

    def finish(self, job: ScanJob) -> None:
        with self._lock:
            key = str(job.scanner.root)
            if self._jobs.get(key) is job:
                del self._jobs[key]
