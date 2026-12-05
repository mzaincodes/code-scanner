"""Download Semgrep's free rule packs once, cache them, and merge them into one deduplicated file."""

from __future__ import annotations

import hashlib
import logging
import os
import time
import urllib.request
from pathlib import Path

import yaml

log = logging.getLogger(__name__)

PROFILES = {
    "fast": ["p/default"],
    "standard": ["p/default", "p/owasp-top-ten", "p/cwe-top-25", "p/secrets"],
    "deep": ["p/default", "p/owasp-top-ten", "p/cwe-top-25", "p/secrets", "p/security-audit"],
}
REFRESH_SECONDS = 7 * 24 * 3600
OUR_RULES_DIR = Path(__file__).parent / "rules"

try:  # the C loader is ~10x faster on these large files
    _Loader = yaml.CSafeLoader
    _Dumper = yaml.CSafeDumper
except AttributeError:  # pragma: no cover
    _Loader = yaml.SafeLoader
    _Dumper = yaml.SafeDumper


def cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    d = Path(base) / "code-scanner" / "semgrep"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _pack_file(pack: str) -> Path:
    return cache_dir() / (pack.replace("/", "-") + ".yml")


def _download(pack: str, dest: Path) -> None:
    url = f"https://semgrep.dev/c/{pack}"
    req = urllib.request.Request(url, headers={"User-Agent": "code-scanner"})
    with urllib.request.urlopen(req, timeout=90) as resp:
        data = resp.read()
    if not data.lstrip().startswith(b"rules"):
        raise ValueError("unexpected response")
    tmp = dest.with_suffix(".tmp")
    tmp.write_bytes(data)
    tmp.replace(dest)


def ensure_pack(pack: str, force: bool = False) -> tuple[Path | None, str | None]:
    """Return (path, warning). Uses a stale copy if the download fails."""
    dest = _pack_file(pack)
    fresh = dest.exists() and (time.time() - dest.stat().st_mtime) < REFRESH_SECONDS
    if fresh and not force:
        return dest, None
    try:
        _download(pack, dest)
        return dest, None
    except Exception as e:
        if dest.exists():
            return dest, f"could not refresh Semgrep pack {pack} ({e}); using cached copy"
        return None, f"could not download Semgrep pack {pack} ({e}); it was skipped"


def _load_rules(path: Path) -> list[dict]:
    try:
        data = yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader) or {}
    except Exception as e:
        log.warning("bad rule file %s: %s", path, e)
        return []
    rules = data.get("rules") if isinstance(data, dict) else None
    return [r for r in rules or [] if isinstance(r, dict) and r.get("id")]


def combined_rules(profile: str, extra: list[str], root: Path, force: bool = False) -> tuple[Path | None, list[str], list[str]]:
    """Build (or reuse) one rules file. Returns (path, extra --config args, warnings)."""
    warnings: list[str] = []
    sources: list[Path] = []
    for pack in PROFILES.get(profile, PROFILES["standard"]):
        p, w = ensure_pack(pack, force)
        if w:
            warnings.append(w)
        if p:
            sources.append(p)
    sources.extend(sorted(OUR_RULES_DIR.glob("*.yml")))

    extra_configs: list[str] = []
    for item in extra:
        if item.startswith(("p/", "r/")):
            p, w = ensure_pack(item, force)
            if w:
                warnings.append(w)
            if p:
                sources.append(p)
        else:
            local = (root / item) if not os.path.isabs(item) else Path(item)
            if local.exists():
                extra_configs.append(str(local))  # user rules: passed through as-is
            else:
                warnings.append(f"semgrep rule file not found: {item}")

    if not sources:
        return None, extra_configs, warnings

    sig = hashlib.sha1()
    for s in sources:
        st = s.stat()
        sig.update(f"{s}:{st.st_mtime}:{st.st_size}".encode())
    out = cache_dir() / f"combined-{profile}-{sig.hexdigest()[:12]}.yml"
    if not out.exists():
        seen: set[str] = set()
        merged: list[dict] = []
        for s in sources:
            for rule in _load_rules(s):
                rid = str(rule["id"])
                if rid in seen:
                    continue
                seen.add(rid)
                meta = rule.setdefault("metadata", {})
                if isinstance(meta, dict):
                    meta["codescan_id"] = rid
                merged.append(rule)
        tmp = out.with_suffix(".tmp")
        tmp.write_text(yaml.dump({"rules": merged}, Dumper=_Dumper, sort_keys=False), encoding="utf-8")
        tmp.replace(out)
        for old in cache_dir().glob(f"combined-{profile}-*.yml"):
            if old != out:
                old.unlink(missing_ok=True)
    return out, extra_configs, warnings
