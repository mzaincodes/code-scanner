"""`code-scanner demo`: write a small, deliberately vulnerable app to try the scanner on.

Secrets are generated randomly at creation time, so this repository itself contains no secret-looking
strings (and GitHub push protection never trips on it).
"""

from __future__ import annotations

import secrets
import shutil
import string
from pathlib import Path

TEMPLATES = Path(__file__).parent / "demo_app"


def _rand(chars: str, n: int) -> str:
    return "".join(secrets.choice(chars) for _ in range(n))


def fake_values() -> dict[str, str]:
    alnum = string.ascii_letters + string.digits
    return {
        "AWS_KEY_ID": "AK" + "IA" + _rand(string.ascii_uppercase + "234567", 16),
        "AWS_SECRET": _rand(alnum + "/+", 40),
        "GITHUB_TOKEN": "gh" + "p_" + _rand(alnum, 36),
        "STRIPE_KEY": "sk" + "_live_" + _rand(string.ascii_lowercase + string.digits, 24),
        "ANTHROPIC_KEY": "sk-" + "ant-api03-" + _rand(alnum + "_-", 93) + "AA",
        "SLACK_TOKEN": "xo" + "xb-" + _rand(string.digits, 12) + "-" + _rand(string.digits, 12) + "-" + _rand(alnum, 24),
        "DB_PASSWORD": "Pg_" + _rand(alnum, 14) + "9",
        "FLASK_SECRET": _rand(alnum, 32),
        "TEST_PASSWORD": "test-" + _rand(alnum, 10),
        "PRIVATE_KEY": _fake_pem(),
    }


def _fake_pem() -> str:
    b64 = string.ascii_letters + string.digits + "+/"
    body = "\n".join(_rand(b64, 64) for _ in range(20))
    kind = "RSA " + "PRIVATE KEY"
    return f"-----BEGIN {kind}-----\n{body}\n-----END {kind}-----\n"


def _target_name(rel: str) -> str:
    parts = rel[: -len(".tmpl")].split("/")
    parts[-1] = "." + parts[-1][len("dot-"):] if parts[-1].startswith("dot-") else parts[-1]
    return "/".join(parts)


def create_demo(target: Path, force: bool = False) -> list[Path]:
    if target.exists() and any(target.iterdir()):
        if not force:
            raise FileExistsError(f"{target} is not empty (use --force to overwrite it)")
        if not (target / "PLANTED_BUGS.md").exists():
            raise FileExistsError(f"{target} doesn't look like a demo folder; refusing to overwrite it")
        shutil.rmtree(target)
    values = fake_values()
    written: list[Path] = []
    for tmpl in sorted(TEMPLATES.rglob("*.tmpl")):
        rel = tmpl.relative_to(TEMPLATES).as_posix()
        text = tmpl.read_text(encoding="utf-8")
        for k, v in values.items():
            text = text.replace("{{" + k + "}}", v)
        out = target / _target_name(rel)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        written.append(out)
    return written
