"""Make sure secrets never reach the AI or the screen in full."""

from __future__ import annotations

import re

# Well-known token shapes. Each match is masked wherever it appears in shown code.
_TOKEN_PATTERNS = [
    r"\b(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z2-7]{16}\b",
    r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    r"\bgithub_pat_[A-Za-z0-9_]{40,}\b",
    r"\bglpat-[A-Za-z0-9_-]{20,}\b",
    r"\b(?:sk|rk|pk)_(?:live|test|prod)_[A-Za-z0-9]{10,}\b",
    r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b",
    r"\bsk-ant-[A-Za-z0-9_-]{20,}\b",
    r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b",
    r"\bAIza[0-9A-Za-z_-]{35}\b",
    r"\bya29\.[0-9A-Za-z_-]{20,}\b",
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",  # JWT
    r"\bnpm_[A-Za-z0-9]{36}\b",
    r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b",
    r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+",
]
_TOKEN_RE = re.compile("|".join(f"(?:{p})" for p in _TOKEN_PATTERNS))
_URL_CRED_RE = re.compile(r"(://[^:/\s@]+):([^@/\s]{3,})@")  # user:password@host

# key = "value" style assignments of secret-looking names
_ASSIGN_RE = re.compile(
    r"""(?ix)
    (\b[\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|
        client[_-]?secret|auth|credential|signing[_-]?key)[\w.-]*\b["']?\s*[:=]>?\s*)
    (["'`])([^"'`\s]{4,})(\2)
    """
)
_PEM_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-.~]{16,}")


def mask(secret: str) -> str:
    """Show just enough to recognise a secret, never enough to use it.

    AKIAXXXXXXXXXXXXXXXX -> AKIA****, long tokens -> abcd****wxyz, short values -> ****
    """
    s = (secret or "").strip().strip("'\"`")
    if s.startswith("-----BEGIN"):
        return "[private key]"
    if len(s) >= 24:
        return f"{s[:4]}****{s[-4:]}"
    if len(s) >= 12:
        return f"{s[:4]}****"
    return "****"


def _mask_assign(m: re.Match) -> str:
    value = m.group(3)
    if "****" in value:  # already masked by a token pattern
        return m.group(0)
    return f"{m.group(1)}{m.group(2)}{mask(value)}{m.group(4)}"


def redact_line(line: str) -> str:
    """Mask anything in a line of code that looks like a secret."""
    if _PEM_RE.search(line):
        return line
    out = _URL_CRED_RE.sub(lambda m: f"{m.group(1)}:****@", line)
    out = _TOKEN_RE.sub(lambda m: mask(m.group(0)), out)
    out = _ASSIGN_RE.sub(_mask_assign, out)
    return out


def redact_aggressive(line: str) -> str:
    """For lines a secret scanner flagged: also mask every long token, quoted or not."""
    line = redact_line(line)

    def repl(m: re.Match) -> str:
        tok = m.group(0)
        if "****" in tok or not (re.search(r"[A-Za-z]", tok) and re.search(r"\d", tok)):
            return tok
        return mask(tok)

    return _LONG_TOKEN_RE.sub(repl, line)


def is_pem_body(line: str) -> bool:
    s = line.strip()
    return len(s) >= 40 and bool(re.fullmatch(r"[A-Za-z0-9+/=]+", s))
