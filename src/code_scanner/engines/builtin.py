"""Code Scanner's own engine: sensitive files that should never be in a project."""

from __future__ import annotations

import re

from ..categories import advice_for
from ..files import FileInfo
from ..models import KIND_FILE, Finding
from .base import Engine, RunContext

_ENV_RE = re.compile(r"^\.env(\.[\w-]+)?$")
_ENV_SAFE = (".example", ".sample", ".template", ".dist", ".defaults", ".schema", ".test")
_KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}
_KEY_EXT = (".pem", ".key", ".ppk", ".p12", ".pfx", ".jks", ".keystore", ".p8", ".asc", ".gpg", ".kdbx")
_CRED_FILES = {
    ".htpasswd": "password hashes (.htpasswd)",
    ".netrc": "login credentials (.netrc)",
    ".pgpass": "PostgreSQL passwords (.pgpass)",
    ".git-credentials": "saved git passwords/tokens",
    ".s3cfg": "AWS S3 credentials",
    ".boto": "AWS credentials",
}


class BuiltinEngine(Engine):
    name = "codescan-files"
    kind = "files"
    bundled = True
    wants_binary = True
    description = "sensitive files (.env, private keys, credential files, Terraform state)"
    install_hint = "built in"

    def available(self) -> bool:
        return True

    def version(self) -> str:
        from .. import __version__
        return f"code-scanner {__version__}"

    def run(self, ctx: RunContext, files: list[str]) -> list[Finding]:
        out = []
        for rel in files:
            hit = self._check(ctx, rel)
            if hit:
                sev, title = hit
                out.append(Finding(
                    engine=self.name,
                    rule_id=f"sensitive-file:{rel.rsplit('/', 1)[-1]}",
                    kind=KIND_FILE,
                    category="sensitive-file",
                    severity=sev,
                    confidence="high",
                    path=rel,
                    line=0,
                    title=title,
                    message=title,
                    fix=advice_for("sensitive-file"),
                    cwe=["CWE-538"],
                    line_hash="file",
                ))
        return out

    def _read(self, ctx: RunContext, rel: str, limit: int = 65536) -> str:
        try:
            with open(ctx.root / rel, "rb") as fh:
                return fh.read(limit).decode("utf-8", "replace")
        except OSError:
            return ""

    def _check(self, ctx: RunContext, rel: str) -> tuple[str, str] | None:
        name = rel.rsplit("/", 1)[-1]
        low = name.lower()
        if _ENV_RE.match(name) and not low.endswith(_ENV_SAFE):
            text = self._read(ctx, rel)
            if re.search(r"^\s*[A-Za-z_][\w.]*\s*=\s*\S+", text, re.M):
                return "high", f"{name} file with real settings is in the project (often holds passwords and keys)"
            return None
        if low in _KEY_NAMES:
            return "critical", f"SSH private key file ({name}) is in the project"
        if low.endswith(_KEY_EXT):
            if low.endswith((".pem", ".key", ".asc", ".p8")):
                text = self._read(ctx, rel)
                if "PRIVATE KEY" not in text:
                    return None
                return "critical", f"private key file ({name}) is in the project"
            return "high", f"key store / certificate bundle ({name}) is in the project"
        if low in _CRED_FILES:
            return "high", f"credentials file in the project: {_CRED_FILES[low]}"
        if low.endswith(".tfstate") or low.endswith(".tfstate.backup"):
            return "high", f"Terraform state file ({name}) is in the project; it often contains plaintext secrets"
        if low in (".npmrc", ".pypirc", ".yarnrc.yml") or rel.endswith(".docker/config.json"):
            text = self._read(ctx, rel)
            if re.search(r"_authToken\s*=\s*[^$\s{]|password\s*[=:]\s*\S|\"auth\"\s*:\s*\"[^\"]+\"|npmAuthToken:\s*\S", text):
                return "high", f"{name} contains a registry login token/password"
            return None
        if low.endswith(".json") and ("credential" in low or "service-account" in low or "serviceaccount" in low):
            text = self._read(ctx, rel)
            if '"private_key"' in text or '"client_secret"' in text:
                return "critical", f"cloud service-account / OAuth credentials file ({name}) is in the project"
        return None
