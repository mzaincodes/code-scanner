"""All scanner adapters. To add a new scanner: write an Engine subclass and add it to ALL_ENGINES."""

from __future__ import annotations

from .base import Engine, EngineError, RunContext
from .builtin import BuiltinEngine
from .code_engines import BanditEngine, GosecEngine
from .dependency_engines import CheckovEngine, OsvEngine, TrivyEngine
from .secret_engines import GitleaksEngine, TrufflehogEngine
from .semgrep import SemgrepEngine


def all_engines() -> list[Engine]:
    return [
        SemgrepEngine(),
        BanditEngine(),
        GosecEngine(),
        GitleaksEngine(),
        TrufflehogEngine(),
        OsvEngine(),
        TrivyEngine(),
        CheckovEngine(),
        BuiltinEngine(),
    ]


__all__ = ["Engine", "EngineError", "RunContext", "all_engines"]
