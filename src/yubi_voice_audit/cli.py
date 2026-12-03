"""Minimal CLI placeholder to be expanded in Phase 6."""

from __future__ import annotations

import argparse
from typing import Sequence

from yubi_voice_audit import __version__


def main(argv: Sequence[str] | None = None) -> int:
    """Run the Yubi Voice Audit CLI."""
    parser = argparse.ArgumentParser(prog="yubi-voice-audit")
    parser.add_argument("--version", action="version", version=__version__)
    parser.parse_args(list(argv) if argv is not None else None)
    return 0
