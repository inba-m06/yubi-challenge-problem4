"""Phase 1 scaffold smoke tests."""

from yubi_voice_audit import __version__
from yubi_voice_audit.cli import main


def test_package_version_and_cli_entry() -> None:
    """Verify package imports cleanly and CLI responds."""
    assert __version__ == "1.0.0"
    assert main([]) == 0
