from pathlib import Path

import pytest

from releaseguard.discovery import ScanLimits, discover, read_file
from releaseguard.storage import Storage


def test_inventory(fixtures):
    result = discover(fixtures / "healthy")
    assert "pyproject.toml" in result.files
    assert ".github/workflows/verify.yml" in result.files
    assert result.tests == ["tests"]


def test_file_limits_and_symlinks(tmp_path):
    (tmp_path / "README.md").write_text("too large")
    (tmp_path / "setup.py").symlink_to("/etc/passwd")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "pyproject.toml").touch()
    result = discover(tmp_path, ScanLimits(max_file_bytes=4))
    assert result.files == {}
    assert result.skipped == ["README.md"]
    assert result.artifacts == [".venv"]
    assert discover(tmp_path, ScanLimits(max_entries=1)).limited
    with pytest.raises(OSError):
        read_file(tmp_path, "setup.py")
    with pytest.raises(ValueError):
        read_file(tmp_path, "../README.md")
    with pytest.raises(OSError):
        discover(Path(tmp_path / "setup.py"))


def test_schema(tmp_path):
    store = Storage(tmp_path / "history.sqlite3")
    with store.connect() as database:
        tables = database.execute("SELECT name FROM sqlite_master WHERE type='table'")
        assert {row[0] for row in tables} == {"repositories", "scans"}


def test_excludes_nested_git_projects(tmp_path):
    independent = tmp_path / "independent"
    independent.mkdir()
    (independent / ".git").mkdir()
    (independent / "README.md").write_text("external project")
    assert discover(tmp_path).files == {}
    with pytest.raises(ValueError, match="nested repository"):
        read_file(tmp_path, "independent/README.md")
