"""Bounded file discovery without following repository symlinks."""

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from pydantic import BaseModel, Field

CONFIG_NAMES = {
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "setup.cfg",
    "setup.py",
    "README.md",
    "LICENSE",
    "CHANGELOG.md",
    ".gitignore",
}
ARTIFACTS = {".venv", "venv", "__pycache__", ".pytest_cache", ".ruff_cache", "build", "dist"}
SKIP_DIRS = ARTIFACTS | {".git", "node_modules", ".tox", ".mypy_cache", ".nox"}
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


class ScanLimits(BaseModel, frozen=True):
    max_entries: int = Field(5000, ge=1, le=100_000)
    max_file_bytes: int = Field(256 * 1024, ge=1, le=2 * 1024 * 1024)
    max_depth: int = Field(12, ge=1, le=30)


@dataclass
class Inventory:
    name: str
    files: dict[str, int] = field(default_factory=dict)
    tests: list[str] = field(default_factory=list)
    artifacts: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    entries_examined: int = 0
    limited: bool = False
    has_git: bool = False


def open_root(path: Path) -> int:
    """Walk absolute components by descriptor so parent symlinks are rejected too."""
    fd = os.open("/", DIRECTORY_FLAGS)
    try:
        for part in path.absolute().parts[1:]:
            if part == "..":
                raise ValueError("Parent path components are unsupported")
            next_fd = os.open(part, DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
    except BaseException:
        os.close(fd)
        raise
    return fd


def _nested_repository(fd: int) -> bool:
    try:
        os.stat(".git", dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


DEFAULT_LIMITS = ScanLimits()


def discover(root: Path, limits: ScanLimits = DEFAULT_LIMITS) -> Inventory:
    inventory = Inventory(root.name)

    def walk(fd: int, parent: str, depth: int) -> None:
        with os.scandir(fd) as entries:
            remaining = limits.max_entries - inventory.entries_examined
            if remaining <= 0:
                inventory.limited = True
                return
            batch = []
            for entry in entries:
                if len(batch) == remaining:
                    inventory.limited = True
                    break
                batch.append(entry)
            inventory.entries_examined += len(batch)
        for entry in sorted(batch, key=lambda item: item.name):
            relative = f"{parent}/{entry.name}" if parent else entry.name
            try:
                relative.encode("utf-8")
            except UnicodeEncodeError:
                inventory.limited = True
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                inventory.skipped.append(relative)
                continue
            if (
                not parent
                and entry.name == ".git"
                and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
            ):
                inventory.has_git = True
            if stat.S_ISDIR(info.st_mode):
                if entry.name in ARTIFACTS:
                    inventory.artifacts.append(relative)
                if entry.name in SKIP_DIRS:
                    continue
                if depth >= limits.max_depth:
                    inventory.limited = True
                    continue
                try:
                    child = os.open(entry.name, DIRECTORY_FLAGS, dir_fd=fd)
                except OSError:
                    inventory.skipped.append(relative)
                    continue
                try:
                    if not _nested_repository(child):
                        if entry.name in {"test", "tests"}:
                            inventory.tests.append(relative)
                        walk(child, relative, depth + 1)
                except OSError:
                    inventory.skipped.append(relative)
                finally:
                    os.close(child)
            elif stat.S_ISREG(info.st_mode) and _supported(relative, entry.name):
                if info.st_size > limits.max_file_bytes:
                    inventory.skipped.append(relative)
                else:
                    inventory.files[relative] = info.st_size

    fd = open_root(root)
    try:
        walk(fd, "", 1)
    finally:
        os.close(fd)
    return inventory


def _supported(relative: str, name: str) -> bool:
    return (
        name in CONFIG_NAMES
        or name == ".env"
        or name.startswith(".env.")
        or name.endswith((".pem", ".key", ".p12", ".pfx"))
        or name in {"id_rsa", "id_ed25519", "id_ecdsa"}
        or (
            PurePosixPath(relative).parent.as_posix() == ".github/workflows"
            and name.endswith((".yaml", ".yml"))
        )
    )


def read_file(root: Path, relative: str, limit: int = 256 * 1024) -> str:
    return read_bytes(root, relative, limit).decode("utf-8")


def read_bytes(root: Path, relative: str, limit: int) -> bytes:
    path = PurePosixPath(relative)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ValueError("Expected a repository-relative file")
    is_index = path.as_posix() == ".git/index"
    if not is_index and any(part in SKIP_DIRS for part in path.parts[:-1]):
        raise ValueError("File is inside an excluded directory")
    fd = open_root(root)
    try:
        for part in path.parts[:-1]:
            child = os.open(part, DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            if not is_index and _nested_repository(fd):
                raise ValueError("File belongs to a nested repository")
        file_fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(file_fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                raise ValueError("File is unsupported or exceeds the size limit")
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise ValueError("File exceeds the size limit")
            return data
    finally:
        os.close(fd)
