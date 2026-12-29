"""Read-only evidence gathering with value redaction."""

import re
import struct
from pathlib import Path, PurePosixPath

from .discovery import ARTIFACTS, DEFAULT_LIMITS, Inventory, ScanLimits, read_bytes, read_file
from .models import Finding

CREDENTIAL = re.compile(
    r"""(?ix)^\s*['"]?(?:[\w-]*[_-])?"""
    r"""(?:password|passwd|api[_-]?key|secret|token|private[_-]?key|credential)"""
    r"""['"]?\s*[:=]\s*(\S.*?)\s*$"""
)
CONFIG_SUFFIXES = {".toml", ".cfg", ".yaml", ".yml"}


def _index_paths(root: Path) -> set[bytes] | None:
    """Read bounded Git index v2/v3 paths without invoking repository tooling."""
    try:
        data = read_bytes(root, ".git/index", 2 * 1024 * 1024)
        magic, version, count = struct.unpack_from(">4sII", data)
        if magic != b"DIRC" or version not in {2, 3} or count > 20_000:
            return None
        paths = set()
        offset = 12
        for _ in range(count):
            start = offset
            flags = struct.unpack_from(">H", data, offset + 60)[0]
            offset += 64 if flags & 0x4000 else 62
            end = data.index(b"\x00", offset)
            if end - offset != (flags & 0xFFF) and flags & 0xFFF != 0xFFF:
                return None
            paths.add(data[offset:end])
            offset = start + ((end - start + 8) // 8) * 8
        if data[offset : offset + 4] == b"link" or offset > len(data) - 20:
            return None
        return paths
    except (OSError, ValueError, struct.error):
        return None


def _placeholder(value: str) -> bool:
    value = value.partition(" #")[0].strip().strip("'\",")
    lowered = value.lower()
    return (
        not value
        or lowered
        in {
            "null",
            "none",
            "false",
            "true",
            "changeme",
            "your-token",
            "example",
            "redacted",
        }
        or value.startswith(("${", "$", "{{", "<", "os.getenv(", "secrets."))
    )


def inspect_hygiene(
    root: Path,
    inventory: Inventory,
    limits: ScanLimits = DEFAULT_LIMITS,
) -> list[Finding]:
    findings = []
    tracked = _index_paths(root) if inventory.has_git else set()

    def add(rule, severity, file, evidence, explanation, remediation):
        findings.append(
            Finding(
                rule=rule,
                severity=severity,
                file=file,
                evidence=evidence,
                explanation=explanation,
                remediation=remediation,
            )
        )

    remaining = 4 * 1024 * 1024
    for name, size in inventory.files.items():
        path = PurePosixPath(name)
        leaf = path.name
        if leaf in {".env.example", ".env.sample", ".env.template"}:
            continue
        if leaf == ".env" or leaf.startswith(".env."):
            if (
                tracked is None
                or not inventory.has_git
                or name.encode(errors="surrogateescape") in tracked
            ):
                add(
                    "HY_ENV",
                    "high",
                    name,
                    "Environment file detected; contents omitted",
                    "The file may hold credentials and could be published.",
                    "Keep real environment files outside version control and rotate exposed credentials.",
                )
            continue
        if leaf in {"id_rsa", "id_ed25519", "id_ecdsa"} or path.suffix in {
            ".pem",
            ".key",
            ".pfx",
            ".p12",
        }:
            add(
                "HY_KEY",
                "high",
                name,
                "Possible private-key file; contents omitted",
                "The filename matches a key or certificate container.",
                "Verify the file privately and remove private keys from release artifacts.",
            )
            continue
        if path.suffix not in CONFIG_SUFFIXES:
            continue
        if size > remaining:
            add(
                "HY_LIMIT",
                "medium",
                ".",
                "Configuration hygiene byte budget reached",
                "Some configuration files were not inspected.",
                "Review remaining configurations manually.",
            )
            break
        remaining -= size
        try:
            content = read_file(root, name, limits.max_file_bytes)
        except (OSError, ValueError):
            continue
        lines = [
            number
            for number, line in enumerate(content.splitlines(), 1)
            if (match := CREDENTIAL.match(line)) and not _placeholder(match[1])
        ]
        if lines:
            add(
                "HY_CREDENTIAL",
                "high",
                name,
                f"{len(lines)} potential credential assignment(s), first at line {lines[0]}; values redacted",
                "A supported configuration appears to contain literal credentials.",
                "Use environment variables or a secret store and rotate any exposed values.",
            )

    tracked_artifacts = set()
    for path in tracked or ():
        parts = path.decode(errors="surrogateescape").split("/")
        for position, part in enumerate(parts[:-1]):
            if part in ARTIFACTS:
                tracked_artifacts.add(
                    "/".join(parts[: position + 1]).encode(errors="replace").decode()
                )
                break
    artifacts = (
        tracked_artifacts if inventory.has_git and tracked is not None else inventory.artifacts
    )
    for path in sorted(artifacts):
        add(
            "HY_ARTIFACT",
            "medium",
            path,
            "Environment, build or cache artifact detected",
            "Generated artifacts may enter a source release.",
            "Exclude generated paths from version control and distributions.",
        )

    if inventory.has_git and tracked is None:
        add(
            "HY_TRACKING_UNKNOWN",
            "info",
            ".",
            "Git index tracking status unavailable",
            "The worktree layout or index is unsupported, unreadable or exceeds the configured limit.",
            "Confirm publication and tracking status using trusted local Git tooling.",
        )
    if not (
        {"README.md", "requirements.txt", "pyproject.toml", "setup.cfg"} & inventory.files.keys()
    ):
        add(
            "HY_DEP_DOCS",
            "low",
            ".",
            "Dependency documentation files are missing",
            "Consumers cannot readily identify how dependencies are declared.",
            "Include dependency declarations and document installation.",
        )
    elif "README.md" not in inventory.files:
        add(
            "HY_DEP_DOCS",
            "low",
            ".",
            "No root README.md",
            "Dependency installation guidance is not apparent.",
            "Document dependency setup in a root README.",
        )
    return findings
