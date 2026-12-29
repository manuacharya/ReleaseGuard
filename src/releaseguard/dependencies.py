"""Read declared requirements and independently available installed metadata."""

import importlib.metadata as metadata
import re
import shlex
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from packaging.markers import InvalidMarker
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import InvalidName, canonicalize_name
from packaging.version import InvalidVersion, Version

from .discovery import DEFAULT_LIMITS, Inventory, ScanLimits, read_file
from .models import Finding


@dataclass(frozen=True)
class Installed:
    version: str | None
    requires: tuple[str, ...] = ()


@dataclass(frozen=True)
class Declaration:
    name: str
    specifier: str
    group: str
    file: str
    active: bool
    marker: str | None
    extras: tuple[str, ...]
    constraint: bool = False
    direct_reference: bool = False


@dataclass
class Dependencies:
    declared: list[Declaration] = field(default_factory=list)
    installed: dict[str, Installed] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)


def installed_distributions() -> dict[str, Installed]:
    result = {}
    for dist in metadata.distributions():
        name = dist.metadata.get("Name")
        if not name:
            continue
        try:
            key = canonicalize_name(name, validate=True)
        except InvalidName:
            continue
        if key not in result:
            try:
                version = str(Version(dist.version)) if dist.version else None
            except InvalidVersion:
                version = None
            result[key] = Installed(version, tuple(dist.requires or ()))
    return result


def _finding(rule, severity, file, explanation, remediation, subject="", evidence=""):
    return Finding(
        rule=rule,
        severity=severity,
        file=file,
        subject=subject,
        evidence=evidence or subject or file,
        explanation=explanation,
        remediation=remediation,
    )


def _satisfies(requirement: Requirement, version: str) -> bool | None:
    try:
        return Version(version) in requirement.specifier
    except InvalidVersion:
        return None


def analyze_dependencies(
    root: Path,
    inventory: Inventory,
    installed: dict[str, Installed],
    *,
    groups: frozenset[str] = frozenset(),
    limits: ScanLimits = DEFAULT_LIMITS,
) -> Dependencies:
    result = Dependencies(installed=installed)
    active: dict[str, list[tuple[Declaration, Requirement]]] = {}
    seen = set()
    max_declarations = limits.max_entries
    declaration_count = 0

    def add(raw, source, group, location, constraint=False):
        nonlocal declaration_count
        declaration_count += 1
        if declaration_count > max_declarations:
            if declaration_count == max_declarations + 1:
                result.findings.append(
                    _finding(
                        "DEP_LIMIT",
                        "medium",
                        source,
                        "Declaration limit reached.",
                        "Scan with a larger entry limit if appropriate.",
                    )
                )
            return
        try:
            request = Requirement(raw) if isinstance(raw, str) else None
        except InvalidRequirement:
            request = None
        if request is None:
            is_reference = isinstance(raw, str) and raw.strip().startswith(
                ("-", ".", "/", "~", "git+", "http:", "https:", "file:")
            )
            result.findings.append(
                _finding(
                    "DEP_UNSUPPORTED" if is_reference else "DEP_INVALID",
                    "high",
                    source,
                    "Unsupported dependency reference."
                    if is_reference
                    else "Invalid requirement syntax or version specifier.",
                    "Use a PEP 508 requirement with a valid version specifier.",
                    str(location),
                    f"Entry {location}",
                )
            )
            return
        name = canonicalize_name(request.name)
        try:
            enabled = (not group or group in groups) and (
                request.marker is None or request.marker.evaluate({"extra": group})
            )
        except (ValueError, KeyError, InvalidMarker):
            enabled = False
            result.findings.append(
                _finding(
                    "DEP_MARKER",
                    "medium",
                    source,
                    "The environment marker could not be evaluated.",
                    "Review the marker against the target environment.",
                    name,
                )
            )
        item = Declaration(
            name,
            str(request.specifier),
            group,
            source,
            enabled,
            "present" if request.marker else None,
            tuple(sorted(request.extras)),
            constraint,
            bool(request.url),
        )
        result.declared.append(item)
        if request.url:
            result.findings.append(
                _finding(
                    "DEP_UNSUPPORTED",
                    "medium",
                    source,
                    "Direct URL dependency was left unresolved.",
                    "Verify and record its version through a trusted environment or lockfile.",
                    name,
                    f"{name} uses a direct URL",
                )
            )
            return
        signature = (
            name,
            group,
            str(request.specifier),
            str(request.marker),
            item.extras,
            constraint,
        )
        if signature in seen:
            result.findings.append(
                _finding(
                    "DEP_DUPLICATE",
                    "low",
                    source,
                    "Duplicate dependency declaration.",
                    "Keep one authoritative declaration for this scope.",
                    name,
                )
            )
        seen.add(signature)
        if enabled:
            active.setdefault(name, []).append((item, request))
        if not constraint and not any(
            spec.operator in ("==", "===") and not spec.version.endswith(".*")
            for spec in request.specifier
        ):
            result.findings.append(
                _finding(
                    "DEP_UNPINNED",
                    "low",
                    source,
                    "Dependency has no exact version pin.",
                    "Use a reproducible lock or constraints file for deployments.",
                    name,
                )
            )

    def failed_read(source):
        result.findings.append(
            _finding(
                "DEP_UNREADABLE",
                "medium",
                source,
                "Dependency declarations could not be read.",
                "Check file syntax, encoding, size and availability.",
            )
        )

    if "pyproject.toml" in inventory.files:
        try:
            project = tomllib.loads(
                read_file(
                    root,
                    "pyproject.toml",
                    limits.max_file_bytes,
                )
            ).get("project", {})
        except (OSError, ValueError):
            failed_read("pyproject.toml")
            project = {}
        if isinstance(project, dict):
            sections = {"": project.get("dependencies", [])}
            optional = project.get("optional-dependencies", {})
            if isinstance(optional, dict):
                for name, value in optional.items():
                    try:
                        canonicalize_name(name, validate=True)
                    except InvalidName:
                        add(None, "pyproject.toml", "", 0)
                    else:
                        sections[name] = value
            for group, entries in sections.items():
                if not isinstance(entries, list):
                    add(None, "pyproject.toml", group, 0)
                    continue
                for index, raw in enumerate(entries, 1):
                    add(raw, "pyproject.toml", group, index)

    visited = set()
    stack = set()

    def read_requirements(source, constraint=False):
        key = (source, constraint)
        if key in stack or len(visited) >= min(limits.max_entries, 100):
            result.findings.append(
                _finding(
                    "DEP_INCLUDE_LIMIT",
                    "medium",
                    source,
                    "Requirements include is cyclic or exceeds the include limit.",
                    "Flatten nested requirements files and remove include cycles.",
                )
            )
            return
        if key in visited:
            return
        visited.add(key)
        stack.add(key)
        try:
            try:
                body = read_file(root, source, limits.max_file_bytes)
            except (OSError, ValueError):
                failed_read(source)
                return
            logical = re.sub(r"\\\r?\n", "", body)
            for index, line in enumerate(logical.splitlines(), 1):
                raw = re.split(r"\s+#", line.strip(), maxsplit=1)[0]
                if not raw or raw.startswith("#"):
                    continue
                include = re.fullmatch(
                    r"(?:(--requirement|--constraint)(?:=|\s+)|(-r|-c)\s*)(.+)",
                    raw,
                )
                if include:
                    try:
                        parts = shlex.split(include[3])
                    except ValueError:
                        parts = []
                    part = PurePosixPath(parts[0]) if len(parts) == 1 else PurePosixPath(".")
                    if (
                        not part.parts
                        or part.is_absolute()
                        or ".." in part.parts
                        or ":" in part.as_posix()
                        or part.name.startswith(".")
                        or part.suffix not in {".txt", ".in"}
                    ):
                        add("-", source, "", index)
                    else:
                        target = (PurePosixPath(source).parent / part).as_posix()
                        read_requirements(
                            target,
                            constraint or (include[1] or include[2]) in {"-c", "--constraint"},
                        )
                    continue
                raw = re.split(r"\s+--hash(?:=|\s)", raw, maxsplit=1)[0].strip()
                add(raw, source, "", index, constraint)
        finally:
            stack.remove(key)

    for source in ("requirements.txt", "requirements-dev.txt"):
        if source in inventory.files:
            read_requirements(source)

    for name, requirements in sorted(active.items()):
        declared = [item for item, _ in requirements if not item.constraint]
        if not declared:
            continue
        installed_dist = installed.get(name)
        if installed_dist is None:
            result.findings.append(
                _finding(
                    "DEP_MISSING",
                    "medium",
                    declared[0].file,
                    "Active dependency is missing from the inspected environment.",
                    "Check the selected environment and install only after independent review.",
                    name,
                )
            )
        exact = {
            spec.version
            for _, req in requirements
            for spec in req.specifier
            if spec.operator == "==" and "*" not in spec.version
        }
        if exact and not any(all(_satisfies(req, pin) for _, req in requirements) for pin in exact):
            result.findings.append(
                _finding(
                    "DEP_CONFLICT",
                    "high",
                    declared[0].file,
                    "An exact pin is incompatible with the combined active requirements.",
                    "Reconcile the active constraints in the listed dependency declarations.",
                    name,
                )
            )
        if installed_dist and installed_dist.version:
            for item, req in requirements:
                if _satisfies(req, installed_dist.version) is False:
                    result.findings.append(
                        _finding(
                            "DEP_VERSION",
                            "high",
                            item.file,
                            "Installed version violates an active requirement.",
                            "Use an environment with a version that satisfies the reviewed specifier.",
                            name,
                            f"{name} {installed_dist.version} does not satisfy {item.specifier}",
                        )
                    )
    return result
