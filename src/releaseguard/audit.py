"""Offline examples and explicit installed-environment advisory lookup."""

import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from importlib.util import find_spec
from typing import Literal

from packaging.specifiers import SpecifierSet
from packaging.utils import InvalidName, canonicalize_name
from packaging.version import InvalidVersion, Version

from .graph import Package

AuditMode = Literal["off", "simulation", "live"]
AuditStatus = Literal["not_audited", "with_findings", "no_known_findings", "incomplete"]
ADVISORY_ID = re.compile(r"(?:PYSEC|GHSA|CVE|OSV)-[A-Za-z0-9-]{1,72}")


@dataclass(frozen=True)
class Advisory:
    id: str
    package: str
    affected: str
    installed: str
    fixes: tuple[str, ...]
    source: str
    simulated: bool


@dataclass
class Audit:
    mode: AuditMode
    status: AuditStatus
    checked: int
    eligible: int
    message: str
    advisories: list[Advisory] = field(default_factory=list)


@dataclass(frozen=True)
class FictionalAdvisory:
    id: str
    ranges: tuple[str, ...]
    fixes: tuple[str, ...]


DEMO_CATALOG = {
    "releaseguard-fixture-risk": (
        FictionalAdvisory("SIM-RG-001", (">=1,<1.2", ">=2,<2.1"), ("1.2", "2.1")),
    ),
    "example-core": (),
    "releaseguard-fixture-helper": (),
    "releaseguard-fixture-shared": (),
}
LIVE_SOURCE = "PyPI Advisory Database via pip-audit"


def _version(raw) -> str | None:
    if not isinstance(raw, str) or len(raw) > 100:
        return None
    try:
        return str(Version(raw))
    except InvalidVersion:
        return None


def _finish(mode, count, eligibility, advisories, message):
    if count != eligibility or not eligibility:
        status = "incomplete"
    else:
        status = "with_findings" if advisories else "no_known_findings"
    return Audit(mode, status, count, eligibility, message, advisories)


def simulate(packages: list[Package], catalog=DEMO_CATALOG) -> Audit:
    eligible = [package for package in packages if package.active]
    checked = 0
    advisories = []
    for package in eligible:
        version = _version(package.installed)
        if version is None or catalog is None or package.name not in catalog:
            continue
        checked += 1
        for item in catalog[package.name]:
            if any(Version(version) in SpecifierSet(specifier) for specifier in item.ranges):
                advisories.append(
                    Advisory(
                        item.id,
                        package.name,
                        " or ".join(item.ranges),
                        version,
                        item.fixes,
                        "ReleaseGuard fictional fixture",
                        True,
                    )
                )
    return _finish(
        "simulation",
        checked,
        len(eligible),
        advisories,
        "Simulated. Coverage is limited to packages in the fictional catalog.",
    )


def _live(packages: list[Package]) -> Audit:
    eligible = {item.name: _version(item.installed) for item in packages if item.active}
    unavailable = Audit(
        "live",
        "incomplete",
        0,
        len(eligible),
        "The live audit was unavailable. Check pip-audit installation and advisory service access.",
    )
    if not eligible or not find_spec("pip_audit"):
        return unavailable
    env = {key: value for key, value in os.environ.items() if not key.startswith("PIP_AUDIT_")}
    command = [
        sys.executable,
        "-I",
        "-m",
        "pip_audit",
        "--local",
        "--no-deps",
        "--disable-pip",
        "--format",
        "json",
        "--vulnerability-service",
        "pypi",
        "--desc",
        "off",
        "--aliases",
        "off",
        "--progress-spinner",
        "off",
        "--timeout",
        "5",
    ]
    try:
        with tempfile.TemporaryDirectory(prefix="releaseguard-audit-") as working:
            result = subprocess.run(
                command,
                cwd=working,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=45,
                check=False,
            )
        if result.returncode not in {0, 1} or len(result.stdout) > 2 * 1024 * 1024:
            return unavailable
        response = json.loads(result.stdout)
        rows = response["dependencies"]
        if not isinstance(rows, list):
            return unavailable
        checked = set()
        advisories = []
        for row in rows:
            name = canonicalize_name(row["name"], validate=True)
            version = _version(row.get("version"))
            if not version or eligible.get(name) != version or "skip_reason" in row:
                continue
            vulns = row["vulns"]
            if not isinstance(vulns, list):
                return unavailable
            for vuln in vulns:
                identifier = vuln["id"]
                if not isinstance(identifier, str) or not ADVISORY_ID.fullmatch(identifier):
                    return unavailable
                fixes = tuple(v for raw in vuln.get("fix_versions", []) if (v := _version(raw)))
                advisories.append(
                    Advisory(
                        identifier,
                        name,
                        version,
                        version,
                        fixes,
                        LIVE_SOURCE,
                        False,
                    )
                )
            checked.add(name)
        if result.returncode == 1 and not any(row.get("vulns") for row in rows):
            return unavailable
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        InvalidName,
        subprocess.TimeoutExpired,
    ):
        return unavailable
    return _finish(
        "live",
        len(checked),
        len(eligible),
        advisories,
        "Known advisories for matching versions in the trusted local Python environment.",
    )


def audit_packages(packages: list[Package], mode: AuditMode, *, live_approved=False) -> Audit:
    if mode == "simulation":
        return simulate(packages)
    if mode == "live":
        if not live_approved:
            raise PermissionError("Live audit requires explicit approval")
        return _live(packages)
    return Audit(
        "off", "not_audited", 0, sum(item.active for item in packages), "Audit not requested."
    )
