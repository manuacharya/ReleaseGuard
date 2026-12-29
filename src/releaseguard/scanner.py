"""Independent scanner and transparent release readiness rules."""

from dataclasses import asdict, dataclass
from pathlib import Path

from .audit import Audit, AuditMode, audit_packages
from .dependencies import Installed, analyze_dependencies, installed_distributions
from .discovery import DEFAULT_LIMITS, ScanLimits, discover
from .graph import build_graph
from .hygiene import inspect_hygiene
from .models import Finding
from .validation import validate

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(frozen=True)
class Check:
    label: str
    state: str
    detail: str


def evaluate(findings: list[Finding], audit: Audit, inventory, graph) -> dict:
    checks = []

    def findings_check(label, prefixes, detail):
        count = sum(
            item.rule.startswith(prefixes)
            and item.severity in {"critical", "high", "medium", "low"}
            for item in findings
        )
        checks.append(
            Check(
                label,
                "Attention" if count else "Passed",
                f"{count} finding(s)" if count else detail,
            )
        )

    findings_check("Packaging", ("PKG_",), "Static packaging checks passed.")
    findings_check("Dependency consistency", ("DEP_", "GRAPH_"), "Dependency checks passed.")
    findings_check("Repository hygiene", ("HY_",), "No hygiene issues found in evaluated files.")
    findings_check("Continuous integration", ("CI_",), "Expected verification commands found.")
    live_covered = audit.mode == "live" and audit.status in {"with_findings", "no_known_findings"}
    checks.append(
        Check(
            "Security audit coverage",
            "Attention"
            if audit.mode == "live" and audit.advisories
            else "Passed"
            if live_covered
            else "Unknown",
            f"{audit.checked}/{audit.eligible} active packages checked. {audit.message}",
        )
    )
    for label, filename in (
        ("README documentation", "README.md"),
        ("License", "LICENSE"),
        ("Release metadata", "CHANGELOG.md"),
    ):
        present = filename in inventory.files
        checks.append(
            Check(
                label,
                "Passed" if present else "Attention",
                f"{filename} located." if present else f"Expected root {filename}.",
            )
        )
    has_tests = bool(inventory.tests)
    checks.append(
        Check(
            "Test presence",
            "Passed" if has_tests else "Attention",
            "Test directory located." if has_tests else "No test directory found.",
        )
    )
    checks.append(
        Check(
            "Scan coverage",
            "Unknown" if inventory.limited or inventory.skipped or graph.truncated else "Passed",
            f"{inventory.entries_examined} filesystem entries examined.",
        )
    )
    blocked = any(item.severity == "critical" and not item.simulated for item in findings)
    actionable = any(
        item.severity in {"high", "medium", "low"} and not item.simulated for item in findings
    ) or any(
        item.state == "Attention"
        for item in checks
        if item.label
        in {
            "README documentation",
            "License",
            "Release metadata",
            "Test presence",
        }
    )
    uncertain = any(item.state == "Unknown" for item in checks) or any(
        item.rule in {"PKG_DYNAMIC_VERSION", "HY_TRACKING_UNKNOWN", "DEP_LIMIT", "HY_LIMIT"}
        for item in findings
    )
    if blocked:
        state = "Blocked"
    elif actionable:
        state = "Needs Attention"
    elif uncertain:
        state = "Insufficient Evidence"
    else:
        state = "Ready based on evaluated checks"
    return {"state": state, "checks": [asdict(check) for check in checks]}


def scan_repository(
    root: Path,
    *,
    mode: AuditMode = "off",
    live_approved: bool = False,
    groups: frozenset[str] = frozenset(),
    installed: dict[str, Installed] | None = None,
    limits: ScanLimits = DEFAULT_LIMITS,
) -> dict:
    inventory = discover(root, limits)
    available = installed_distributions() if installed is None else installed
    dependencies = analyze_dependencies(root, inventory, available, groups=groups, limits=limits)
    graph = build_graph(dependencies)
    audit = audit_packages(graph.packages, mode, live_approved=live_approved)
    if mode != "off" and graph.truncated:
        audit.status = "incomplete"
        audit.message += " The dependency graph reached its size limit."
    findings = (
        dependencies.findings
        + validate(root, inventory, limits)
        + inspect_hygiene(
            root,
            inventory,
            limits,
        )
    )
    if graph.cycles:
        findings.append(
            Finding(
                rule="GRAPH_CYCLE",
                severity="low",
                file=".",
                evidence=f"{len(graph.cycles)} component(s)",
                explanation="Installed dependency metadata contains circular relationships.",
                remediation="Review the affected groups in the dependency graph.",
            )
        )
    if graph.unresolved or graph.truncated:
        findings.append(
            Finding(
                rule="GRAPH_UNRESOLVED",
                severity="medium",
                file=".",
                evidence=f"{len(graph.unresolved)} unresolved reference(s)",
                explanation="Some active relationships could not be inspected completely.",
                remediation="Review the dependency graph and use a trusted environment with matching versions.",
            )
        )
    for advisory in audit.advisories:
        fixes = (
            f"Review available fixes at {', '.join(advisory.fixes)}."
            if advisory.fixes
            else (
                "Review the advisory and evaluate upgrading or replacing the affected dependency."
            )
        )
        findings.append(
            Finding(
                rule="AUDIT_ADVISORY",
                severity="high",
                file=".",
                subject=f"{advisory.package}/{advisory.id}",
                evidence=f"{advisory.id} affects {advisory.package} {advisory.installed} ({advisory.source})",
                explanation="Simulated vulnerability match."
                if advisory.simulated
                else "The advisory source reports this installed version as affected.",
                remediation=fixes,
                simulated=advisory.simulated,
            )
        )
    findings.sort(
        key=lambda item: (SEVERITY_ORDER[item.severity], item.rule, item.file, item.subject)
    )
    return {
        "schema_version": 1,
        "inventory": asdict(inventory),
        "declarations": [asdict(item) for item in dependencies.declared],
        "environment": "synthetic fixture" if installed is not None else "local Python environment",
        "graph": graph.snapshot(),
        "audit": asdict(audit),
        "findings": [item.model_dump() for item in findings],
        "readiness": evaluate(findings, audit, inventory, graph),
    }
