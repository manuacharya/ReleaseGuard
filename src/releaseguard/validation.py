"""Static packaging and workflow checks. Project files are never executed."""

import configparser
import re
import tomllib
from pathlib import Path

import yaml
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import InvalidName, canonicalize_name
from packaging.version import InvalidVersion, Version

from .discovery import DEFAULT_LIMITS, Inventory, ScanLimits, read_file
from .models import Finding

VERSION_LITERAL = re.compile(
    r"""(?m)^__version__\s*(?::\s*str)?\s*=\s*['"]([A-Za-z0-9.!+_-]{1,80})['"]\s*(?:#.*)?$"""
)
CI_CHECKS = {
    "install": r"(?:^|[\s;&])pip\s+install\b",
    "dependency consistency": r"(?:^|[\s;&])pip\s+check\b",
    "lint": r"(?:^|[\s;&])ruff\s+check\b",
    "tests": r"(?:^|[\s;&])pytest\b",
}


def validate(
    root: Path, inventory: Inventory, limits: ScanLimits = DEFAULT_LIMITS
) -> list[Finding]:
    findings = []

    def add(rule, severity, filename, evidence, explanation, remediation, subject=""):
        findings.append(
            Finding(
                rule=rule,
                severity=severity,
                file=filename,
                evidence=evidence,
                explanation=explanation,
                remediation=remediation,
                subject=subject,
            )
        )

    def check_metadata(project, file, *, legacy=False):
        dynamic = project.get("dynamic", [])
        dynamic = dynamic if isinstance(dynamic, list) else []
        name = project.get("name")
        normalized = None
        try:
            normalized = canonicalize_name(name, validate=True) if isinstance(name, str) else None
        except InvalidName:
            pass
        if not normalized:
            add(
                "PKG_NAME",
                "critical",
                file,
                "Package name is missing or invalid",
                "Package names must follow Python distribution naming rules.",
                "Set a valid distribution name.",
            )
        version = project.get("version")
        if "version" in dynamic and version is None:
            add(
                "PKG_DYNAMIC_VERSION",
                "info",
                file,
                "Version is declared dynamic",
                "The release version cannot be verified without building.",
                "Verify the generated version in a trusted build.",
            )
        else:
            parsed = None
            try:
                parsed = Version(version) if isinstance(version, str) else None
            except InvalidVersion:
                pass
            if parsed is None:
                placeholder = isinstance(version, str) and bool(re.search(r"\$|\{.+\}", version))
                add(
                    "PKG_VERSION_PLACEHOLDER" if placeholder else "PKG_VERSION",
                    "critical",
                    file,
                    "Version field contains a placeholder"
                    if placeholder
                    else "Version field does not contain a valid PEP 440 value",
                    "Packaging requires a valid distribution version.",
                    "Use an explicit PEP 440 version such as 1.2.0 or configure a trusted provider.",
                )
            elif normalized:
                module = normalized.replace("-", "_")
                for source in (
                    f"src/{module}/__init__.py",
                    f"{module}/__init__.py",
                    f"{module}.py",
                ):
                    try:
                        contents = read_file(root, source, limits.max_file_bytes)
                    except (OSError, ValueError):
                        continue
                    literal = VERSION_LITERAL.search(contents)
                    if literal:
                        try:
                            matches = Version(literal[1]) == parsed
                        except InvalidVersion:
                            matches = False
                        if not matches:
                            add(
                                "PKG_VERSION_MISMATCH",
                                "high",
                                source,
                                "Literal application version differs from package metadata",
                                "Two verifiable version declarations disagree.",
                                "Keep the package and application versions in sync.",
                            )
                    break
        python = project.get("requires-python")
        if python is not None:
            try:
                if not isinstance(python, str) or not python.strip():
                    raise InvalidSpecifier
                SpecifierSet(python)
            except InvalidSpecifier:
                add(
                    "PKG_PYTHON",
                    "critical",
                    file,
                    "Invalid requires-python specifier",
                    "Python compatibility cannot be determined.",
                    "Use a specifier such as >=3.12.",
                )
        elif not legacy:
            add(
                "PKG_PYTHON_MISSING",
                "low",
                file,
                "No requires-python value",
                "Consumers cannot see the supported Python range.",
                "Declare supported Python versions.",
            )
        if not isinstance(project.get("description"), str) or not project["description"].strip():
            add(
                "PKG_DESCRIPTION",
                "low",
                file,
                "Description is absent",
                "Package metadata has no useful description.",
                "Add a short package description.",
            )
        readme = project.get("readme")
        referenced = readme.get("file") if isinstance(readme, dict) else readme
        if readme is not None and not (
            isinstance(readme, dict) and isinstance(readme.get("text"), str) and referenced is None
        ):
            try:
                if not isinstance(referenced, str) or not referenced.strip():
                    raise ValueError
                read_file(root, referenced, limits.max_file_bytes)
            except (OSError, ValueError):
                add(
                    "PKG_README",
                    "high",
                    file,
                    "Referenced README cannot be read within the repository",
                    "Packaging metadata references an unavailable README.",
                    "Correct the relative path and include the file.",
                )

    package_file = "pyproject.toml"
    if package_file in inventory.files:
        try:
            data = tomllib.loads(read_file(root, package_file, limits.max_file_bytes))
        except (OSError, ValueError):
            add(
                "PKG_TOML",
                "critical",
                package_file,
                "TOML could not be parsed",
                "Package configuration is invalid or unreadable.",
                "Validate syntax and UTF-8 encoding.",
            )
        else:
            project = data.get("project")
            if isinstance(project, dict):
                check_metadata(project, package_file)
                build = data.get("build-system")
                if (
                    not isinstance(build, dict)
                    or not isinstance(build.get("requires"), list)
                    or not all(isinstance(item, str) for item in build["requires"])
                ):
                    add(
                        "PKG_BUILD_SYSTEM",
                        "medium",
                        package_file,
                        "Build-system requirements are missing or invalid",
                        "The project does not provide explicit, usable build requirements.",
                        "Declare the build-system requirements and backend.",
                    )
            elif project is not None or not {"setup.cfg", "setup.py"}.intersection(inventory.files):
                add(
                    "PKG_METADATA",
                    "high",
                    package_file,
                    "No usable project table",
                    "Standard project metadata could not be inspected.",
                    "Declare project metadata or document the build backend's metadata configuration.",
                )

    if "setup.cfg" in inventory.files:
        parser = configparser.ConfigParser(interpolation=None)
        try:
            parser.read_string(read_file(root, "setup.cfg", limits.max_file_bytes))
        except (OSError, ValueError, configparser.Error):
            add(
                "PKG_SETUP_CFG",
                "critical",
                "setup.cfg",
                "Configuration could not be parsed",
                "Legacy configuration is invalid or unreadable.",
                "Correct the INI syntax.",
            )
        else:
            if parser.has_section("metadata"):
                project = dict(parser["metadata"])
                version = project.get("version", "")
                if version.startswith(("attr:", "file:")):
                    project.pop("version")
                    project["dynamic"] = ["version"]
                if parser.has_option("options", "python_requires"):
                    project["requires-python"] = parser["options"]["python_requires"]
                if package_file not in inventory.files:
                    check_metadata(project, "setup.cfg", legacy=True)
    if not {"pyproject.toml", "setup.cfg", "setup.py"} & inventory.files.keys():
        add(
            "PKG_ABSENT",
            "high",
            ".",
            "No recognized root packaging configuration",
            "Static validation could not establish package metadata.",
            "Include and document a supported packaging configuration.",
        )
    elif (
        "setup.py" in inventory.files
        and not {"setup.cfg", "pyproject.toml"} & inventory.files.keys()
    ):
        add(
            "PKG_SETUP_DYNAMIC",
            "medium",
            "setup.py",
            "Build script detected",
            "Static checks could not establish build metadata from this script.",
            "Move declarative metadata to pyproject.toml or verify in a trusted build.",
        )

    workflows = [name for name in inventory.files if name.startswith(".github/workflows/")]
    checks = set()
    workflow_budget = 4 * 1024 * 1024
    for workflow in workflows:
        workflow_budget -= inventory.files[workflow]
        if workflow_budget < 0:
            add(
                "CI_SCAN_LIMIT",
                "medium",
                ".github/workflows",
                "Workflow byte budget reached",
                "Some workflows could not be inspected.",
                "Review remaining workflows manually.",
            )
            break
        try:
            data = yaml.load(
                read_file(root, workflow, limits.max_file_bytes), Loader=yaml.BaseLoader
            )
            jobs = data.get("jobs") if isinstance(data, dict) else None
            if not isinstance(jobs, dict) or not jobs or "on" not in data:
                raise ValueError
            seen_steps = set()
            for job in {id(job): job for job in jobs.values()}.values():
                if not isinstance(job, dict):
                    raise ValueError
                if "steps" not in job:
                    continue
                steps = job["steps"]
                if id(steps) in seen_steps:
                    continue
                if not isinstance(steps, list) or any(not isinstance(step, dict) for step in steps):
                    raise ValueError
                seen_steps.add(id(steps))
                for step in {id(step): step for step in steps}.values():
                    run = step.get("run")
                    if isinstance(run, str):
                        checks.update(
                            name for name, regex in CI_CHECKS.items() if re.search(regex, run)
                        )
        except (OSError, ValueError, yaml.YAMLError, RecursionError):
            add(
                "CI_INVALID",
                "high",
                workflow,
                "Workflow YAML or jobs structure is invalid",
                "Workflow verification could not be assessed.",
                "Correct the YAML and verify the workflow structure.",
            )
    for check in sorted(CI_CHECKS.keys() - checks):
        add(
            "CI_CHECK_MISSING",
            "low",
            ".github/workflows",
            f"No recognized {check} step",
            "The expected CI verification step was not found in workflow run commands.",
            f"Add or document a CI step for {check}.",
            check,
        )
    return findings
