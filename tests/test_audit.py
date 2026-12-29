import json
import subprocess

import pytest

from releaseguard import audit
from releaseguard.discovery import discover
from releaseguard.graph import Package
from releaseguard.hygiene import inspect_hygiene


def package(version, name="releaseguard-fixture-risk"):
    return Package(name, True, True, (), version, None, 1, 0)


@pytest.mark.parametrize(
    ("version", "status"),
    [
        ("1.1", "with_findings"),
        ("2.0", "with_findings"),
        ("1.2", "no_known_findings"),
        ("2.1", "no_known_findings"),
        (None, "incomplete"),
    ],
)
def test_simulated_ranges(version, status):
    result = audit.simulate([package(version)])
    assert result.status == status
    assert all(item.simulated for item in result.advisories)
    assert audit.simulate([package("2.0")], None).status == "incomplete"


def test_live_requires_approval_and_handles_failure(monkeypatch):
    with pytest.raises(PermissionError):
        audit.audit_packages([package("2.0")], "live")
    monkeypatch.setattr(audit, "find_spec", lambda name: None)
    assert audit.audit_packages([package("2.0")], "live", live_approved=True).status == "incomplete"


def test_live_response_and_skipped_advisory(monkeypatch):
    monkeypatch.setattr(audit, "find_spec", lambda name: True)
    payload = {
        "dependencies": [
            {
                "name": "demo",
                "version": "2",
                "vulns": [{"id": "PYSEC-2000-1", "fix_versions": ["3"]}],
            },
            {"name": "other", "skip_reason": "private URL hidden here"},
        ]
    }
    response = subprocess.CompletedProcess([], 1, json.dumps(payload).encode())
    monkeypatch.setattr(audit.subprocess, "run", lambda *args, **kwargs: response)
    result = audit.audit_packages(
        [package("2", "demo"), package("2", "other")],
        "live",
        live_approved=True,
    )
    assert result.status == "incomplete"
    assert result.advisories[0].fixes == ("3",)
    assert "private URL" not in repr(result)


def test_credential_redaction(fixtures):
    root = fixtures / "simulated"
    results = inspect_hygiene(root, discover(root))
    assert [item.rule for item in results] == ["HY_CREDENTIAL"]
    assert "synthetic-value" not in repr(results)


def test_live_timeout_is_incomplete(monkeypatch):
    monkeypatch.setattr(audit, "find_spec", lambda name: True)

    def timeout(command, **options):
        raise subprocess.TimeoutExpired(command, options["timeout"])

    monkeypatch.setattr(audit.subprocess, "run", timeout)
    result = audit.audit_packages([package("2", "demo")], "live", live_approved=True)
    assert result.status == "incomplete"
    assert result.checked == 0


def test_hygiene_reads_git_tracking_without_reading_secret_values(tmp_path):
    subprocess.run(["git", "-C", str(tmp_path), "init", "-q", "-b", "main"], check=True)
    (tmp_path / ".env").write_text("TOKEN=synthetic-env-secret")
    (tmp_path / ".env.local").write_text("TOKEN=synthetic-untracked")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "file.txt").write_text("generated")
    subprocess.run(
        [
            "git",
            "-C",
            str(tmp_path),
            "-c",
            "index.version=2",
            "add",
            "-f",
            ".env",
            ".venv/file.txt",
        ],
        check=True,
    )
    findings = inspect_hygiene(tmp_path, discover(tmp_path))
    assert ("HY_ENV", ".env") in {(finding.rule, finding.file) for finding in findings}
    assert ("HY_ARTIFACT", ".venv") in {(finding.rule, finding.file) for finding in findings}
    assert all(finding.file != ".env.local" for finding in findings)
    assert "synthetic-env-secret" not in repr(findings)
