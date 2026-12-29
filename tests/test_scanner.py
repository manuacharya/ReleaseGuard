from releaseguard.dependencies import Installed
from releaseguard.reports import export_report
from releaseguard.scanner import scan_repository


def test_scanner_blocks_invalid_packaging(fixtures):
    snapshot = scan_repository(fixtures / "broken", installed={})
    assert snapshot["readiness"]["state"] == "Blocked"
    assert snapshot["audit"]["status"] == "not_audited"
    assert snapshot["findings"][0]["severity"] == "critical"


def test_no_audit_is_insufficient_and_reports_have_context(fixtures):
    snapshot = scan_repository(fixtures / "healthy", installed={"example-core": Installed("2.1")})
    assert snapshot["readiness"]["state"] == "Insufficient Evidence"
    assert "not_audited" in export_report(snapshot, "csv")
    assert "Security audit coverage" in export_report(snapshot, "markdown")
    snapshot["inventory"]["name"] = "=SUM(1)"
    assert "'=SUM(1)" in export_report(snapshot, "csv")


def test_simulation_remains_visible_in_exports(fixtures):
    snapshot = scan_repository(
        fixtures / "simulated",
        mode="simulation",
        installed={"releaseguard-fixture-risk": Installed("2.0")},
    )
    assert snapshot["audit"]["status"] == "with_findings"
    assert "SIM-RG-001" in export_report(snapshot, "markdown")
    assert "(simulated)" in export_report(snapshot, "markdown")
    assert "synthetic-value" not in export_report(snapshot, "json")


def test_readiness_requires_clean_evaluated_live_audit(fixtures, monkeypatch):
    from releaseguard.audit import Audit

    monkeypatch.setattr(
        "releaseguard.scanner.audit_packages",
        lambda *args, **kwargs: Audit(
            "live", "no_known_findings", 1, 1, "Verified advisory coverage."
        ),
    )
    snapshot = scan_repository(
        fixtures / "healthy",
        mode="live",
        live_approved=True,
        installed={"example-core": Installed("2.1")},
    )
    assert snapshot["readiness"]["state"] == "Ready based on evaluated checks"
