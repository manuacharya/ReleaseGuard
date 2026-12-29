from releaseguard.discovery import discover
from releaseguard.validation import validate


def test_packaging_placeholder_regression(fixtures):
    root = fixtures / "broken"
    findings = validate(root, discover(root))
    rules = {item.rule for item in findings}
    assert {
        "PKG_VERSION_PLACEHOLDER",
        "PKG_NAME",
        "PKG_PYTHON",
        "PKG_README",
        "PKG_BUILD_SYSTEM",
    } <= rules
    assert (
        next(item.severity for item in findings if item.rule == "PKG_VERSION_PLACEHOLDER")
        == "critical"
    )
    assert "$version" not in repr(findings)


def test_workflow_and_healthy_metadata(fixtures, tmp_path):
    root = fixtures / "healthy"
    assert validate(root, discover(root)) == []
    (tmp_path / "pyproject.toml").write_text("[project")
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "ci.yml").write_text("on: push\njobs: [invalid")
    rules = {item.rule for item in validate(tmp_path, discover(tmp_path))}
    assert {"PKG_TOML", "CI_INVALID", "CI_CHECK_MISSING"} <= rules
