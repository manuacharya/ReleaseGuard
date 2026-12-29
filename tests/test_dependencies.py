from releaseguard.dependencies import Installed, analyze_dependencies
from releaseguard.discovery import discover


def test_reads_installed_and_declarations(fixtures):
    root = fixtures / "healthy"
    result = analyze_dependencies(root, discover(root), {"example-core": Installed("2.1")})
    assert [(item.name, item.specifier) for item in result.declared] == [("example-core", "==2.1")]
    assert result.findings == []


def test_requirements_includes_markers_and_conflicts(tmp_path):
    root = tmp_path
    (root / "requirements.txt").write_text(
        "demo==1\ndemo==1 # duplicate\n-c limits.txt\n"
        "never==1; python_version < '2'\nremote @ https://example.invalid/private\n"
        "malformed=>1\n-r ../outside.txt\n"
    )
    (root / "limits.txt").write_text("demo>=2\n")
    result = analyze_dependencies(root, discover(root), {"demo": Installed("3")})
    rules = {item.rule for item in result.findings}
    assert {
        "DEP_DUPLICATE",
        "DEP_CONFLICT",
        "DEP_VERSION",
        "DEP_UNSUPPORTED",
        "DEP_INVALID",
    } <= rules
    assert not any(item.rule == "DEP_MISSING" for item in result.findings)
    assert not next(item for item in result.declared if item.name == "never").active
    assert "https://" not in repr(result)


def test_direct_reference_visible_without_url(tmp_path):
    from releaseguard.graph import build_graph

    (tmp_path / "requirements.txt").write_text(
        "demo @ https://example.invalid/synthetic-secret\n",
    )
    result = analyze_dependencies(tmp_path, discover(tmp_path), {})
    graph = build_graph(result)
    assert graph.packages[0].declared == ("Direct URL",)
    assert graph.unresolved == ["demo (direct URL)"]
    assert "synthetic-secret" not in repr((result, graph))
