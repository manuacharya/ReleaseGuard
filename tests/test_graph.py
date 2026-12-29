from releaseguard.dependencies import Declaration, Dependencies, Installed
from releaseguard.graph import ROOT, build_graph, inventory_export


def test_graph_cycles_depth_and_missing():
    graph = build_graph(
        Dependencies(
            declared=[Declaration("alpha", "==1", "", "requirements.txt", True, None, ())],
            installed={
                "alpha": Installed("1", ("beta", "missing")),
                "beta": Installed("2", ("alpha",)),
            },
        )
    )
    assert graph.cycles == [["alpha", "beta"]]
    assert graph.unresolved == ["missing"]
    assert (ROOT, "alpha") in graph.edges
    assert {item.name: item.depth for item in graph.packages} == {
        "alpha": 1,
        "beta": 2,
        "missing": 2,
    }
    snapshot = graph.snapshot()
    assert snapshot["statistics"]["resolved"] == 0
    assert "beta" in inventory_export(snapshot["packages"], "csv")


def test_graph_bounds_and_optional_metadata():
    deps = Dependencies(
        declared=[Declaration("a", "", "", "requirements.txt", True, None, ("feature",))],
        installed={"a": Installed("1", ("b; extra == 'feature'", "c", "d"))},
    )
    assert build_graph(deps, 2).truncated
    assert ("a", "b") in build_graph(deps).edges
