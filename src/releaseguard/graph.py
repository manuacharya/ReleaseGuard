"""Bounded package graph derived from installed metadata."""

import csv
import io
import json
from collections import defaultdict, deque
from dataclasses import asdict, dataclass

import networkx as nx
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from .dependencies import Dependencies

ROOT = "@project"


@dataclass(frozen=True)
class Package:
    name: str
    direct: bool
    active: bool
    declared: tuple[str, ...]
    installed: str | None
    resolved: str | None
    depth: int | None
    dependents: int


@dataclass
class DependencyGraph:
    packages: list[Package]
    edges: list[tuple[str, str]]
    cycles: list[list[str]]
    unresolved: list[str]
    truncated: bool

    def snapshot(self) -> dict:
        return {
            "packages": [asdict(package) for package in self.packages],
            "edges": self.edges,
            "cycles": self.cycles,
            "unresolved": self.unresolved,
            "truncated": self.truncated,
            "statistics": self.statistics(),
        }

    def statistics(self):
        return {
            "direct": sum(package.direct for package in self.packages),
            "transitive": sum(not package.direct for package in self.packages),
            "resolved": sum(package.resolved is not None for package in self.packages),
            "max_depth": max((package.depth or 0 for package in self.packages), default=0),
            "shared": [package.name for package in self.packages if package.dependents > 1],
            "most_connected": [
                package.name
                for package in sorted(
                    self.packages, key=lambda package: (-package.dependents, package.name)
                )[:10]
            ],
        }


def build_graph(dependencies: Dependencies, max_nodes: int = 750) -> DependencyGraph:
    graph = nx.DiGraph()
    graph.add_node(ROOT)
    declarations = defaultdict(list)
    queue = deque()
    unresolved = set()
    truncated = False
    metadata_budget = max_nodes * 8
    state_budget = max_nodes * 4
    queued = set()

    def enqueue(name, extras):
        nonlocal truncated
        for extra in ("", *extras):
            state = (name, extra)
            if state in queued:
                continue
            if len(queued) >= state_budget:
                truncated = True
                return
            queued.add(state)
            queue.append(state)

    def connect(parent, name):
        nonlocal truncated
        if name not in graph and len(graph) - 1 >= max_nodes:
            truncated = True
            return False
        graph.add_edge(parent, name)
        return True

    for item in dependencies.declared:
        if item.constraint:
            continue
        declarations[item.name].append(item)
        if item.active and connect(ROOT, item.name):
            if item.direct_reference:
                unresolved.add(f"{item.name} (direct URL)")
            else:
                enqueue(item.name, item.extras)

    while queue:
        name, extra = queue.popleft()
        dist = dependencies.installed.get(name)
        if not dist or not dist.version:
            unresolved.add(name)
            continue
        for raw in dist.requires:
            if metadata_budget <= 0:
                truncated = True
                break
            metadata_budget -= 1
            try:
                request = Requirement(raw)
                child = canonicalize_name(request.name)
                if request.marker and not request.marker.evaluate({"extra": extra}):
                    continue
            except (ValueError, KeyError, InvalidRequirement):
                unresolved.add(f"{name} (invalid installed metadata)")
                continue
            if connect(name, child):
                if request.url:
                    unresolved.add(f"{name} → {child} (direct URL)")
                    continue
                child_dist = dependencies.installed.get(child)
                if child_dist and child_dist.version:
                    try:
                        if Version(child_dist.version) not in request.specifier:
                            unresolved.add(f"{name} → {child} (version mismatch)")
                    except InvalidVersion:
                        unresolved.add(f"{child} (invalid installed version)")
                enqueue(child, sorted(request.extras))

    for name in declarations:
        if name in graph:
            continue
        if len(graph) - 1 >= max_nodes:
            truncated = True
            break
        graph.add_node(name)

    depths = nx.single_source_shortest_path_length(graph, ROOT)
    packages = []
    for name in sorted(set(graph) - {ROOT}):
        items = declarations.get(name, ())
        dist = dependencies.installed.get(name)
        packages.append(
            Package(
                name=name,
                direct=bool(items),
                active=name in depths,
                declared=tuple(
                    sorted(
                        {
                            ("Direct URL" if item.direct_reference else item.specifier or "*")
                            for item in items
                        }
                    )
                ),
                installed=dist.version if dist else None,
                resolved=None,
                depth=depths.get(name),
                dependents=sum(parent != ROOT for parent in graph.predecessors(name)),
            )
        )
    cycles = [
        sorted(component)
        for component in nx.strongly_connected_components(graph)
        if len(component) > 1 or graph.has_edge(next(iter(component)), next(iter(component)))
    ]
    return DependencyGraph(
        packages,
        sorted(graph.edges()),
        sorted(cycles),
        sorted(unresolved),
        truncated,
    )


def inventory_export(packages: list[dict], format: str) -> str:
    if format == "json":
        return json.dumps(packages, indent=2, ensure_ascii=False)
    if format != "csv":
        raise ValueError("Unsupported inventory format")
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=list(Package.__dataclass_fields__))
    writer.writeheader()
    for package in packages:
        writer.writerow(package | {"declared": ", ".join(package["declared"])})
    return output.getvalue()
