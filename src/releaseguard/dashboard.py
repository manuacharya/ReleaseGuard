"""Streamlit release intelligence dashboard backed by the local REST API."""

import json
import os
import sys
from datetime import datetime, timedelta
from html import escape
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import networkx as nx
import plotly.graph_objects as go
import streamlit as st

from releaseguard.graph import ROOT

COLORS = {
    "background": "#0B0F19",
    "sidebar": "#101827",
    "card": "#182235",
    "text": "#F8FAFC",
    "muted": "#94A3B8",
    "purple": "#A78BFA",
    "blue": "#38BDF8",
    "green": "#34D399",
    "amber": "#FBBF24",
    "red": "#FB7185",
    "border": "#2A3953",
}
SEVERITIES = {
    "critical": COLORS["red"],
    "high": "#FDA4AF",
    "medium": COLORS["amber"],
    "low": COLORS["blue"],
    "info": COLORS["muted"],
}
AUDIT_STATES = {
    "with_findings": "Audited with findings",
    "no_known_findings": "Audited with no known findings",
    "not_audited": "Not audited",
    "incomplete": "Audit incomplete or unavailable",
}
PAGES = (
    "Release Command Centre",
    "Dependency Intelligence",
    "Security & Configuration",
    "Release Readiness",
    "Scan History & Reports",
)
CSS = """
<style>
[data-testid="stAppViewContainer"], [data-testid="stHeader"] {background: #0B0F19;}
[data-testid="stAppDeployButton"] {display: none;}
[data-testid="stBaseButton-primary"] {color: #0B0F19; font-weight: 650;}
[data-testid="stSidebar"] {background: #101827; border-right: 1px solid #263449; min-width: 267px;}
[data-testid="stSidebar"] [data-testid="stVerticalBlock"] {gap: .78rem;}
[data-testid="stSidebar"] [role="radiogroup"] {gap: .35rem;}
[data-testid="stSidebar"] [role="radiogroup"] label {
    padding: .54rem .62rem; border-radius: .45rem; border: 1px solid transparent;
}
[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked),
[data-testid="stSidebar"] [role="radiogroup"] label:hover {
    background: #242039; border-color: #59457d;
}
[data-testid="stMainBlockContainer"] {max-width: 1450px; padding: 2.5rem 3.2rem 4rem;}
@media(max-width: 900px) {[data-testid="stMainBlockContainer"] {padding: 2.2rem 1.3rem;}}
.rg-header {border-bottom: 1px solid #2A3953; padding-bottom: 1.15rem; margin-bottom: .4rem;}
.rg-header h1 {padding: 0; font-size: clamp(1.9rem, 3vw, 3rem); letter-spacing: -.045em;}
.rg-meta {color: #94A3B8; margin-top: .45rem; font-size: .88rem;}
.rg-status {background: #182235; border: 1px solid #2A3953; border-left: 3px solid var(--tone);
    padding: .83rem 1rem; border-radius: .6rem; margin: .2rem 0;}
.rg-status strong {color: var(--tone);}
.rg-status span {display: block; color: #c0ccdb; margin-top: .16rem; font-size: .9rem;}
.rg-kpis {display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: .8rem;}
@media(max-width: 980px) {.rg-kpis {grid-template-columns: repeat(2, minmax(0, 1fr));}}
.rg-kpi {background: #182235; border: 1px solid #2A3953; border-radius: .6rem; padding: 1rem;}
.rg-kpi span {display: block; color: #b7c5d8; font-size: .85rem;}
.rg-kpi b {display: block; color: var(--tone); font-size: 1.78rem; line-height: 1.25;
    font-variant-numeric: tabular-nums; margin: .27rem 0 .05rem; overflow-wrap: anywhere;}
.rg-logo {width: 100%; max-width: 222px; height: auto; margin: .35rem 0 .75rem;}
.rg-check {border-bottom: 1px solid #2A3953; padding: .55rem .1rem;}
.rg-check strong {color: #F8FAFC;}
.rg-check b {float: right; color: var(--tone); font-size: .82rem; margin-left: .6rem;}
.rg-check div {color: #b7c5d8; font-size: .84rem; margin-top: .22rem; clear: both;}
[data-testid="stDataFrame"], [data-testid="stExpander"] {border-radius: .45rem;}
h2 {letter-spacing: -.025em;}
</style>
"""


class ApiError(Exception):
    pass


def request(path: str, body: dict | None = None, *, raw=False):
    port = int(os.environ.get("RELEASEGUARD_API_PORT", "8765"))
    data = json.dumps(body).encode() if body is not None else None
    req = Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
    )
    try:
        with urlopen(req, timeout=60 if body is not None else 5) as response:
            return response.read() if raw else json.load(response)
    except HTTPError as error:
        try:
            detail = json.load(error).get("detail")
        except (ValueError, AttributeError):
            detail = None
        raise ApiError(
            detail if isinstance(detail, str) else f"API request failed ({error.code})."
        ) from error
    except (URLError, OSError, ValueError) as error:
        raise ApiError("The local ReleaseGuard API is unavailable.") from error


def timestamp(value: str) -> str:
    return datetime.fromisoformat(value).strftime("%d %b %Y · %H:%M:%S UTC")


def status_card(label: str, detail: str, tone: str) -> None:
    st.markdown(
        f'<div class="rg-status" style="--tone:{tone}"><strong>{escape(label)}</strong>'
        f"<span>{escape(detail)}</span></div>",
        unsafe_allow_html=True,
    )


def kpis(values) -> None:
    cards = "".join(
        f'<div class="rg-kpi" style="--tone:{tone}"><span>{escape(label)}</span>'
        f"<b>{escape(str(value))}</b></div>"
        for label, value, tone in values
    )
    st.markdown(f'<div class="rg-kpis">{cards}</div>', unsafe_allow_html=True)


def chart(figure: go.Figure, height: int = 255) -> None:
    figure.update_layout(
        template="plotly_dark",
        height=height,
        margin={"l": 15, "r": 18, "t": 12, "b": 24},
        paper_bgcolor=COLORS["background"],
        plot_bgcolor=COLORS["background"],
        font={"color": "#D4DDED", "size": 12},
        showlegend=False,
        hoverlabel={"bgcolor": COLORS["card"]},
    )
    figure.update_xaxes(gridcolor=COLORS["border"], zerolinecolor=COLORS["border"])
    figure.update_yaxes(gridcolor=COLORS["border"], zerolinecolor=COLORS["border"])
    st.plotly_chart(figure, width="stretch", config={"displaylogo": False})


def findings_table(items: list[dict]) -> None:
    if not items:
        st.info("No findings match this view.")
        return
    for item in items[:100]:
        label = f"{item['severity'].title()} · {item['rule']} · {item['file']}"
        if item["simulated"]:
            label += " · Simulated"
        with st.expander(label):
            status_card(item["explanation"], item["evidence"], SEVERITIES[item["severity"]])
            st.text(f"Remediation: {item['remediation']}")
    if len(items) > 100:
        st.caption(f"Showing 100 of {len(items)} findings. Reports include all findings.")


def trend(history: list[dict]) -> go.Figure:
    chronological = history[::-1]
    times = [item["created_at"] for item in chronological]
    figure = go.Figure(
        go.Scatter(
            x=times,
            y=[item["finding_count"] for item in chronological],
            customdata=[timestamp(value) for value in times],
            mode="lines+markers",
            line={"color": COLORS["blue"], "width": 3},
            marker={"size": 8},
            fill="tozeroy",
            fillcolor="rgba(56,189,248,.11)",
            hovertemplate="%{customdata}<br>%{y} findings<extra></extra>",
        )
    ).update_yaxes(rangemode="tozero", title="Findings", dtick=1)
    if 0 < len(times) <= 6:
        dates = [datetime.fromisoformat(value) for value in times]
        padding = max((dates[-1] - dates[0]) * 0.11, timedelta(milliseconds=180))
        figure.update_xaxes(
            range=[dates[0] - padding, dates[-1] + padding],
            tickmode="array",
            tickvals=times,
            ticktext=[
                datetime.fromisoformat(value).strftime("%d %b · %H:%M:%S") for value in times
            ],
        )
    return figure


def readiness_card(snapshot: dict) -> None:
    state = snapshot["readiness"]["state"]
    tone = {
        "Blocked": COLORS["red"],
        "Needs Attention": COLORS["amber"],
        "Insufficient Evidence": COLORS["blue"],
        "Ready based on evaluated checks": COLORS["green"],
    }[state]
    audit = snapshot["audit"]
    audit_label = AUDIT_STATES[audit["status"]]
    label = f"Simulated · {audit_label}" if audit["mode"] == "simulation" else audit_label
    status_card(
        state, f"{label} · {audit['checked']} of {audit['eligible']} active packages checked", tone
    )


def overview(snapshot: dict, history: list[dict]) -> None:
    readiness_card(snapshot)
    findings = snapshot["findings"]
    audit = snapshot["audit"]
    real = sum(not advisory["simulated"] for advisory in audit["advisories"])
    shown = real if audit["mode"] == "live" and audit["checked"] else "—"
    kpis(
        (
            ("Total findings", len(findings), COLORS["text"]),
            ("Dependencies", len(snapshot["graph"]["packages"]), COLORS["purple"]),
            ("Known vulnerabilities", shown, COLORS["red"]),
            ("Audit coverage", f"{audit['checked']}/{audit['eligible']}", COLORS["blue"]),
        )
    )
    if audit["mode"] == "simulation":
        st.caption(f"Fictional catalog · {len(audit['advisories'])} simulated advisories")
    left, right = st.columns(2)
    with left:
        st.subheader("Findings by severity")
        chart(
            go.Figure(
                go.Bar(
                    x=[value.title() for value in SEVERITIES],
                    y=[sum(item["severity"] == value for item in findings) for value in SEVERITIES],
                    marker_color=list(SEVERITIES.values()),
                )
            ).update_yaxes(rangemode="tozero", dtick=1)
        )
    with right:
        st.subheader("Scan trend")
        chart(trend(history))
    st.subheader("Prioritized findings")
    findings_table(findings[:4])


def graph_plot(graph: dict) -> tuple[go.Figure, list[str]]:
    network = nx.DiGraph()
    network.add_node(ROOT)
    packages = {item["name"]: item for item in graph["packages"]}
    network.add_nodes_from(packages)
    network.add_edges_from(graph["edges"])
    focus = st.selectbox(
        "Graph focus",
        [ROOT, *packages],
        format_func=lambda item: "Project root" if item == ROOT else item,
    )
    radius = st.slider("Relationship distance", 1, 4, 2)
    neighborhood = nx.single_source_shortest_path_length(
        network.to_undirected(as_view=True), focus, radius
    )
    selected = sorted(neighborhood, key=lambda key: (neighborhood[key], key))[:36]
    if len(neighborhood) > len(selected):
        st.caption("Showing the nearest 36 nodes. Select a package to inspect its neighborhood.")
    visible = network.subgraph(selected)
    position = nx.spring_layout(visible, seed=12)
    edge_x, edge_y = [], []
    edge_details = []
    for start, end in visible.edges:
        start_x, start_y = position[start]
        end_x, end_y = position[end]
        edge_x.extend((start_x, end_x, None))
        edge_y.extend((start_y, end_y, None))
        edge_details.append(f"{'Project root' if start == ROOT else start} → {end}")
    figure = go.Figure(
        go.Scatter(
            x=edge_x,
            y=edge_y,
            mode="lines",
            line={"color": "#43546f", "width": 1.5},
            hoverinfo="skip",
        )
    )
    figure.add_trace(
        go.Scatter(
            x=[position[name][0] for name in selected],
            y=[position[name][1] for name in selected],
            mode="markers+text",
            text=[
                "Project" if name == ROOT else name if len(name) <= 30 else f"{name[:27]}…"
                for name in selected
            ],
            textposition="top center",
            marker={
                "size": [20 if name == focus else 13 for name in selected],
                "color": [
                    COLORS["purple"] if name == focus else COLORS["blue"] for name in selected
                ],
            },
            customdata=["Project root" if name == ROOT else name for name in selected],
            hovertemplate="%{customdata}<extra></extra>",
        )
    )
    figure.update_xaxes(visible=False, range=[-1.7, 1.7]).update_yaxes(
        visible=False,
        range=[-1.3, 1.3],
    )
    return figure, edge_details


def dependencies(snapshot: dict) -> None:
    graph = snapshot["graph"]
    stats = graph["statistics"]
    kpis(
        (
            ("Direct", stats["direct"], COLORS["purple"]),
            ("Transitive", stats["transitive"], COLORS["blue"]),
            ("Max depth", stats["max_depth"], COLORS["text"]),
            ("Shared packages", len(stats["shared"]), COLORS["green"]),
        )
    )
    if graph["truncated"]:
        st.warning("The graph reached its configured size limit.")
    st.subheader("Package inventory")
    left, right = st.columns([2, 1])
    search = left.text_input("Search packages", placeholder="Package name")
    scope = right.selectbox("Relationship", ("All packages", "Direct", "Transitive"))
    packages = [
        item
        for item in graph["packages"]
        if search.casefold() in item["name"].casefold()
        and (scope == "All packages" or item["direct"] == (scope == "Direct"))
    ]
    rows = [
        {
            "Package": item["name"],
            "Relationship": "Direct" if item["direct"] else "Transitive",
            "Declared": ", ".join(item["declared"]) or "—",
            "Installed": item["installed"] or "Unknown",
            "Resolved": item["resolved"] or "Unknown",
            "Depth": item["depth"],
            "Active": item["active"],
        }
        for item in packages
    ]
    if rows:
        st.dataframe(rows, hide_index=True, width="stretch")
    else:
        st.info("No packages match this view.")
    left, right = st.columns(2)
    with left:
        st.subheader("Dependency graph")
        figure, edges = graph_plot(graph)
        chart(figure, 295)
        if edges:
            with st.expander("Directed relationships"):
                st.text("\n".join(edges))
    with right:
        st.subheader("Dependency findings")
        findings_table(
            [item for item in snapshot["findings"] if item["rule"].startswith(("DEP_", "GRAPH_"))]
        )
        for label, values in (
            ("Unresolved references", graph["unresolved"]),
            ("Circular groups", [" → ".join(cycle) for cycle in graph["cycles"]]),
            ("Most connected", stats["most_connected"]),
        ):
            if values:
                with st.expander(label):
                    st.text("\n".join(values))


def security(snapshot: dict) -> None:
    audit = snapshot["audit"]
    tone = COLORS["amber"] if audit["status"] in {"incomplete", "not_audited"} else COLORS["blue"]
    status_card(AUDIT_STATES[audit["status"]], audit["message"], tone)
    left, right = st.columns(2)
    selection = left.selectbox(
        "Finding type",
        ("All security and configuration", "Advisories", "Packaging and CI", "Repository hygiene"),
    )
    severity = right.selectbox(
        "Severity", ("All severities", *[value.title() for value in SEVERITIES])
    )
    prefixes = {
        "All security and configuration": ("AUDIT_", "PKG_", "CI_", "HY_"),
        "Advisories": ("AUDIT_",),
        "Packaging and CI": ("PKG_", "CI_"),
        "Repository hygiene": ("HY_",),
    }[selection]
    advisories = [
        {
            "Advisory": item["id"],
            "Package": item["package"],
            "Installed": item["installed"],
            "Affected": item["affected"],
            "Fix versions": ", ".join(item["fixes"]) or "Review advisory",
            "Source": item["source"],
        }
        for item in audit["advisories"]
    ]
    if advisories and selection in {"Advisories", "All security and configuration"}:
        st.subheader("Advisories")
        st.dataframe(advisories, hide_index=True, width="stretch")
    st.subheader("Findings and remediation")
    findings_table(
        [
            item
            for item in snapshot["findings"]
            if item["rule"].startswith(prefixes)
            and (severity == "All severities" or item["severity"] == severity.lower())
        ]
    )


def readiness(snapshot: dict) -> None:
    readiness_card(snapshot)
    checks = snapshot["readiness"]["checks"]
    left, right = st.columns([1.15, 1])
    with left:
        st.subheader("Release checklist")
        tones = {"Passed": COLORS["green"], "Attention": COLORS["amber"], "Unknown": COLORS["blue"]}
        rows = "".join(
            f'<div class="rg-check" style="--tone:{tones[row["state"]]}">'
            f"<strong>{escape(row['label'])}</strong><b>{escape(row['state'])}</b>"
            f"<div>{escape(row['detail'])}</div></div>"
            for row in checks
        )
        st.markdown(rows, unsafe_allow_html=True)
    with right:
        st.subheader("Prioritized recommendations")
        findings_table(snapshot["findings"])


def history_page(history: list[dict], scan_id: str) -> None:
    st.subheader("Finding trend")
    chart(trend(history), 215)
    st.subheader("Previous scans")
    st.dataframe(
        [
            {
                "Time": timestamp(item["created_at"]),
                "Readiness": item["readiness"],
                "Mode": {
                    "off": "Static checks",
                    "simulation": "Offline simulation",
                    "live": "Live audit",
                }[item["audit_mode"]],
                "Audit": AUDIT_STATES[item["audit_status"]],
                "Findings": item["finding_count"],
            }
            for item in history
        ],
        hide_index=True,
        width="stretch",
    )
    choices = {
        item["id"]: timestamp(item["created_at"]) for item in history if item["id"] != scan_id
    }
    if choices:
        st.subheader("Compare with the selected scan")
        before = st.selectbox("Baseline scan", tuple(choices), format_func=choices.__getitem__)
        difference = request(f"/scans/{before}/compare/{scan_id}")
        tabs = st.tabs([f"{key.title()} ({len(rows)})" for key, rows in difference.items()])
        for tab, rows in zip(tabs, difference.values(), strict=True):
            with tab:
                findings_table(rows)
    st.subheader("Download report or inventory")
    document = st.selectbox("Document", ("Release report", "Dependency inventory"))
    inventory = document == "Dependency inventory"
    formats = ("json", "csv") if inventory else ("markdown", "json", "csv")
    format = st.selectbox("Format", formats, format_func=str.upper)
    extension = "md" if format == "markdown" else format
    kind = "inventory" if inventory else "report"
    payload = request(
        f"/scans/{scan_id}/exports/{format}?inventory={str(inventory).lower()}", raw=True
    )
    st.download_button("Download", payload, file_name=f"releaseguard-{kind}.{extension}")


def main() -> None:
    assets = Path(sys.prefix) / "share" / "releaseguard" / "assets"
    if not assets.is_dir():
        assets = Path(__file__).parents[2] / "assets"
    st.set_page_config(
        page_title="ReleaseGuard", page_icon=str(assets / "logo-icon.svg"), layout="wide"
    )
    st.markdown(CSS, unsafe_allow_html=True)
    with st.sidebar:
        st.markdown(
            (assets / "logo.svg").read_text().replace("<svg ", '<svg class="rg-logo" ', 1),
            unsafe_allow_html=True,
        )
        page = st.radio("Navigation", PAGES, label_visibility="collapsed")
        st.divider()
    try:
        repositories = request("/repositories?limit=200")
        with st.sidebar:
            with st.expander("Register repository", expanded=not repositories):
                path = st.text_input("Authorized absolute path", placeholder="/path/to/project")
                if st.button("Register", disabled=not path, width="stretch"):
                    request("/repositories", {"path": path})
                    st.rerun()
            if repositories:
                by_id = {item["id"]: item for item in repositories}
                repository = st.selectbox(
                    "Repository",
                    tuple(by_id),
                    format_func=lambda item: by_id[item]["name"],
                )
                st.caption("New scan")
                audit_labels = {
                    "off": "Static checks",
                    "simulation": "Offline simulation",
                    "live": "Live environment audit",
                }
                mode = st.selectbox(
                    "Audit mode", tuple(audit_labels), format_func=audit_labels.__getitem__
                )
                approve = mode == "live" and st.checkbox("Approve live advisory lookup")
                if st.button(
                    "Run scan",
                    type="primary",
                    disabled=mode == "live" and not approve,
                    width="stretch",
                ):
                    with st.spinner("Scanning repository…"):
                        request(
                            f"/repositories/{repository}/scans",
                            {"mode": mode, "approve_live_audit": approve},
                        )
                    st.session_state.pop(f"scan-{repository}", None)
                    st.rerun()
                history = request(f"/repositories/{repository}/scans?limit=50")
                if history:
                    by_scan = {item["id"]: item for item in history}
                    scan_id = st.selectbox(
                        "Scan snapshot",
                        tuple(by_scan),
                        key=f"scan-{repository}",
                        format_func=lambda item: timestamp(by_scan[item]["created_at"]),
                    )
        if not repositories or not history:
            st.title(page)
            st.info(
                "Register an authorized repository and run a scan to view its results."
                if not repositories
                else "Run a scan to view results for this repository."
            )
            return
        result = request(f"/scans/{scan_id}")
        snapshot = result["snapshot"]
        summary = f"{by_id[repository]['name']} · {timestamp(result['created_at'])}"
        if snapshot["environment"] == "synthetic fixture":
            summary += " · Synthetic fixture"
        st.markdown(
            f'<div class="rg-header"><h1>{escape(page)}</h1><div class="rg-meta">{escape(summary)}</div></div>',
            unsafe_allow_html=True,
        )
        if page == PAGES[0]:
            overview(snapshot, history)
        elif page == PAGES[1]:
            dependencies(snapshot)
        elif page == PAGES[2]:
            security(snapshot)
        elif page == PAGES[3]:
            readiness(snapshot)
        else:
            history_page(history, scan_id)
    except ApiError as error:
        st.error(str(error))


if __name__ == "__main__":
    main()
