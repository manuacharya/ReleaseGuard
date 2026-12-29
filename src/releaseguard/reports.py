"""Portable report exports. Untrusted text is escaped for its target format."""

import csv
import io
import json
import re

from .models import Finding

CONTENT_TYPES = {
    "json": "application/json",
    "csv": "text/csv",
    "markdown": "text/markdown",
}


def csv_value(value):
    if isinstance(value, str) and (
        value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n"))
    ):
        return "'" + value
    return value


def _markdown(value) -> str:
    text = (
        " ".join(str(value).splitlines())
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    return re.sub(r"([\\`*_\[\]#!|])", r"\\\1", text)


def export_report(snapshot: dict, format: str) -> str:
    if format == "json":
        return json.dumps(snapshot, indent=2, ensure_ascii=True)
    readiness, audit, findings = (snapshot[key] for key in ("readiness", "audit", "findings"))
    if format == "csv":
        output = io.StringIO()
        fields = ["repository", "readiness", "audit_mode", "audit_status", *Finding.model_fields]
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        context = {
            "repository": snapshot["inventory"]["name"],
            "readiness": readiness["state"],
            "audit_mode": audit["mode"],
            "audit_status": audit["status"],
        }
        for item in findings or [{}]:
            writer.writerow({key: csv_value(value) for key, value in (context | item).items()})
        return output.getvalue()
    if format != "markdown":
        raise ValueError("Unsupported report format")
    lines = [
        "# ReleaseGuard report",
        "",
        f"Repository: {_markdown(snapshot['inventory']['name'])}",
        f"Readiness: {_markdown(readiness['state'])}",
        f"Audit: {_markdown(audit['mode'])} / {_markdown(audit['status'])}. {_markdown(audit['message'])}",
        f"Coverage: {audit['checked']}/{audit['eligible']} active packages.",
        "",
        "## Checklist",
        "",
    ]
    for check in readiness["checks"]:
        lines.append(
            f"- **{_markdown(check['label'])}** ({_markdown(check['state'])}): {_markdown(check['detail'])}"
        )
    lines.extend(["", "## Prioritized findings", ""])
    if not findings:
        lines.append("No findings for evaluated checks.")
    for item in findings:
        simulated = " (simulated)" if item["simulated"] else ""
        lines.extend(
            [
                f"### {_markdown(item['rule'])} — {_markdown(item['severity'])}{simulated}",
                "",
                f"- File: {_markdown(item['file'])}",
                f"- Evidence: {_markdown(item['evidence'])}",
                f"- Explanation: {_markdown(item['explanation'])}",
                f"- Remediation: {_markdown(item['remediation'])}",
                "",
            ]
        )
    return "\n".join(lines) + "\n"
