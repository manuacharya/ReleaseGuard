"""One isolated scan per synthetic fixture. Run with ReleaseGuard installed."""

import argparse
import json
import resource
import subprocess
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter

from releaseguard.demo import DEMO_ENVIRONMENTS
from releaseguard.reports import export_report
from releaseguard.scanner import scan_repository

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {
    "healthy": {},
    "broken": {
        "CI_CHECK_MISSING": 4,
        "DEP_INVALID": 1,
        "HY_DEP_DOCS": 1,
        "PKG_BUILD_SYSTEM": 1,
        "PKG_DESCRIPTION": 1,
        "PKG_NAME": 1,
        "PKG_PYTHON": 1,
        "PKG_README": 1,
        "PKG_VERSION_PLACEHOLDER": 1,
    },
    "simulated": {
        "AUDIT_ADVISORY": 1,
        "CI_CHECK_MISSING": 4,
        "HY_CREDENTIAL": 1,
        "PKG_DESCRIPTION": 1,
    },
}


def measure(fixture: str) -> dict:
    started = perf_counter()
    snapshot = scan_repository(
        ROOT / "tests" / "fixtures" / fixture,
        mode="simulation",
        installed=DEMO_ENVIRONMENTS[fixture],
    )
    scan_ms = (perf_counter() - started) * 1000
    started = perf_counter()
    for format in ("json", "csv", "markdown"):
        export_report(snapshot, format)
    report_ms = (perf_counter() - started) * 1000
    actual = dict(sorted(Counter(item["rule"] for item in snapshot["findings"]).items()))
    return {
        "fixture": fixture,
        "scan_ms": round(scan_ms, 3),
        "peak_process_mib": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 2),
        "report_ms": round(report_ms, 3),
        "filesystem_entries_examined": snapshot["inventory"]["entries_examined"],
        "supported_files_in_inventory": len(snapshot["inventory"]["files"]),
        "declared_dependencies": len(snapshot["declarations"]),
        "resolved_dependencies": snapshot["graph"]["statistics"]["resolved"],
        "installed_versions_observed": sum(
            item["installed"] is not None for item in snapshot["graph"]["packages"]
        ),
        "readiness": snapshot["readiness"]["state"],
        "findings": sum(actual.values()),
        "expected_findings_by_rule": EXPECTED[fixture],
        "actual_findings_by_rule": actual,
        "matches_expected": actual == EXPECTED[fixture],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", choices=DEMO_ENVIRONMENTS)
    parser.add_argument("--output", type=Path, default=ROOT / "benchmarks" / "results.json")
    args = parser.parse_args()
    if args.fixture:
        print(json.dumps(measure(args.fixture)))
        return
    cases = [
        json.loads(
            subprocess.check_output([sys.executable, __file__, "--fixture", name], text=True)
        )
        for name in DEMO_ENVIRONMENTS
    ]
    document = {
        "measured_at_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "python": sys.version.split()[0],
        "audit_mode": "simulation",
        "cases": cases,
    }
    args.output.write_text(json.dumps(document, indent=2) + "\n")
    for case in cases:
        print(
            f"{case['fixture']}: {case['scan_ms']:.3f} ms scan, {case['peak_process_mib']:.2f} MiB peak, "
            f"{case['findings']} findings, expected match={case['matches_expected']}"
        )
    if not all(case["matches_expected"] for case in cases):
        raise SystemExit("Fixture findings differed from their expectations")


if __name__ == "__main__":
    main()
