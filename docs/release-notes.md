# ReleaseGuard v1.0.0

ReleaseGuard v1.0.0 brings together local, read-only Python repository discovery, dependency graphing, packaging and CI validation, advisory coverage, and release readiness. A loopback API and dark Streamlit dashboard provide drill-downs and downloads. SQLite snapshots support repeated scans and finding comparisons.

- Evaluate static packaging, CI commands and repository hygiene with actionable rule evidence.
- Compare declared constraints with independently observed installed versions and inspect a bounded dependency graph.
- Use deterministic simulation for demos or explicitly approve a live audit in a trusted environment.
- Compare findings across snapshots and export JSON, CSV and Markdown reports.

Local release verification covered wheel installation, dependency consistency, both Ruff checks, Pytest, all five dashboard pages in Chrome and the three synthetic benchmark cases. Live advisory success, skipped results and failure handling are tested with controlled responses. The release verification used offline fixtures. [Benchmark results](../benchmarks/results.json) · [Dashboard screenshots](screenshots/README.md)

Dependency resolution, complete advisory coverage, validated SBOM export and production multi-user deployment are outside this release’s supported scope. [Dependency analysis](dependency-analysis.md) · [Security methodology](security-methodology.md) · [Deployment boundary](architecture.md#deployment-boundary)
