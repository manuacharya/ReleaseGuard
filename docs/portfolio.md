# Portfolio and interview notes

ReleaseGuard is a local developer tool for inspecting release risks in Python repositories. Its scanner works independently of its FastAPI service and Streamlit dashboard. The shipped fixture scans demonstrate clean static checks, blocking packaging errors, and fictional security findings. [Dashboard screenshots](screenshots/README.md)

## Resume bullets

- Built a read-only Python release scanner using Pydantic, Packaging and NetworkX to validate distribution metadata, assess installed versions, and visualize direct and transitive dependencies.
- Built a loopback FastAPI service and five-page Streamlit dashboard with SQLite snapshots, finding comparisons and downloadable JSON, CSV and Markdown reports.
- Implemented explicit advisory coverage states, deterministic simulated vulnerabilities, credential-value redaction and an opt-in pip-audit integration for trusted environments.
- Verified benchmark findings against exact rule counts across three synthetic repositories. The captured scanner processes each stayed below 45 MiB peak RSS. [Benchmark results](../benchmarks/results.json)

## Interview preparation

**How does ReleaseGuard distinguish declared, installed and resolved versions?** A declared constraint is source metadata. The installed version is an independently observed distribution version. Resolution would require trusted external evidence, so the scanner leaves that field unknown.

**How do you keep scans read-only?** The API checks authorized roots. Files are opened using directory descriptors and no-follow flags. Repository code, build scripts and workflow commands never run. SQLite and report downloads live outside the inspected project boundary.

**What happens when PyPI is unavailable?** The live integration returns an incomplete audit, retains visible coverage and gives the operator a path to rerun. Fictional advisories carry a simulation flag in both the dashboard and exports.

**How are comparisons stable when files change?** The scanner serializes complete snapshots into SQLite. Finding identity uses the rule, path, subject and simulation flag, so the comparison can recognize an issue with changed evidence.

**What would you improve for larger deployments?** Add independently validated lockfile and SBOM support, schedule queued scans in isolated workers, and enforce per-tenant access controls before exposing the API publicly.
