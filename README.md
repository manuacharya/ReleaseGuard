# ReleaseGuard

**Scan. Secure. Ship with Confidence.**

ReleaseGuard examines local Python repositories for dependency, packaging, CI and repository hygiene issues. It stores immutable scan snapshots in SQLite, compares findings between scans, and exports remediation reports. The FastAPI server and five-page Streamlit dashboard run on loopback.

![ReleaseGuard command centre showing a synthetic repository scan](docs/screenshots/01-release-command-centre.png)

## Quick start

Use Python 3.12 on Linux. From a checkout of ReleaseGuard, create or activate a dedicated virtual environment and install the application with its dashboard.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install '.[ui]'
```

Run the API and dashboard in separate terminals with the same environment. The following commands authorize only the shipped fixtures and use their synthetic installed versions.

```sh
releaseguard serve --root "$PWD/tests/fixtures" --demo-root "$PWD/tests/fixtures"
```

```sh
releaseguard dashboard
```

Open [the dashboard](http://127.0.0.1:8501). Expand **Register repository** and enter the absolute path to `tests/fixtures/simulated` inside your checkout. Run a **Static checks** scan, then an **Offline simulation** scan. The second scan shows the fictional advisory for `releaseguard-fixture-risk`. Open **Scan History & Reports** to compare both snapshots or download results. The `healthy` fixture illustrates passed static checks with insufficient real audit evidence. The `broken` fixture demonstrates a blocking packaging error.

For your own project, start the API with `--root /absolute/path/to/project` and register its absolute path. Repeat `--root` to authorize additional directories. SQLite defaults to `${XDG_STATE_HOME:-~/.local/state}/releaseguard/history.sqlite3`. Use `--db` with a path outside the scanned project to select a different history file. The default API port is 8765. When changing the API port, pass the same port to `releaseguard dashboard --api-port`. The interactive API reference is available locally. [OpenAPI UI](http://127.0.0.1:8765/docs)

### Optional live audit

Only enable live advisory lookups in a trusted virtual environment. Install `.[ui,audit]` from the ReleaseGuard checkout, restart the API with `--allow-live-audit`, then select **Live environment audit** and approve the lookup in the dashboard. pip-audit queries PyPI for names and versions installed in that environment. Reported advisories are associated with matching active dependency versions in the scan. [pip-audit documentation](https://github.com/pypa/pip-audit)

## Verify locally

```sh
python -m pip install '.[dev,ui]'
python -m pip check
python -m ruff check .
python -m ruff format --check .
python -m pytest -q
python benchmarks/run.py
```

The benchmark runs three small synthetic fixtures and writes actual results to `benchmarks/results.json`. The workflow runs a standard package installation, dependency consistency check, lint, formatting and tests. [Benchmark methodology](benchmarks/README.md) · [GitHub Actions workflow](.github/workflows/verify.yml)

## Documentation

- [Architecture and API](docs/architecture.md)
- [Dependency analysis](docs/dependency-analysis.md)
- [Security scanning](docs/security-methodology.md)
- [Release readiness](docs/release-readiness.md)
- [Release notes](docs/release-notes.md)
- [Portfolio and interview notes](docs/portfolio.md)
- [Dashboard screenshots](docs/screenshots/README.md)
- [Changelog](CHANGELOG.md)
