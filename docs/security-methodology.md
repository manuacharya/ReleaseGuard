# Security scanning methodology

## Repository boundary

The API verifies registered paths against operator-authorized roots. Directory and file reads use descriptor-relative opens without following symlinks. Discovery skips nested Git worktrees, Git internals, virtual environments, caches and build artifacts. Root Git index metadata can be read directly for tracking checks. The default scan bounds are 5,000 filesystem entries, 256 KiB per inspected configuration file and 12 levels of discovery. Build scripts and workflow commands are inspected statically where supported. Repository code never runs during a scan.

Hygiene rules flag possible private-key files, environment files, credential assignments, generated artifacts and missing setup documentation. The scanner records locations and rule evidence while omitting detected credential values, private key contents and direct-reference URLs. A matching filename may be a public certificate, and a credential-like value may be a fixture or placeholder. Basic matching can miss multiline, indirect or unusual secret formats. Common v2/v3 Git index files can establish tracking status. Worktrees with separate or unsupported index layouts and oversized indexes have unknown tracking status.

## Advisory coverage

| Mode | Evidence |
| --- | --- |
| Static checks | Audit not requested |
| Offline simulation | Deterministic fictional advisories for synthetic package versions. Every match is labeled simulated |
| Live environment audit | With explicit approval, pip-audit checks the trusted local environment against the PyPI Advisory Database |

Live lookup sends installed package names and versions to the advisory service. It runs in an isolated Python invocation from a temporary working directory and passes no project paths or requirements files. ReleaseGuard filters the returned records to matching active dependency versions. It reports available advisory IDs, installed affected versions and documented fixes. Unavailable tooling, service or network failures, timeouts, skipped packages and missing versions can leave coverage incomplete. A fully evaluated live audit with no matches reports **Audited with no known findings** for its evaluated set. [pip-audit documentation](https://github.com/pypa/pip-audit)

Advisory sources may have disclosure delays and incomplete coverage. Static checks cannot prove builds, workflow execution, secret absence, runtime behavior or exploitability. Review findings and remediate through trusted engineering workflows.
