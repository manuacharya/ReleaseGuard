# Dependency analysis

ReleaseGuard reads PEP 508 declarations in `pyproject.toml`, optional dependency groups, and common entries in `requirements.txt` and `requirements-dev.txt`. Supported local `-r` and `-c` includes stay within the project, have bounded nesting, and exclude symlink paths. Environment markers are evaluated against the scanner’s Python environment, with the applicable extra supplied for that scope. An API client can specify optional groups through the scan request. Optional declarations are inventoried when inactive.

| Field | Meaning |
| --- | --- |
| Declared | Requirement or specifier found in a project file |
| Installed | Distribution version observed in the trusted local Python environment or an explicitly synthetic fixture |
| Resolved | Version selected by an independent dependency resolver. ReleaseGuard leaves this unknown |
| Active | Reachable from an active direct declaration in the inspected environment |
| Depth | Shortest directed path from the project root |
| Dependents | Number of incoming edges from other package nodes |

Packaging handles canonical names, PEP 440 comparisons, and marker evaluation. Validation covers parse failures, duplicate declarations, missing active dependencies, installed versions outside active constraints, unpinned requirements, direct references and contradictions demonstrated by exact pins. Version solving across arbitrary ranges and platforms is outside the scanner’s scope. A named direct URL is shown as an unresolved reference, and the URL is omitted from exports.

NetworkX derives transitive edges from installed distribution requirements. The graph highlights missing or incompatible versions, shared dependencies, connected packages and strongly connected components with cycle evidence. The scanner caps the graph at 750 package nodes and the dashboard draws at most 36 nodes around the selected focus. Dependency inventory downloads use ordinary JSON or CSV. A CycloneDX SBOM would require a validated schema export.

Installed versions only describe the selected trusted environment. A mismatch may reflect a development environment built for a different project. Some build backends, lockfile formats, dynamically generated declarations and package index options are outside the supported input formats.
