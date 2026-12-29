# Architecture

ReleaseGuard’s engine accepts an explicit local path, inspection limits, an audit mode and optional installed distribution metadata. The engine returns a snapshot that can be used directly from Python or persisted through the REST API.

```mermaid
flowchart TD
    Repo[Authorized Python repository] --> Discovery[Bounded discovery and configuration parsing]
    Discovery --> Inventory[Dependency declarations and installed metadata]
    Inventory --> Graph[NetworkX dependency graph]
    Discovery --> Validation[Packaging, CI and hygiene checks]
    Graph --> Audit[Optional advisory checks]
    Graph --> Readiness[Release readiness rules]
    Audit --> Readiness
    Validation --> Readiness
    Readiness --> Snapshot[Versioned scan snapshot]
    Snapshot --> SQLite[(SQLite scan history)]
    SQLite --> API[FastAPI on loopback]
    API --> UI[Five-page Streamlit dashboard]
    API --> Reports[JSON, CSV and Markdown reports]
```

## Request lifecycle

```mermaid
sequenceDiagram
    participant UI as Streamlit
    participant API as FastAPI
    participant Engine as Scanner
    participant DB as SQLite
    UI->>API: Register an absolute repository path
    API->>API: Validate containment and directory components
    API->>DB: Insert or return repository identity
    UI->>API: Execute scan with selected audit mode
    API->>Engine: Run synchronous bounded inspection
    Engine-->>API: Return snapshot and coverage
    API->>DB: Commit the snapshot atomically
    API-->>UI: Return stable scan ID and result
    UI->>API: Read history, compare or export
    API->>DB: Read stored snapshots
    API-->>UI: Return historical result or report
```

Discovery, validation, dependency analysis and reports are independent of FastAPI and Streamlit. SQLite transactions commit complete snapshots. Each scan has a UUID and a UTC creation time. The API runs one inspection at a time per process and returns HTTP 409 while busy. A running request completes synchronously. The status endpoint returns the status of a stored completed scan. Files can change during an inspection, so the snapshot represents the evidence observed during that run.

## Routes

| Route | Purpose |
| --- | --- |
| `GET /health` | Confirm API availability |
| `GET /repositories`, `POST /repositories` | Paginate registered repositories or register an authorized absolute path |
| `GET /repositories/{id}/scans`, `POST /repositories/{id}/scans` | Paginate history or execute a scan |
| `GET /scans/{id}`, `GET /scans/{id}/status` | Retrieve a snapshot or its status |
| `GET /scans/{id}/dependencies` | Search and paginate the package inventory |
| `GET /scans/{id}/graph` | Retrieve the bounded graph and statistics |
| `GET /scans/{id}/vulnerabilities` | Retrieve advisory findings and audit coverage |
| `GET /scans/{id}/configuration` | Paginate configuration and hygiene findings |
| `GET /scans/{id}/readiness` | Retrieve the checklist and readiness state |
| `GET /scans/{id}/compare/{other}` | Compare the baseline ID to a second scan of the same repository |
| `GET /scans/{id}/exports/{format}` | Download reports or use `inventory=true` for dependency JSON or CSV |

Comparison identifies findings by rule, relative file, subject and simulation flag. Matching identities persist even if evidence changes. Repeated instances with the same identity are grouped for comparison.

## Deployment boundary

The CLI binds both servers to `127.0.0.1`. API host validation accepts `localhost` and `127.0.0.1`. The operator sets authorized filesystem roots. The local interface assumes the machine and its local users are trusted. Any public deployment requires explicit authentication, per-user authorization for repository access and reports, TLS, request throttling, and scan isolation. The current design stores history in an operator-owned local SQLite database.
