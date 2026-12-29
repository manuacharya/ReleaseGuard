"""Loopback API for authorized repositories and immutable scan snapshots."""

import os
from pathlib import Path
from threading import Lock
from typing import Annotated, Literal

from fastapi import FastAPI, HTTPException, Query, Response
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .audit import AuditMode
from .dependencies import Installed
from .discovery import open_root
from .graph import inventory_export
from .models import Finding
from .reports import CONTENT_TYPES, export_report
from .scanner import scan_repository
from .storage import Storage

Limit = Annotated[int, Query(ge=1, le=200)]
Offset = Annotated[int, Query(ge=0, le=100_000)]
Identifier = Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]


class RepositoryInput(BaseModel):
    path: str = Field(min_length=1, max_length=4096)


class Repository(BaseModel):
    id: Identifier
    name: str
    path: str


class ScanInput(BaseModel):
    mode: AuditMode = "off"
    approve_live_audit: bool = False
    groups: list[Annotated[str, Field(pattern=r"^[A-Za-z0-9_.-]{1,100}$")]] = Field(
        default_factory=list,
        max_length=20,
    )


class ScanStatus(BaseModel):
    id: Identifier
    repository_id: Identifier
    created_at: str
    status: Literal["completed"]


class ScanResult(ScanStatus):
    snapshot: dict


class HistoryEntry(BaseModel):
    id: Identifier
    repository_id: Identifier
    created_at: str
    readiness: str
    audit_status: str
    audit_mode: AuditMode
    finding_count: int


class Comparison(BaseModel):
    new: list[Finding]
    persistent: list[Finding]
    resolved: list[Finding]


def _directory(path: Path) -> Path:
    if not path.is_absolute() or ".." in path.parts or path == Path("/"):
        raise ValueError("Choose an absolute directory within the configured roots")
    str(path).encode("utf-8")
    os.close(open_root(path))
    return path


def create_app(
    db: Path,
    roots: tuple[Path, ...],
    *,
    permit_live: bool = False,
    demo_environments: dict[Path, dict[str, Installed]] | None = None,
) -> FastAPI:
    if not roots:
        raise ValueError("At least one authorized root is required")
    roots = tuple(_directory(root) for root in roots)
    db = db.resolve()
    store = Storage(db)
    app = FastAPI(title="ReleaseGuard", description="Local release intelligence API")
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])
    scan_lock = Lock()

    def authorize(raw: str) -> Path:
        path = Path(raw)
        if (
            not path.is_absolute()
            or ".." in path.parts
            or not any(path.is_relative_to(root) for root in roots)
        ):
            raise HTTPException(403, "Repository is outside the authorized roots")
        try:
            directory = _directory(path)
            if db.is_relative_to(directory):
                raise HTTPException(
                    422, "Choose a repository outside the scan history database location"
                )
            return directory
        except (ValueError, OSError) as exc:
            raise HTTPException(
                422, "Repository must be a readable directory without symlinks"
            ) from exc

    def repository(identifier: str) -> dict:
        result = store.repository(identifier)
        if result is None:
            raise HTTPException(404, "Repository not found")
        return result

    def scan(identifier: str) -> dict:
        result = store.scan(identifier)
        if result is None:
            raise HTTPException(404, "Scan not found")
        stored = repository(result["repository_id"])
        if not any(Path(stored["path"]).is_relative_to(root) for root in roots):
            raise HTTPException(404, "Scan not found")
        return result

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/repositories", response_model=list[Repository])
    def repositories(limit: Limit = 50, offset: Offset = 0):
        return store.repositories(roots, limit, offset)

    @app.post("/repositories", response_model=Repository, status_code=201)
    def register(body: RepositoryInput):
        return store.register(authorize(body.path))

    @app.post("/repositories/{identifier}/scans", response_model=ScanResult, status_code=201)
    def run_scan(identifier: str, body: ScanInput):
        path = authorize(repository(identifier)["path"])
        if body.mode == "live" and not (permit_live and body.approve_live_audit):
            raise HTTPException(403, "Live audit requires server and per-scan approval")
        environment = (demo_environments or {}).get(path)
        if body.mode == "live" and environment is not None:
            raise HTTPException(422, "Live audit is unavailable for synthetic fixture environments")
        if not scan_lock.acquire(blocking=False):
            raise HTTPException(409, "Another scan is running")
        try:
            snapshot = scan_repository(
                path,
                mode=body.mode,
                live_approved=body.approve_live_audit,
                installed=environment,
                groups=frozenset(body.groups),
            )
            return store.save_scan(identifier, snapshot)
        except OSError as exc:
            raise HTTPException(422, "Repository became unavailable during the scan") from exc
        finally:
            scan_lock.release()

    @app.get("/repositories/{identifier}/scans", response_model=list[HistoryEntry])
    def history(identifier: str, limit: Limit = 25, offset: Offset = 0):
        path = Path(repository(identifier)["path"])
        if not any(path.is_relative_to(root) for root in roots):
            raise HTTPException(404, "Repository not found")
        return store.history(identifier, limit, offset)

    @app.get("/scans/{identifier}", response_model=ScanResult)
    def scan_result(identifier: str):
        return scan(identifier)

    @app.get("/scans/{identifier}/status", response_model=ScanStatus)
    def scan_status(identifier: str):
        return scan(identifier)

    @app.get("/scans/{identifier}/dependencies")
    def dependencies(
        identifier: str,
        limit: Limit = 50,
        offset: Offset = 0,
        search: Annotated[str, Query(max_length=100)] = "",
    ) -> list[dict]:
        packages = scan(identifier)["snapshot"]["graph"]["packages"]
        return [item for item in packages if search.lower() in item["name"]][
            offset : offset + limit
        ]

    @app.get("/scans/{identifier}/graph")
    def graph(identifier: str) -> dict:
        return scan(identifier)["snapshot"]["graph"]

    @app.get("/scans/{identifier}/vulnerabilities")
    def vulnerabilities(identifier: str) -> dict:
        return scan(identifier)["snapshot"]["audit"]

    @app.get("/scans/{identifier}/configuration", response_model=list[Finding])
    def configuration(identifier: str, limit: Limit = 100, offset: Offset = 0):
        rows = scan(identifier)["snapshot"]["findings"]
        return [row for row in rows if row["rule"].startswith(("PKG_", "CI_", "HY_"))][
            offset : offset + limit
        ]

    @app.get("/scans/{identifier}/readiness")
    def readiness(identifier: str) -> dict:
        return scan(identifier)["snapshot"]["readiness"]

    @app.get("/scans/{identifier}/exports/{format}")
    def report(
        identifier: str, format: Literal["json", "csv", "markdown"], inventory: bool = False
    ):
        snapshot = scan(identifier)["snapshot"]
        if inventory and format == "markdown":
            raise HTTPException(422, "Inventory exports support JSON and CSV")
        document = (
            inventory_export(snapshot["graph"]["packages"], format)
            if inventory
            else export_report(snapshot, format)
        )
        extension = "md" if format == "markdown" else format
        kind = "inventory" if inventory else "report"
        return Response(
            document,
            media_type=CONTENT_TYPES[format],
            headers={
                "Content-Disposition": f'attachment; filename="releaseguard-{kind}.{extension}"'
            },
        )

    @app.get("/scans/{identifier}/compare/{other}", response_model=Comparison)
    def compare(identifier: str, other: str):
        before, after = scan(identifier), scan(other)
        if before["repository_id"] != after["repository_id"]:
            raise HTTPException(422, "Scans must be from the same repository")

        def by_identity(result):
            return {
                (item["rule"], item["file"], item["subject"], item["simulated"]): item
                for item in result["snapshot"]["findings"]
            }

        previous, current = by_identity(before), by_identity(after)
        return {
            "new": [current[key] for key in current if key not in previous],
            "persistent": [current[key] for key in current if key in previous],
            "resolved": [previous[key] for key in previous if key not in current],
        }

    return app
