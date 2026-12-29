import shutil

from fastapi.testclient import TestClient

from releaseguard.api import create_app
from releaseguard.dependencies import Installed


def test_end_to_end_history_authorization_and_exports(tmp_path, fixtures):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    repo = allowed / "demo"
    shutil.copytree(fixtures / "healthy", repo)
    (allowed / "external").symlink_to(fixtures / "broken", target_is_directory=True)
    app = create_app(
        tmp_path / "history.sqlite3",
        (allowed,),
        demo_environments={repo: {"example-core": Installed("2.1")}},
    )
    with TestClient(app, base_url="http://localhost") as client:
        assert client.get("/health").json() == {"status": "ok"}
        assert client.post("/repositories", json={"path": str(fixtures)}).status_code == 403
        assert (
            client.post("/repositories", json={"path": str(allowed / "external")}).status_code
            == 422
        )
        assert client.get("/repositories?limit=999").status_code == 422
        assert client.get("/health", headers={"host": "external.invalid"}).status_code == 400
        registered = client.post("/repositories", json={"path": str(repo)})
        assert registered.status_code == 201
        prefix = f"/repositories/{registered.json()['id']}/scans"
        assert (
            client.post(prefix, json={"mode": "live", "approve_live_audit": True}).status_code
            == 403
        )
        first = client.post(prefix, json={"mode": "simulation"}).json()["id"]
        (repo / "pyproject.toml").write_text("[project")
        second = client.post(prefix, json={}).json()["id"]
        assert client.get(f"/scans/{first}/status").json()["status"] == "completed"
        assert (
            client.get(f"/scans/{first}/dependencies?search=core").json()[0]["name"]
            == "example-core"
        )
        assert client.get(f"/scans/{first}/exports/csv?inventory=true").status_code == 200
        changes = client.get(f"/scans/{first}/compare/{second}").json()
        assert "PKG_TOML" in {item["rule"] for item in changes["new"]}
        assert client.get(f"/scans/{first}/readiness").json()["state"] == "Insufficient Evidence"
        assert client.get(prefix).json()[0]["id"] == second
