# ruff: noqa: E402
from html import escape

import pytest

pytest.importorskip("streamlit")
pytest.importorskip("plotly")

from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from releaseguard import dashboard
from releaseguard.api import create_app
from releaseguard.dependencies import Installed


def test_all_dashboard_pages_render(fixtures, tmp_path, monkeypatch):
    root = fixtures / "simulated"
    api = create_app(
        tmp_path / "ui.sqlite3",
        (fixtures,),
        demo_environments={root: {"releaseguard-fixture-risk": Installed("2.0")}},
    )
    with TestClient(api, base_url="http://localhost") as client:
        repo_id = client.post("/repositories", json={"path": str(root)}).json()["id"]
        for mode in ("off", "simulation"):
            assert (
                client.post(f"/repositories/{repo_id}/scans", json={"mode": mode}).status_code
                == 201
            )

        def request(path, *, raw=False):
            response = client.get(path)
            response.raise_for_status()
            return response.content if raw else response.json()

        monkeypatch.setattr(dashboard, "request", request)
        test = AppTest.from_string("from releaseguard.dashboard import main\nmain()").run(
            timeout=15
        )
        for name in dashboard.PAGES:
            test.radio[0].set_value(name).run(timeout=15)
            assert not test.exception, name
            assert any(escape(name) in item.value for item in test.markdown), name
