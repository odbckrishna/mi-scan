"""The web API: the demo organization browser, a scan from start to dashboard and workbook, input checks, Basic
authentication, security headers and local folders. No call leaves this computer."""

from __future__ import annotations

import io
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from openpyxl import load_workbook

from conftest import demo_secrets, write_files
from mi_scan import RULES_VERSION, __version__
from mi_scan.config import Settings
from mi_scan.demo import DEMO_ORG, DEMO_USER
from mi_scan.repo_url import WORKING_FOLDER
from mi_scan.rules import RULES
from mi_scan.server import create_app, css_string
from mi_scan.summary import summarize

DEMO_URL = f"https://dev.azure.com/{DEMO_ORG}/DataPlatform/_git/adf-orchestration"


class Clients:
    """Builds test clients on fresh data folders and closes them (threads, database) afterwards."""

    def __init__(self, root: Path):
        self.root, self.made = root, []

    def __call__(self, **overrides) -> TestClient:
        overrides.setdefault("demo", True)
        s = Settings(data_dir=self.root / f"data{len(self.made)}", workers=2, **overrides)
        app = create_app(s)
        client = TestClient(app)
        self.made.append((client, app))
        return client

    def close(self) -> None:
        for client, app in self.made:
            client.close()
            app.state.run_pool.shutdown(wait=True)
            app.state.store.close()


@pytest.fixture(scope="module")
def clients(tmp_path_factory):
    c = Clients(tmp_path_factory.mktemp("web"))
    yield c
    c.close()


@pytest.fixture(scope="module")
def client(clients) -> TestClient:
    return clients()


def wait_for(client: TestClient, run_id: str, timeout: float = 180) -> dict:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        run = client.get(f"/api/runs/{run_id}").json()
        if run["status"] != "running":
            return run
        time.sleep(0.2)
    raise AssertionError(f"scan {run_id} did not finish in {timeout} s")


def start(client: TestClient, targets: list[dict], name: str = "") -> str:
    r = client.post("/api/runs", json={"name": name, "targets": targets})
    assert r.status_code == 202, r.text
    return r.json()["id"]


@pytest.fixture(scope="module")
def demo_scan(client) -> tuple[str, dict]:
    """The three demo repositories scanned through the API."""
    targets = [{"org": DEMO_ORG, "project": "DataPlatform", "repo": "databricks-lakehouse", "branch": "main"},
               {"url": DEMO_URL, "branch": "main"},
               {"org": DEMO_ORG, "project": "Platform", "repo": "platform-services", "branch": "main"}]
    run_id = start(client, targets, name="API scan")
    return run_id, wait_for(client, run_id)


# ---------------------------------------------------------------------------------------------- basics

def test_health_and_security_headers(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json() == {"status": "ok", "version": __version__}
    for header in ("content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy"):
        assert header in r.headers
    assert r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"
    assert "default-src 'self'" in r.headers["content-security-policy"]


def test_meta(client):
    meta = client.get("/api/meta").json()
    assert meta["rules"] == len(RULES) and meta["rules_version"] == RULES_VERSION
    assert meta["demo"] is True and meta["local_folders"]["enabled"] is False
    assert meta["azure"]["authenticated"] is False and meta["azure"]["not_connected"]
    assert meta["effort"]["days"] == {"Small": 0.5, "Medium": 2.0, "Large": 5.0}
    assert meta["working_folder"] == WORKING_FOLDER


def test_a_malformed_token_is_refused(client):
    assert client.get("/api/meta", headers={"x-azure-devops-token": "has spaces in it"}).status_code == 400


def test_ui_and_static_files(client):
    assert client.get("/").headers["content-type"].startswith("text/html")
    assert client.get("/past-scans/whatever").headers["content-type"].startswith("text/html")  # the page's own routes
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/api/theme.css").headers["content-type"].startswith("text/css")
    assert client.get("/api/logo").headers["content-type"].startswith("image/")
    missing = client.get("/api/does-not-exist")
    assert missing.status_code == 404 and missing.headers["content-type"].startswith("application/json")


def test_css_string_escapes_everything_but_plain_text():
    assert css_string("Scan 1") == '"Scan 1"'
    assert css_string('a"b') == '"a\\000022 b"'
    assert "</style>" not in css_string("</style><script>")


# ---------------------------------------------------------------------------------------------- organization browser

def test_demo_organization_browser(client):
    orgs = client.get("/api/azure/orgs").json()
    assert {"name": DEMO_ORG, "source": "demo"} in orgs["orgs"]
    projects = client.get("/api/azure/projects", params={"org": DEMO_ORG}).json()["projects"]
    assert {p["name"] for p in projects} == {"DataPlatform", "Platform"}
    repos = client.get("/api/azure/repos", params={"org": DEMO_ORG, "project": "DataPlatform"}).json()["repos"]
    assert {"databricks-lakehouse", "adf-orchestration"} <= {r["name"] for r in repos}
    assert all(r["project"] == "DataPlatform" for r in repos)
    branches = client.get("/api/azure/branches", params={"org": DEMO_ORG, "project": "DataPlatform",
                                                         "repo": "databricks-lakehouse"}).json()
    assert branches["branches"][0] == branches["default_branch"] == "main"
    assert len(branches["branches"]) > 1


def test_organization_checks(clients):
    c = clients(demo=False, azure_orgs=["contoso"])
    assert c.get("/api/azure/projects", params={"org": "not a valid org!"}).status_code == 400
    r = c.get("/api/azure/projects", params={"org": "fabrikam"})
    assert r.status_code == 403 and "MI_AZURE_ORGS" in r.json()["detail"]
    assert c.get("/api/azure/orgs").json()["orgs"] == [{"name": "contoso", "source": "config"}]


def test_resolve_a_pasted_url(client):
    r = client.post("/api/resolve", json={"url": DEMO_URL + "?version=GBfeature/mi-linked-services"}).json()
    assert r["kind"] == "demo" and r["repo"] == "adf-orchestration"
    assert r["branch_hint"] == "feature/mi-linked-services" and r["branch_hint"] in r["branches"]
    bad = client.post("/api/resolve", json={"url": "https://example.com/not/a/repo"})
    assert bad.status_code == 400 and "Azure Repos URL" in bad.json()["detail"]


# ---------------------------------------------------------------------------------------------- a scan

def test_scan_runs_to_the_end(demo_scan):
    _, run = demo_scan
    assert run["status"] == "done" and run["who"] == DEMO_USER and run["name"] == "API scan"
    assert [r["status"] for r in run["repos"]] == ["done", "done", "done"]
    assert all(r["change_points"] > 0 for r in run["repos"])


def test_dashboard_has_the_same_figures_as_a_direct_scan(client, demo_scan, demo_run):
    run_id, _ = demo_scan
    _, state, effort = demo_run
    board = client.get(f"/api/runs/{run_id}/dashboard").json()
    expected = summarize(state.repos, effort)
    assert board["totals"] == pytest.approx(expected["totals"])
    assert [r["repository"] for r in board["per_repo"]] == [r["repository"] for r in expected["per_repo"]]
    assert board["weights"] == {"Small": 0.5, "Medium": 2.0, "Large": 5.0}
    assert board["service_principals"]["count"] > 0
    assert board["excel_name"].startswith("MI-Migration-Scan_")


def test_workbook_download(client, demo_scan):
    run_id, _ = demo_scan
    r = client.get(f"/api/runs/{run_id}/excel")
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    assert 'filename="MI-Migration-Scan_' in r.headers["content-disposition"]
    assert load_workbook(io.BytesIO(r.content)).sheetnames[0] == "Summary"


def test_print_stylesheet(client, demo_scan):
    run_id, _ = demo_scan
    css = client.get(f"/api/runs/{run_id}/print.css").text
    assert "@page" in css and "CONFIDENTIAL" in css and "counter(pages)" in css


def test_past_scans_list(client, demo_scan):
    run_id, _ = demo_scan
    runs = client.get("/api/runs").json()["runs"]
    mine = next(r for r in runs if r["id"] == run_id)
    assert mine["status"] == "done" and mine["totals"]["change_points"] > 0 and len(mine["targets"]) == 3


def test_no_secret_is_stored(clients, demo_scan):
    """The database holds the findings as shown: masked."""
    client, app = clients.made[0]
    db = app.state.settings.db_path
    stored = b"".join(p.read_bytes() for p in db.parent.glob(db.name + "*"))
    assert stored
    for secret in demo_secrets():
        assert secret.encode() not in stored


def test_delete_a_scan(client):
    run_id = start(client, [{"url": DEMO_URL, "branch": "main"}])
    wait_for(client, run_id)
    assert client.delete(f"/api/runs/{run_id}").json() == {"deleted": run_id}
    for path in ("", "/dashboard", "/excel"):
        r = client.get(f"/api/runs/{run_id}{path}")
        assert r.status_code == 404 and r.json()["detail"] == "Scan not found."


def test_the_same_repository_twice_is_scanned_once(client):
    run_id = start(client, [{"url": DEMO_URL, "branch": "main"},
                            {"url": DEMO_URL.replace(DEMO_ORG, DEMO_ORG.upper()), "branch": "main"}])
    assert len(wait_for(client, run_id)["repos"]) == 1


def test_a_missing_branch_fails_that_repository_only(client):
    run_id = start(client, [{"url": DEMO_URL, "branch": "no-such-branch"},
                            {"org": DEMO_ORG, "project": "DataPlatform", "repo": "databricks-lakehouse", "branch": "main"}])
    run = wait_for(client, run_id)
    assert run["status"] == "done"
    failed, ok = run["repos"]
    assert failed["status"] == "failed" and "no-such-branch" in failed["error"]
    assert ok["status"] == "done"
    assert client.get(f"/api/runs/{run_id}/excel").status_code == 200  # the workbook still comes


@pytest.mark.parametrize("target, message", [
    ({"path": "C:\\code\\repo", "branch": WORKING_FOLDER}, "Local folder scanning is turned off"),
    ({"url": DEMO_URL, "branch": "bad..name"}, "not a valid branch name"),
    ({"url": "https://evil.example.com/a/b/_git/c", "branch": "main"}, "not allowed"),
    ({"url": "http://dev.azure.com/a/b/_git/c", "branch": "main"}, "Only https://"),
    ({"org": DEMO_ORG, "branch": "main"}, "Choose a project and a repository"),
])
def test_bad_targets_are_refused(client, target, message):
    r = client.post("/api/runs", json={"targets": [target]})
    assert r.status_code == 400 and message in r.json()["detail"] and r.json()["detail"].startswith("Repository 1:")


def test_a_scan_needs_a_target(client):
    assert client.post("/api/runs", json={"targets": []}).status_code == 422


# ---------------------------------------------------------------------------------------------- Basic authentication

def test_basic_authentication(clients):
    c = clients(basic_auth="team:s3cret-pass")
    assert c.get("/api/health").status_code == 200  # for the container health check
    denied = c.get("/api/meta")
    assert denied.status_code == 401 and denied.headers["www-authenticate"].startswith("Basic")
    assert c.get("/", auth=("team", "wrong")).status_code == 401
    assert c.get("/api/meta", auth=("team", "s3cret-pass")).status_code == 200


# ---------------------------------------------------------------------------------------------- local folders

def test_local_folder_scan(clients, tmp_path, local_repo):
    plain = tmp_path / "plain"
    write_files(plain, {"deploy/login.ps1": "Connect-AzAccount -ServicePrincipal -Credential $c -Tenant $t\n",
                        "node_modules/pkg/index.js": "new ClientSecretCredential(t, c, s)\n"})
    c = clients(demo=False, allow_local=True, local_roots=[tmp_path])
    assert c.get("/api/meta").json()["local_folders"]["enabled"] is True

    info = c.post("/api/resolve", json={"path": str(local_repo)}).json()
    assert info["kind"] == "local" and info["default_branch"] == "main"
    assert {"main", "feature/mi", WORKING_FOLDER} <= set(info["branches"])
    assert c.post("/api/resolve", json={"path": str(plain)}).json()["branches"] == [WORKING_FOLDER]
    outside = c.post("/api/resolve", json={"path": str(Path(tmp_path).parent)})
    assert outside.status_code == 400 and "outside the folders" in outside.json()["detail"]

    run_id = start(c, [{"path": str(plain), "branch": WORKING_FOLDER}, {"path": str(local_repo), "branch": "feature/mi"}])
    run = wait_for(c, run_id)
    assert [r["status"] for r in run["repos"]] == ["done", "done"]
    board = c.get(f"/api/runs/{run_id}/dashboard").json()
    by_name = {r["name"]: r for r in board["repos"]}
    assert by_name["plain"]["change_points"] == 1  # node_modules is not scanned
    assert board["totals"]["migrated"] >= 1  # feature/mi uses a managed identity
    bad = c.post("/api/runs", json={"targets": [{"path": str(plain), "branch": "main"}]})
    assert bad.status_code == 400 and WORKING_FOLDER in bad.json()["detail"]
