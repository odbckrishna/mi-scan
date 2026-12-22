"""The scan engine on this computer: folders and git branches, what is skipped and why, failures that stay with one
repository, results resolved across files and repositories, and the store of past runs."""

from __future__ import annotations

import gc
import warnings
from pathlib import Path

from conftest import CID, git, text, write_files
from mi_scan.effort import load as load_effort
from mi_scan.engine import RunState, TokenSource, run_scan, scan_repository
from mi_scan.gitops import build_env, open_local
from mi_scan.model import MIGRATED, NEEDS, PARTIAL, RepoResult, Target
from mi_scan.repo_url import WORKING_FOLDER
from mi_scan.store import Store


def folder_target(root: Path) -> Target:
    return Target(url=root.as_uri(), branch=WORKING_FOLDER, provider="folder", repository=root.name, path=str(root))


def local_target(root: Path, branch: str) -> Target:
    return Target(url=root.as_uri(), branch=branch, provider="local", repository=root.name, path=str(root))


def scan(target: Target, settings) -> RepoResult:
    return scan_repository(target, settings, TokenSource(None), None, RepoResult(target=target))


def scan_all(targets: list[Target], settings) -> RunState:
    state = RunState(id="t", targets=targets)
    run_scan(state, settings, TokenSource(None), load_effort())
    return state


def test_folder_scan_skips_what_it_should(tmp_path, settings):
    root = tmp_path / "app"
    write_files(root, {
        "src/app.py": "cred = ClientSecretCredential(t, c, s)\n",
        "node_modules/lib/index.js": "new ClientSecretCredential(t, c, s)\n",
        "web/package-lock.json": '{"lockfileVersion": 3}\n',
        "big.txt": "x" * 200,
    })
    (root / "assets").mkdir()
    (root / "assets" / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    (root / "data.dat").write_bytes(b"MZ\x00\x00binary")
    settings.max_file_bytes = 100
    result = scan(folder_target(root), settings)
    assert result.status == "done" and result.commit == "(folder)"
    assert [f.rule_id for f in result.findings] == ["APP-001"]
    reasons = dict(result.skipped)
    assert reasons["node_modules/"].startswith("folder skipped")
    assert reasons["assets/logo.png"] == "binary file"
    assert reasons["web/package-lock.json"] == "generated / lock file"
    assert reasons["big.txt"].startswith("larger than")
    assert reasons["data.dat"] == "binary content"
    assert result.files_scanned == 1 and result.skipped_count == len(result.skipped) == 5


def test_scan_size_limit(tmp_path, settings):
    root = tmp_path / "app"
    write_files(root, {f"src/m{i}.py": "cred = ClientSecretCredential(t, c, s)\n" + "#" * 60 + "\n" for i in range(4)})
    settings.max_repo_bytes = 250
    result = scan(folder_target(root), settings)
    limited = [p for p, reason in result.skipped if "scan size limit" in reason]
    assert result.files_scanned == 2 and len(limited) == 2 and len(result.findings) == 2


def test_git_branch_is_read_from_the_commit(local_repo, settings):
    main = scan(local_target(local_repo, "main"), settings)
    assert main.commit == git(local_repo, "rev-parse", "main")
    assert [(f.rule_id, f.status) for f in main.findings] == [("APP-001", NEEDS)]
    feature = scan(local_target(local_repo, "feature/mi"), settings)
    assert [(f.rule_id, f.status) for f in feature.findings] == [("APP-M01", MIGRATED)]
    working = scan(local_target(local_repo, WORKING_FOLDER), settings)
    assert working.commit.endswith("(working folder)")
    assert {f.rule_id for f in working.findings} == {"APP-001", "CICD-003"}  # includes the uncommitted script
    leftovers = [p.name for p in settings.work_dir.iterdir() if p.name != "_git"] if settings.work_dir.exists() else []
    assert leftovers == []  # downloaded copies are deleted


def test_reading_blobs_closes_the_git_pipes(tmp_path, local_repo):
    """The server runs many scans in one process, so `git cat-file` must not leave pipes open, even when the reader
    stops early."""
    repo = open_local(local_repo, build_env(tmp_path / "work", None, allow_file=True))
    shas = [e.sha for e in repo.tree("main")]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        everything = dict(repo.read_blobs(shas))
        first = repo.read_blobs(shas)
        next(first)
        first.close()
        gc.collect()
    assert set(everything) == set(shas) and b"ClientSecretCredential" in b"".join(everything.values())
    assert [str(w.message) for w in caught if issubclass(w.category, ResourceWarning)] == []


def test_one_failing_repository_does_not_stop_the_others(tmp_path, local_repo, settings):
    ok = tmp_path / "ok"
    write_files(ok, {"login.sh": "az login --identity\n"})
    state = scan_all([local_target(local_repo, "no-such-branch"), folder_target(ok)], settings)
    assert state.status == "done"
    failed, done = state.repos
    assert failed.status == "failed" and "no-such-branch" in failed.error and failed.findings == []
    assert done.status == "done" and [f.status for f in done.findings] == [MIGRATED]


def test_default_credential_next_to_a_client_secret_is_partially_migrated(tmp_path, settings):
    root = tmp_path / "svc"
    write_files(root, {
        "src/app.py": "cred = DefaultAzureCredential()\n",
        "pipelines/ci.yml": text("""
            trigger: [main]
            pool: {vmImage: ubuntu-latest}
            steps:
              - script: python -m app
                env:
                  AZURE_CLIENT_SECRET: $(sp-client-secret)
            """),
    })
    result = scan_all([folder_target(root)], settings).repos[0]
    app = next(f for f in result.findings if f.path == "src/app.py")
    assert app.status == PARTIAL
    assert any("AZURE_CLIENT_SECRET is set in pipelines/ci.yml" in n for n in app.notes)


def test_an_id_used_as_a_managed_identity_is_not_a_service_principal(tmp_path, settings):
    jobs, code = tmp_path / "jobs", tmp_path / "code"
    write_files(jobs, {"jobs/nightly.json": f'{{"name": "nightly", "run_as": {{"service_principal_name": "{CID}"}}}}\n'})
    write_files(code, {"src/app.py": f'cred = ManagedIdentityCredential(client_id="{CID}")\n'})
    state = scan_all([folder_target(jobs), folder_target(code)], settings)  # across repositories
    run_as = state.repos[0].findings[0]
    assert run_as.rule_id == "DBX-004" and run_as.status == MIGRATED
    assert any("used as a managed identity" in n for n in run_as.notes)


def test_effort_is_applied_after_the_scan(tmp_path, settings):
    root = tmp_path / "app"
    write_files(root, {"mounts/m.py": text("""
        configs = {"fs.azure.account.oauth2.client.id": cid}
        dbutils.fs.mount(source=src, mount_point="/mnt/raw", extra_configs=configs)
        """)})
    efforts = {f.rule_id: f.effort for f in scan_all([folder_target(root)], settings).repos[0].findings}
    assert efforts["DBX-002"] == "Large"


# ---------------------------------------------------------------------------------------------- the store

def test_store_round_trip(tmp_path, local_repo, settings):
    state = scan_all([local_target(local_repo, "main")], settings)
    store = Store(settings.db_path)
    try:
        store.create(state.id, "Nightly", "tester", "", state.created, state.targets)
        assert store.get(state.id).status == "running"
        assert store.delete(state.id) is False  # a running scan is not deleted
        effort = load_effort()
        store.finish(state.id, "done", state.finished, "", {"change_points": 1}, effort, {"Workers": "2"}, state.repos)
        run = store.get(state.id)
        assert (run.name, run.who, run.status, run.totals) == ("Nightly", "tester", "done", {"change_points": 1})
        assert run.effort.to_dict() == effort.to_dict() and run.settings == {"Workers": "2"}
        assert run.repos[0].findings[0].to_dict() == state.repos[0].findings[0].to_dict()
        assert run.repos[0].target == state.targets[0]
        light = store.get(state.id, full=False)
        assert light.repos == [] and light.effort is None
        assert [r.id for r in store.list()] == [state.id]
        assert store.delete(state.id) is True and store.get(state.id) is None
    finally:
        store.close()


def test_scans_interrupted_by_a_restart_are_marked_failed(settings):
    store = Store(settings.db_path)
    store.create("r1", "", "", "", "2026-12-22T09:00:00+00:00", [])
    store.close()
    store = Store(settings.db_path)
    try:
        run = store.get("r1")
        assert run.status == "failed" and "Interrupted" in run.error
    finally:
        store.close()
