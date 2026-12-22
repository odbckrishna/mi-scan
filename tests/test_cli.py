"""The command line: rules, effort-template, scan (local folders and git branches, workbook and JSON output, exit
codes) and demo. Runs entirely on this computer: no sign-in, no network."""

from __future__ import annotations

import json
import re

import pytest
from openpyxl import load_workbook

from conftest import SECRET, git, write_files
from mi_scan import RULES_VERSION, __version__
from mi_scan.cli import main
from mi_scan.config import Settings
from mi_scan.effort import load as load_effort
from mi_scan.repo_url import WORKING_FOLDER
from mi_scan.rules import RULES
from mi_scan.store import Store


@pytest.fixture(autouse=True)
def environment(tmp_path, monkeypatch):
    """A fresh data folder, and none of the pipeline variables that would change how the command signs in."""
    monkeypatch.setenv("MI_DATA_DIR", str(tmp_path / "data"))
    for name in ("SYSTEM_ACCESSTOKEN", "TF_BUILD", "MI_EFFORT_CONFIG", "MI_AZURE_CLIENT_ID", "DDF_AZURE_CLIENT_ID",
                 "MI_HOST", "MI_DEMO"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def folder(tmp_path):
    root = tmp_path / "app"
    write_files(root, {
        "src/storage.py": "cred = ClientSecretCredential(tenant_id, client_id, client_secret)\n",
        "config/appsettings.json": json.dumps({"AzureAd": {"ClientId": "x", "ClientSecret": SECRET}}, indent=2),
        "src/mi.py": "cred = ManagedIdentityCredential()\n",
    })
    return root


def stored_runs(tmp_path) -> list:
    store = Store(Settings(data_dir=tmp_path / "data").db_path)
    try:
        return store.list()
    finally:
        store.close()


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert f"mi-scan {__version__} (rules {RULES_VERSION})" in capsys.readouterr().out


def test_rules(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"{len(RULES)} rules (version {RULES_VERSION})")
    assert all(rid in out for rid in RULES)


def test_rules_as_json(capsys):
    assert main(["rules", "--json"]) == 0
    rules = json.loads(capsys.readouterr().out)
    assert {r["id"] for r in rules} == set(RULES)
    assert {"id", "category", "title", "status", "effort", "recommendation", "detector", "pattern"} <= set(rules[0])


def test_effort_template(tmp_path, capsys):
    out = tmp_path / "effort.yaml"
    assert main(["effort-template", "--out", str(out)]) == 0
    assert load_effort(str(out)).rules == load_effort().rules
    assert main(["effort-template"]) == 0
    assert "partially_migrated: one_smaller" in capsys.readouterr().out


def test_scan_a_folder(tmp_path, folder, capsys):
    out_dir, out_json = tmp_path / "reports", tmp_path / "scan.json"
    code = main(["scan", str(folder), "--out", str(out_dir) + "/", "--json", str(out_json), "--name", "Folder scan"])
    assert code == 0
    printed = capsys.readouterr().out
    assert f"no branch given, using {WORKING_FOLDER}" in printed and "change point(s) in 1 repositories" in printed
    book, = out_dir.glob("MI-Migration-Scan_*.xlsx")
    assert re.fullmatch(r"MI-Migration-Scan_\d{4}-\d{2}-\d{2}_\d{4}\.xlsx", book.name)
    assert "Application Code" in load_workbook(book).sheetnames
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["name"] == "Folder scan" and data["rules_version"] == RULES_VERSION
    findings = data["repositories"][0]["findings"]
    assert {f["rule_id"].split(",")[0] for f in findings} >= {"APP-001", "APP-M01", "CFG-001"}
    assert data["summary"]["totals"]["change_points"] == len(findings)
    assert SECRET not in out_json.read_text(encoding="utf-8")
    runs = stored_runs(tmp_path)
    assert [r.name for r in runs] == ["Folder scan"] and runs[0].status == "done"


def test_scan_without_storing(tmp_path, folder):
    assert main(["scan", str(folder), "--out", str(tmp_path / "out.xlsx"), "--no-store"]) == 0
    assert (tmp_path / "out.xlsx").is_file()
    assert stored_runs(tmp_path) == []


def test_scan_git_branches(tmp_path, local_repo):
    out = tmp_path / "scan.json"
    code = main(["scan", f"{local_repo}@feature/mi", f"{local_repo}@main", "--out", str(tmp_path / "b.xlsx"),
                 "--json", str(out), "--no-store"])
    assert code == 0
    feature, main_branch = json.loads(out.read_text(encoding="utf-8"))["repositories"]
    assert feature["target"]["branch"] == "feature/mi"
    assert [f["status"] for f in feature["findings"]] == ["Migrated"]
    assert main_branch["commit"] == git(local_repo, "rev-parse", "main")
    assert [f["rule_id"] for f in main_branch["findings"]] == ["APP-001"]  # not the uncommitted scripts/login.sh


def test_scan_with_a_custom_effort_file(tmp_path, folder):
    effort = tmp_path / "effort.yaml"
    effort.write_text("days:\n  Medium: 4\nrules:\n  APP-001: Large\n", encoding="utf-8")
    out = tmp_path / "scan.json"
    assert main(["scan", str(folder), "--effort", str(effort), "--json", str(out), "--out", str(tmp_path / "x.xlsx"),
                 "--no-store"]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    app = next(f for f in data["repositories"][0]["findings"] if f["rule_id"] == "APP-001")
    assert app["effort"] == "Large"
    assert data["summary"]["weights"]["Medium"] == 4.0


def test_a_missing_branch_fails_the_repository_but_writes_the_workbook(tmp_path, local_repo, capsys):
    out = tmp_path / "x.xlsx"
    assert main(["scan", f"{local_repo}@no-such-branch", "--out", str(out), "--no-store"]) == 1
    assert "FAILED" in capsys.readouterr().out
    assert out.is_file()


@pytest.mark.parametrize("args, message", [
    (["scan", "{folder}@bad..name"], "choose a branch"),
    (["scan", "{folder}", "--effort", "missing.yaml"], "Cannot read the effort file"),
    (["scan", "https://evil.example.com/a/b/_git/c@main", "--no-login"], "is not allowed"),
    (["scan", "http://dev.azure.com/a/b/_git/c@main", "--no-login"], "Only https://"),
    (["scan", "ftp://dev.azure.com/a/b/_git/c@main", "--no-login"], "Enter a full Azure DevOps URL"),
])
def test_usage_errors_exit_with_2(args, message, folder, capsys):
    argv = [a.replace("{folder}", str(folder)) for a in args]
    assert main(argv) == 2
    assert message in capsys.readouterr().err


def test_demo(tmp_path, capsys):
    out = tmp_path / "demo.xlsx"
    assert main(["demo", "--out", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "acme-demo" in printed and "change point(s) in 3 repositories" in printed
    assert load_workbook(out).sheetnames[0] == "Summary"
    assert [r.name for r in stored_runs(tmp_path)] == ["Demo scan"]
