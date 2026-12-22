"""The fictitious demo organization: its catalog, its repositories (real git repositories built locally) and what a
scan of them finds, end to end through the same code as a real scan."""

from __future__ import annotations

import json
import re
import uuid

import pytest

from conftest import demo_secrets, rule_ids
from mi_scan import demo
from mi_scan.engine import RunState, TokenSource, run_scan
from mi_scan.model import ADF, MIGRATED, NEEDS, PARTIAL, STATUSES
from mi_scan.resolve import service_principals
from mi_scan.rules import RULES
from mi_scan.summary import summarize


def all_findings(state):
    return [f for r in state.repos for f in r.findings]


def repo(state, name: str):
    return next(r for r in state.repos if r.target.repository == name)


# ---------------------------------------------------------------------------------------------- the catalog

def test_catalog():
    catalog = demo.DemoCatalog()
    assert {p["name"] for p in catalog.projects()} == {"DataPlatform", "Platform"}
    repos = {r["name"]: r for r in catalog.repositories()}
    assert repos["ml-experiments"]["disabled"] and repos["legacy-sftp"]["empty"]
    assert [r["name"] for r in catalog.repositories("Platform")] == ["legacy-sftp", "platform-services"]
    branches = catalog.branches("DataPlatform", "databricks-lakehouse")
    assert branches["branches"][0] == "main" and "release/2026.12" in branches["branches"]
    assert catalog.branches("DataPlatform", "ml-experiments")["branches"] == []  # disabled: nothing to pick
    with pytest.raises(ValueError, match="not found"):
        catalog.repository("DataPlatform", "nope")


def test_made_up_values_are_stable_and_look_real():
    assert demo.guid("x") == demo.guid("x") != demo.guid("y")
    uuid.UUID(demo.guid("x"))
    secret = demo.fake_secret("x")
    assert secret == demo.fake_secret("x")
    assert RULES["OTH-002"].pattern.fullmatch(secret)  # shaped like a client secret, so the masking shows
    assert demo.render("id={{GUID:a}} key={{SECRET:b}}") == f"id={demo.guid('a')} key={demo.fake_secret('b')}"


def test_default_targets_skip_disabled_and_empty_repositories(demo_run):
    settings, state, _ = demo_run
    assert [t.display for t in state.targets] == ["DataPlatform/databricks-lakehouse", "DataPlatform/adf-orchestration",
                                                  "Platform/platform-services"]
    assert all(t.provider == "demo" and t.branch == "main" for t in state.targets)
    root = demo.build_repositories(settings)
    assert (root / ".complete").is_file() and root == demo.demo_root(settings)


def test_unknown_demo_repository():
    from mi_scan.config import Settings

    with pytest.raises(ValueError, match="not a demo repository"):
        demo.target(Settings(), "DataPlatform", "nope", "main")


# ---------------------------------------------------------------------------------------------- the scan

def test_demo_scan_totals(demo_run):
    """The demo content is fixed. When a rule change moves these numbers, check the change, then update them."""
    _, state, effort = demo_run
    t = summarize(state.repos, effort)["totals"]
    assert {k: t[k] for k in ("change_points", "needs", "partial", "migrated", "small", "medium", "large", "days",
                              "workflows", "repositories", "failed")} == {
        "change_points": 64, "needs": 43, "partial": 6, "migrated": 15, "small": 33, "medium": 13, "large": 3,
        "days": 57.5, "workflows": 12, "repositories": 3, "failed": 0}


def test_every_repository_is_scanned(demo_run):
    _, state, _ = demo_run
    for r in state.repos:
        assert r.status == "done", r.error
        assert re.fullmatch(r"[0-9a-f]{40}", r.commit)
        assert r.files_scanned > 0 and r.findings
        assert all(f.repo == r.name and f.branch == "main" for f in r.findings)
        assert all(f.status in STATUSES for f in r.findings)
    assert {f.status for f in all_findings(state)} == set(STATUSES)


def test_skipped_files_are_listed(demo_run):
    _, state, _ = demo_run
    skipped = dict(repo(state, "platform-services").skipped)
    assert skipped["assets/architecture.png"] == "binary file"
    assert skipped["vendor/"].startswith("folder skipped")


def test_service_connections_set_the_status(demo_run):
    """The demo answers the service connection lookup like Azure DevOps: secret, certificate, WIF, managed identity."""
    _, state, _ = demo_run
    sc = {f.service_connection: f for f in all_findings(state) if rule_ids(f)[0] == "CICD-001"}
    assert sc["sc-adf-deploy"].status == MIGRATED and "workload identity federation" in sc["sc-adf-deploy"].auth
    assert sc["sc-platform-mi"].status == MIGRATED and "managed identity" in sc["sc-platform-mi"].auth
    assert sc["sc-platform-cert"].status == NEEDS and sc["sc-platform-cert"].credential == "certificate"
    assert sc["sc-databricks-prod"].status == NEEDS and sc["sc-databricks-prod"].client_ids == [demo.guid("dbx-deploy-sp")]


def test_workflows_and_dependencies(demo_run):
    _, state, _ = demo_run
    wf = {w.label: w for r in state.repos for w in r.workflows}
    assert "Databricks job: sales-ingest-daily" in wf["Databricks job: customer-scoring"].depends_on
    assert "Databricks job: customer-scoring" in wf["Databricks job: sales-ingest-daily"].used_by
    assert wf["ADF pipeline: pl_master_daily"].depends_on[:2] == ["ADF pipeline: pl_ingest_sales",
                                                                "ADF pipeline: pl_archive_sales"]
    assert "ADF trigger: tr_daily_0500" in wf["ADF pipeline: pl_master_daily"].used_by
    assert "Pipeline template: pipelines/templates/arm-deploy.yml" in wf
    # a change point carries the dependencies of its workflow or component
    raw = next(f for f in all_findings(state) if f.path == "linkedService/ls_adls_raw.json")
    assert raw.depends_on == ["ADF linked service: ls_keyvault"] and raw.used_by == ["ADF pipeline: pl_ingest_sales"]


def test_service_principal_inventory(demo_run):
    _, state, _ = demo_run
    rows = service_principals(state.repos)
    assert rows and all(r["uses"] and r["change_points"] > 0 for r in rows)
    dbx = next(r for r in rows if r["identity"] == demo.guid("dbx-deploy-sp"))
    assert dbx["repos"] == ["DataPlatform/databricks-lakehouse (main)"]


def test_no_secret_value_in_any_finding(demo_run):
    _, state, _ = demo_run
    dumped = json.dumps([r.to_dict() for r in state.repos], ensure_ascii=False)
    secrets = demo_secrets()
    assert secrets and not any(s in dumped for s in secrets)
    assert "…[" in dumped  # they are shown masked


def test_feature_branch_is_further_along(demo_run):
    settings, state, effort = demo_run
    target = demo.target(settings, "DataPlatform", "adf-orchestration", "feature/mi-linked-services")
    feature = RunState(id="feature", targets=[target])
    run_scan(feature, settings, TokenSource(None), effort)
    on_main = [f for f in repo(state, "adf-orchestration").findings if f.category == ADF]
    on_feature = [f for f in feature.repos[0].findings if f.category == ADF]
    migrated = lambda items: sum(f.status in (MIGRATED, PARTIAL) for f in items)  # noqa: E731
    assert migrated(on_feature) > migrated(on_main)
    assert feature.repos[0].commit != repo(state, "adf-orchestration").commit


def test_effort_is_set_for_every_change_point(demo_run):
    _, state, effort = demo_run
    for f in all_findings(state):
        assert f.effort == effort.effort_for(f)
