"""Databricks: jobs (JSON exports, Databricks Asset Bundles, Terraform), DLT pipelines, notebooks and the
Terraform resources that hold service-principal credentials (mounts, storage credentials, secrets)."""

from __future__ import annotations

import posixpath
import re

from mi_scan.model import DATABRICKS, MIGRATED, NEEDS, Workflow
from mi_scan.rules.base import (CERTIFICATE, FileContext, FileResult, GUID_RE, MANAGED, Region, SECRET, is_placeholder_guid,
                                make, rule)
from mi_scan.rules.lines import SP_SECRET_NAME_RE
from mi_scan.jsonpos import JDict, JList

rule("DBX-007", DATABRICKS, "Unity Catalog storage credential uses a service principal",
     "Service principal + client secret (storage credential)", NEEDS, "Medium",
     """Recreate the storage credential with azure_managed_identity (the Azure Databricks access connector) and point
     the external locations at it; give the access connector the service principal's storage roles, then remove the
     service principal and its secret.""",
     detector="terraform", credential=SECRET)
rule("DBX-008", DATABRICKS, "Databricks secret holds a service principal secret",
     "Service principal secret (Databricks secret)", NEEDS, "Small",
     """This stores a service principal secret in a Databricks secret scope. Delete it once no notebook, job or
     cluster reads it.""",
     detector="terraform", credential=SECRET, dual_path=False)
rule("DBX-009", DATABRICKS, "Workspace service principal (Entra application)",
     "Service principal registered in the workspace", NEEDS, "Small",
     """This adds an Entra ID application to the workspace as a service principal. If workloads use it to sign in
     with a secret, add the replacement managed identity instead (application_id = its client ID) and grant it the
     same entitlements and permissions; if the ID already is a managed identity, mark the row Migrated.""",
     detector="terraform", dual_path=False)

JOB = "Databricks job"
DLT = "Databricks pipeline (DLT)"
NOTEBOOK = "Databricks notebook"


def notebook_label(path: str) -> str:
    return f"{NOTEBOOK}: {path}"


def resolve_relative(base_file: str, target: str) -> str:
    """A path written relative to a bundle or job file, made relative to the repository root."""
    t = target.strip().strip("\"'")
    if not t or "${" in t or "{{" in t:
        return t
    if t.startswith(("/Workspace/", "/Repos/", "/Shared/", "/Users/", "dbfs:", "/dbfs/", "s3:", "abfss:", "file:")):
        return t
    if t.startswith("/"):
        return t.lstrip("/")
    return posixpath.normpath(posixpath.join(posixpath.dirname(base_file), t))


def _task_refs(task: dict, ctx: FileContext, relative: bool) -> list[tuple[str, str]]:
    refs = []
    nb = (task.get("notebook_task") or {}) if isinstance(task.get("notebook_task"), dict) else {}
    if nb.get("notebook_path"):
        path = nb["notebook_path"]
        refs.append(("notebook", resolve_relative(ctx.path, path) if relative else path))
    for key, sub in (("spark_python_task", "python_file"), ("sql_task", "file"), ("dbt_task", "project_directory")):
        t = task.get(key)
        if isinstance(t, dict):
            value = t.get(sub)
            if isinstance(value, dict):
                value = value.get("path")
            if isinstance(value, str) and value:
                refs.append(("file", resolve_relative(ctx.path, value) if relative else value))
    run_job = task.get("run_job_task")
    if isinstance(run_job, dict):
        target = run_job.get("job_id") or run_job.get("job_name")
        if target:
            refs.append(("job", _bundle_ref(str(target))))
    pipe = task.get("pipeline_task")
    if isinstance(pipe, dict) and pipe.get("pipeline_id"):
        refs.append(("dlt", _bundle_ref(str(pipe["pipeline_id"]))))
    return refs


def _bundle_ref(value: str) -> str:
    """${resources.jobs.ingest.id} -> ingest (the bundle key)."""
    m = re.search(r"\$\{\s*resources\.(?:jobs|pipelines)\.([\w\-]+)\.id\s*\}", value)
    return m.group(1) if m else value


def _task_order(tasks: list) -> list[str]:
    order = []
    for t in tasks:
        if not isinstance(t, dict):
            continue
        key = t.get("task_key")
        deps = t.get("depends_on")
        if key and isinstance(deps, list):
            before = [d.get("task_key") for d in deps if isinstance(d, dict) and d.get("task_key")]
            if before:
                order.append(f"task '{key}' runs after {', '.join(repr(b) for b in before)}")
    return order


def _job_workflow(job: JDict, name: str, ctx: FileContext, relative: bool, key: str = "") -> Workflow:
    tasks = job.get("tasks") if isinstance(job.get("tasks"), list) else []
    if not tasks and any(k in job for k in ("notebook_task", "spark_python_task", "run_job_task")):
        tasks = [job]
    wf = Workflow(kind=JOB, name=name, path=ctx.path, line=job.line, end_line=job.end_line, category=DATABRICKS)
    for t in tasks:
        if isinstance(t, dict):
            for kind, target in _task_refs(t, ctx, relative):
                if (kind, target) not in wf.refs:
                    wf.refs.append((kind, target))
    wf.depends_on.extend(_task_order(tasks))
    if key:
        wf.refs.append(("bundle-key", key))
    ctx.regions.append(Region(job.line, job.end_line, DATABRICKS, wf.label))
    return wf


def _looks_like_job(d: JDict) -> bool:
    tasks = d.get("tasks")
    if isinstance(tasks, list) and any(isinstance(t, dict) and "task_key" in t for t in tasks):
        return True
    return any(k in d for k in ("notebook_task", "spark_python_task", "spark_jar_task")) and ("new_cluster" in d or "existing_cluster_id" in d or "name" in d)


def detect_json(doc, ctx: FileContext, result: FileResult) -> bool:
    """Databricks job definitions in JSON (jobs API exports, `databricks jobs get` output)."""
    found = False
    stem = posixpath.splitext(posixpath.basename(ctx.path))[0]
    candidates = []
    if isinstance(doc, JDict):
        settings = doc.get("settings")
        if isinstance(settings, JDict) and _looks_like_job(settings):
            candidates.append((settings, settings.get("name") or doc.get("name") or stem))
        elif _looks_like_job(doc):
            candidates.append((doc, doc.get("name") or stem))
        jobs = doc.get("jobs")
        if isinstance(jobs, JList):
            for j in jobs:
                if isinstance(j, JDict):
                    s = j.get("settings") if isinstance(j.get("settings"), JDict) else j
                    if _looks_like_job(s):
                        candidates.append((s, s.get("name") or str(j.get("job_id") or stem)))
    for job, name in candidates:
        wf = _job_workflow(job, str(name), ctx, relative=False)
        job_id = doc.get("job_id") if isinstance(doc, JDict) else None
        if job_id is not None and len(candidates) == 1:
            wf.refs.append(("bundle-key", str(job_id)))
        result.workflows.append(wf)
        found = True
    if found:
        ctx.category = DATABRICKS
    return found


def is_bundle(doc) -> bool:
    if not isinstance(doc, JDict):
        return False
    res = doc.get("resources")
    return "bundle" in doc or (isinstance(res, JDict) and any(k in res for k in ("jobs", "pipelines"))) or (
        "targets" in doc and "workspace" in str(doc.get("targets"))[:2000])


def detect_bundle(doc: JDict, ctx: FileContext, result: FileResult) -> None:
    """Databricks Asset Bundles: databricks.yml and resources/*.yml."""
    ctx.category = DATABRICKS
    sections = [doc]
    bundle = doc.get("bundle")
    name = str(bundle.get("name")) if isinstance(bundle, JDict) and bundle.get("name") else posixpath.dirname(ctx.path) or "bundle"
    if isinstance(bundle, JDict):
        ctx.component = f"Databricks bundle: {name}"
    targets = doc.get("targets")
    if isinstance(targets, JDict):
        for key, t in targets.items():
            if isinstance(t, JDict):
                sections.append(t)
                ctx.regions.append(Region(t.line, t.end_line, DATABRICKS, f"Databricks bundle: {name} (target {key})"))
    for section in sections:
        res = section.get("resources")
        if not isinstance(res, JDict):
            continue
        jobs = res.get("jobs")
        if isinstance(jobs, JDict):
            for key, job in jobs.items():
                if isinstance(job, JDict):
                    result.workflows.append(_job_workflow(job, str(job.get("name") or key), ctx, relative=True, key=key))
        pipelines = res.get("pipelines")
        if isinstance(pipelines, JDict):
            for key, pipe in pipelines.items():
                if not isinstance(pipe, JDict):
                    continue
                wf = Workflow(kind=DLT, name=str(pipe.get("name") or key), path=ctx.path, line=pipe.line,
                              end_line=pipe.end_line, category=DATABRICKS)
                for lib in pipe.get("libraries") or []:
                    if isinstance(lib, JDict):
                        nb = lib.get("notebook") or lib.get("file")
                        if isinstance(nb, JDict) and nb.get("path"):
                            wf.refs.append(("notebook", resolve_relative(ctx.path, nb["path"])))
                wf.refs.append(("bundle-key", key))
                ctx.regions.append(Region(pipe.line, pipe.end_line, DATABRICKS, wf.label))
                result.workflows.append(wf)


def notebook_component(ctx: FileContext) -> None:
    stem = posixpath.splitext(ctx.path)[0]
    ctx.component = notebook_label(stem)
    ctx.category = DATABRICKS


# ------------------------------------------------------------------------------------------------ Terraform

def detect_terraform(block, ctx: FileContext, result: FileResult) -> bool:
    """databricks_* resources. Returns True when the block was a Databricks resource."""
    if block.type != "resource" or len(block.labels) < 2 or not block.labels[0].startswith("databricks_"):
        return False
    rtype, rname = block.labels[0], block.labels[1]
    label_name = (block.attr("name").string() if block.attr("name") else None) or rname
    if rtype == "databricks_job":
        wf = Workflow(kind=JOB, name=label_name, path=ctx.path, line=block.line, end_line=block.end_line, category=DATABRICKS)
        for task in block.find("task"):
            key = task.attr("task_key").string() if task.attr("task_key") else None
            for nb in task.find("notebook_task"):
                if nb.attr("notebook_path"):
                    value = nb.attr("notebook_path").string() or nb.attr("notebook_path").raw
                    wf.refs.append(("notebook", value))
            for rj in task.find("run_job_task"):
                if rj.attr("job_id"):
                    m = re.search(r"databricks_job\.([\w\-]+)\.id", rj.attr("job_id").raw)
                    wf.refs.append(("job", m.group(1) if m else rj.attr("job_id").raw))
            for pt in task.find("pipeline_task"):
                if pt.attr("pipeline_id"):
                    m = re.search(r"databricks_pipeline\.([\w\-]+)\.id", pt.attr("pipeline_id").raw)
                    wf.refs.append(("dlt", m.group(1) if m else pt.attr("pipeline_id").raw))
            deps = [d.attr("task_key").string() for d in task.find("depends_on") if d.attr("task_key")]
            deps = [d for d in deps if d]
            if key and deps:
                wf.depends_on.append(f"task '{key}' runs after {', '.join(repr(d) for d in deps)}")
        wf.refs.append(("bundle-key", rname))
        result.workflows.append(wf)
        ctx.regions.append(Region(block.line, block.end_line, DATABRICKS, wf.label))
        return True
    if rtype == "databricks_pipeline":
        wf = Workflow(kind=DLT, name=label_name, path=ctx.path, line=block.line, end_line=block.end_line, category=DATABRICKS)
        for lib in block.find("notebook", "file"):
            if lib.attr("path"):
                wf.refs.append(("notebook", lib.attr("path").string() or lib.attr("path").raw))
        wf.refs.append(("bundle-key", rname))
        result.workflows.append(wf)
        ctx.regions.append(Region(block.line, block.end_line, DATABRICKS, wf.label))
        return True
    component = f"Terraform {rtype}: {label_name}"
    ctx.regions.append(Region(block.line, block.end_line, DATABRICKS, component))
    if rtype == "databricks_storage_credential":
        for sp in block.find("azure_service_principal"):
            result.findings.append(make(ctx, "DBX-007", sp.line, sp.end_line, component=component,
                                        follow_ups=["Give the access connector's managed identity 'Storage Blob Data "
                                                    "Contributor' on the storage accounts this credential covers."]))
    elif rtype == "databricks_mount":
        for abfs in block.find("abfs", "wasb", "adl"):
            if abfs.attr("client_secret_key") or abfs.attr("client_id"):
                secret = abfs.attr("client_secret_key")
                scope = abfs.attr("client_secret_scope")
                refs = []
                if secret is not None:
                    refs.append(f"secret scope {(scope.string() if scope else None) or '?'}, key {secret.string() or secret.raw}")
                result.findings.append(make(ctx, "DBX-002", abfs.line, abfs.end_line, component=component, secret_refs=refs))
    elif rtype == "databricks_service_principal":
        app = block.attr("application_id")
        if app is not None:
            ids = [g.lower() for g in GUID_RE.findall(app.raw) if not is_placeholder_guid(g)]
            result.findings.append(make(ctx, "DBX-009", app.line, app.end_line, component=component, client_ids=ids,
                                        sp_label="" if ids else app.raw.strip()[:80]))
    elif rtype == "databricks_secret":
        key = block.attr("key")
        value = block.attr("string_value")
        raw_key = (key.string() if key else "") or ""
        if (raw_key and SP_SECRET_NAME_RE.search(raw_key.replace("-", "_"))) or (
                value is not None and re.search(r"azuread_(?:application|service_principal)_password", value.raw)):
            result.findings.append(make(ctx, "DBX-008", block.line, block.end_line, component=component))
    return True
