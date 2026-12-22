"""CI/CD: Azure Pipelines YAML (pipelines and templates), classic pipeline exports and GitHub Actions workflows."""

from __future__ import annotations

import posixpath
import re

from mi_scan.jsonpos import JDict, JList, dicts, truthy
from mi_scan.model import CICD, MIGRATED, NEEDS, Workflow
from mi_scan.rules.base import (FEDERATED, FileContext, FileResult, GUID_RE, Region, SECRET, UNKNOWN, describe_ref,
                                is_placeholder_guid, make, rule)

SC_REC_UNVERIFIED = """Check this service connection in Project settings > Service connections. If it authenticates
with a secret or a certificate, convert it to workload identity federation (the Convert button keeps the name and
the role assignments), then run the pipelines that use it once to confirm."""
SC_REC_SECRET = """Convert the service connection to workload identity federation (Project settings > Service
connections > Convert): the pipelines keep working without a secret. Then run the pipelines that use it once, and
remove the old client secret from the app registration."""
SC_REC_MIGRATED = "The service connection already uses workload identity federation or a managed identity."

rule("CICD-001", CICD, "Pipeline task uses an Azure service connection",
     "Azure service connection (authentication not verified)", NEEDS, "Small", SC_REC_UNVERIFIED,
     detector="pipeline", credential=UNKNOWN, dual_path=False)
rule("CICD-006", CICD, "GitHub Actions signs in to Azure with a client secret (azure/login creds)",
     "Service principal + client secret (GitHub secret)", NEEDS, "Small",
     """Switch azure/login to OpenID Connect: pass client-id, tenant-id and subscription-id only, add
     'permissions: id-token: write', and add a federated credential for this repository / environment to the app
     registration or to a user-assigned managed identity. Then delete the GitHub secret.""",
     detector="pipeline", credential=SECRET)
rule("CICD-M04", CICD, "GitHub Actions signs in to Azure with OpenID Connect", "Workload identity federation (OIDC)",
     MIGRATED, "None", "Already signs in with OpenID Connect (workload identity federation); no secret is stored.",
     detector="pipeline", credential=FEDERATED, evidence=True)

AZURE_PIPELINE = "Azure Pipeline"
TEMPLATE = "Pipeline template"
GITHUB = "GitHub Actions workflow"
CLASSIC_BUILD = "Classic build pipeline"
CLASSIC_RELEASE = "Classic release pipeline"

# Task inputs that name an Azure Resource Manager service connection.
SC_INPUTS = {"azuresubscription", "azuresubscriptionendpoint", "azureresourcemanagerconnection",
             "connectedservicenamearm", "backendservicearm", "environmentservicenameazurerm", "azureconnection",
             "azureserviceconnection", "azurermconnection", "armconnection", "azuresubscriptionname",
             "connectedservicenameselector_arm", "azurecontainerregistry", "azuresubscriptionforacr"}
GENERIC_SC_INPUT = "connectedservicename"
_SCRIPT_INPUTS = {"scriptpath", "filepath", "scriptfile", "inlinescriptpath", "templatelocation", "csmfile", "terraformfile"}
_PATH_PREFIX = re.compile(r"^\$\((?:System\.DefaultWorkingDirectory|Build\.SourcesDirectory|Pipeline\.Workspace|Agent\.BuildDirectory)\)[\\/]*", re.I)
_VAR_REF = re.compile(r"^\$\(\s*([\w.\-]+)\s*\)$")
_PARAM_REF = re.compile(r"^\$\{\{\s*parameters\.([\w\-]+)\s*\}\}$")
_VARIABLE_TEMPLATE_REF = re.compile(r"^\$\{\{\s*variables\.([\w\-]+)\s*\}\}$")


def is_github_workflow(path: str, doc) -> bool:
    return isinstance(doc, JDict) and "/.github/workflows/" in f"/{path}" and "jobs" in doc


def is_azure_pipeline(path: str, doc) -> bool:
    if not isinstance(doc, JDict) or is_github_workflow(path, doc):
        return False
    keys = set(doc)
    if keys & {"stages", "jobs", "steps", "extends"}:
        return True
    if "variables" in keys and keys <= {"variables", "parameters", "name"} and _looks_like_pipeline_path(path):
        return True
    return bool(keys & {"trigger", "pr", "schedules"}) and bool(keys & {"pool", "variables", "resources"})


def _looks_like_pipeline_path(path: str) -> bool:
    p = path.lower()
    return any(s in p for s in ("pipeline", "azure-pipelines", ".ado/", "/templates/", "build", "deploy", "cicd", "ci-cd", "release"))


def _variables(doc: JDict) -> dict[str, str]:
    out: dict[str, str] = {}
    for d in dicts(doc):
        vars_ = d.get("variables")
        if isinstance(vars_, JDict):
            for k, v in vars_.items():
                if isinstance(v, str):
                    out[k] = v
                elif isinstance(v, JDict) and isinstance(v.get("value"), str):
                    out[k] = v["value"]
        elif isinstance(vars_, JList):
            for item in vars_:
                if isinstance(item, JDict) and isinstance(item.get("name"), str) and isinstance(item.get("value"), str):
                    out[item["name"]] = item["value"]
    return out


def _parameters(doc: JDict) -> dict[str, str]:
    out: dict[str, str] = {}
    params = doc.get("parameters")
    if isinstance(params, JList):
        for p in params:
            if isinstance(p, JDict) and isinstance(p.get("name"), str) and isinstance(p.get("default"), str):
                out[p["name"]] = p["default"]
    elif isinstance(params, JDict):
        for k, v in params.items():
            if isinstance(v, str):
                out[k] = v
    return out


def _resolve(value: str, variables: dict[str, str], params: dict[str, str]) -> tuple[str, str]:
    """(resolved value, how it was written). An unresolved expression is returned as written."""
    v = value.strip().strip("'\"")
    for _ in range(3):
        m = _VAR_REF.match(v) or _VARIABLE_TEMPLATE_REF.match(v)
        if m and m.group(1) in variables:
            v = variables[m.group(1)].strip().strip("'\"")
            continue
        m = _PARAM_REF.match(v)
        if m and m.group(1) in params:
            v = params[m.group(1)].strip().strip("'\"")
            continue
        break
    return v, value.strip()


def _clean_path(value: str, base: str) -> str:
    v = _PATH_PREFIX.sub("", value.strip().strip("'\"")).replace("\\", "/")
    if v.startswith("./"):
        v = v[2:]
    if "$(" in v or "${{" in v:
        return v
    return v.lstrip("/")


def _template_ref(value: str, base: str) -> str:
    v = value.strip().strip("'\"")
    if "@" in v:
        path, _, alias = v.rpartition("@")
        return f"{path.lstrip('/')}@{alias}"
    if v.startswith("/"):
        return v.lstrip("/")
    return posixpath.normpath(posixpath.join(posixpath.dirname(base), v))


def detect_azure_pipeline(doc: JDict, ctx: FileContext, result: FileResult) -> None:
    ctx.category = CICD
    keys = set(doc)
    is_template = not (keys & {"trigger", "pr", "schedules", "resources", "pool", "name"}) and "parameters" in keys
    is_template = is_template or ("variables" in keys and not (keys & {"stages", "jobs", "steps", "extends"}))
    stem = ctx.path
    wf = Workflow(kind=TEMPLATE if is_template else AZURE_PIPELINE, name=stem, path=ctx.path, line=doc.line or 1,
                  end_line=doc.end_line or len(ctx.lines), category=CICD, is_workflow=not is_template)
    ctx.component = wf.label
    variables, params = _variables(doc), _parameters(doc)
    resources = doc.get("resources")
    if isinstance(resources, JDict):
        for repo in resources.get("repositories") or []:
            if isinstance(repo, JDict) and repo.get("repository"):
                wf.depends_on.append(f"repository resource '{repo.get('repository')}' ({repo.get('name', '?')})")
        for pipe in resources.get("pipelines") or []:
            if isinstance(pipe, JDict) and pipe.get("source"):
                wf.refs.append(("azure pipeline by name", str(pipe["source"])))
                wf.depends_on.append(f"triggered by pipeline '{pipe['source']}'")
    for d in dicts(doc):
        tmpl = d.get("template")
        if isinstance(tmpl, str) and tmpl.strip():
            ref = _template_ref(tmpl, ctx.path)
            wf.refs.append(("template", ref))
            passed = d.get("parameters")
            if isinstance(passed, JDict):
                values = {k: _resolve(v, variables, params)[0] for k, v in passed.items()
                          if isinstance(k, str) and isinstance(v, str) and v.strip()}
                if values:
                    result.facts.setdefault("template_params", []).append(
                        {"template": ref, "values": values, "caller": ctx.path, "line": d.line_of("template") or d.line})
        group = d.get("group")
        if isinstance(group, str) and group.strip() and d is not doc:
            label = f"variable group '{group}'"
            if label not in wf.depends_on:
                wf.depends_on.append(label)
    usages: dict[str, list[tuple[int, int, str, str, bool]]] = {}
    for d in dicts(doc):
        task = d.get("task")
        if not isinstance(task, str):
            continue
        inputs = d.get("inputs") if isinstance(d.get("inputs"), JDict) else JDict()
        task_name = task.split("@")[0]
        spn_env = truthy(inputs.get_ci("addSpnToEnvironment"))
        for key, value in inputs.items():
            if not isinstance(key, str) or not isinstance(value, str):
                continue
            k = key.lower()
            if k in SC_INPUTS or (k == GENERIC_SC_INPUT and ("azure" in task_name.lower() or task_name in
                                                             {"SqlAzureDacpacDeployment", "TerraformTaskV4", "TerraformTaskV3"})):
                resolved, written = _resolve(value, variables, params)
                usages.setdefault(resolved, []).append((d.line, inputs.line_of(key), task, written, spn_env))
            elif k in _SCRIPT_INPUTS and value.strip() and not value.strip().startswith(("$(Agent.", "Inline")):
                path = _clean_path(value, ctx.path)
                if "/" in path or "." in path:
                    wf.refs.append(("script", path))
    for sc, uses in usages.items():
        first_task_line, first_line, task, written, _ = uses[0]
        lines = sorted({u[1] for u in uses})
        notes = []
        if len(lines) > 1:
            notes.append(f"Used by {len(uses)} tasks in this file (lines {', '.join(str(n) for n in lines)}).")
        if any(u[4] for u in uses):
            notes.append("A task sets addSpnToEnvironment: scripts may read the secret ($env:servicePrincipalKey); "
                         "they must switch to $env:idToken after the conversion.")
        unresolved = "$(" in sc or "${{" in sc
        if unresolved:
            notes.append(f"The connection name comes from {sc}: check which service connection it resolves to.")
        tasks = sorted({u[2] for u in uses})
        start = first_task_line if 0 < first_line - first_task_line <= 6 else first_line
        f = make(ctx, "CICD-001", start, first_line, component=wf.label,
                 auth=f"Azure service connection '{sc}' (authentication not verified)", notes=notes,
                 sp_label=f"Service connection: {sc}", service_connection=sc)
        f.depends_on = [f"service connection '{sc}' ({', '.join(tasks)})"]
        f.end_line = f.line if f.end_line - f.line > 8 else f.end_line
        result.findings.append(f)
        wf.depends_on.append(f"service connection '{sc}'")
        result.facts.setdefault("service_connections", []).append(sc)
    wf.refs = list(dict.fromkeys(wf.refs))
    result.workflows.append(wf)


def detect_github(doc: JDict, ctx: FileContext, result: FileResult) -> None:
    ctx.category = CICD
    name = str(doc.get("name") or posixpath.basename(ctx.path))
    wf = Workflow(kind=GITHUB, name=name, path=ctx.path, line=1, end_line=len(ctx.lines), category=CICD)
    ctx.component = wf.label
    on = doc.get("on") if "on" in doc else doc.get("true")
    if isinstance(on, JDict):
        run = on.get("workflow_run")
        if isinstance(run, JDict):
            for w in run.get("workflows") or []:
                wf.refs.append(("github workflow by name", str(w)))
                wf.depends_on.append(f"triggered by workflow '{w}'")
        if "workflow_call" in on:
            wf.is_workflow = True
    top_perms = doc.get("permissions")
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), JDict) else JDict()
    for job_id, job in jobs.items():
        if not isinstance(job, JDict):
            continue
        uses = job.get("uses")
        if isinstance(uses, str):
            wf.refs.append(("github workflow", uses.lstrip("./") if uses.startswith("./") else uses))
        perms = job.get("permissions", top_perms)
        oidc_ok = (isinstance(perms, JDict) and str(perms.get("id-token", "")).strip() == "write") or (
            isinstance(perms, str) and perms.strip() == "write-all")
        for step in job.get("steps") or []:
            if not isinstance(step, JDict):
                continue
            action = str(step.get("uses", ""))
            if not re.match(r"(?i)azure/(?:login|aks-set-context)@", action):
                continue
            with_ = step.get("with") if isinstance(step.get("with"), JDict) else JDict()
            if "creds" in with_:
                ref = str(with_.get("creds"))
                m = re.search(r"secrets\.([\w\-]+)", ref)
                label = f"GitHub secret {m.group(1)}" if m else describe_ref(ref)
                result.findings.append(make(ctx, "CICD-006", with_.line_of("creds"), component=wf.label, sp_label=label,
                                            secret_refs=[label],
                                            follow_ups=[f"Delete the GitHub secret {m.group(1) if m else ''} once no workflow uses it.".replace("  ", " ")]))
            elif "client-id" in with_:
                cid = str(with_.get("client-id"))
                ids = [g.lower() for g in GUID_RE.findall(cid) if not is_placeholder_guid(g)]
                notes = [] if oidc_ok else ["The job does not grant 'permissions: id-token: write', which OpenID Connect needs."]
                m = re.search(r"(?:secrets|vars)\.([\w\-]+)", cid)
                result.findings.append(make(ctx, "CICD-M04", with_.line_of("client-id"), component=wf.label,
                                            client_ids=ids, notes=notes,
                                            sp_label="" if ids else (f"GitHub {m.group(0)}" if m else describe_ref(cid))))
    result.workflows.append(wf)


def detect_classic(doc, ctx: FileContext, result: FileResult) -> bool:
    """Classic build / release definitions exported as JSON."""
    if not isinstance(doc, JDict):
        return False
    process = doc.get("process")
    environments = doc.get("environments")
    if isinstance(process, JDict) and isinstance(process.get("phases"), JList):
        kind, tasks = CLASSIC_BUILD, [s for p in process["phases"] if isinstance(p, JDict) for s in (p.get("steps") or [])]
    elif isinstance(environments, JList) and any(isinstance(e, JDict) and "deployPhases" in e for e in environments):
        kind = CLASSIC_RELEASE
        tasks = [t for e in environments if isinstance(e, JDict) for ph in (e.get("deployPhases") or [])
                 if isinstance(ph, JDict) for t in (ph.get("workflowTasks") or [])]
    else:
        return False
    ctx.category = CICD
    name = str(doc.get("name") or posixpath.basename(ctx.path))
    wf = Workflow(kind=kind, name=name, path=ctx.path, line=doc.line, end_line=doc.end_line, category=CICD)
    ctx.component = wf.label
    seen: dict[str, int] = {}
    for t in tasks:
        if not isinstance(t, JDict):
            continue
        inputs = t.get("inputs") if isinstance(t.get("inputs"), JDict) else JDict()
        for key, value in inputs.items():
            if isinstance(key, str) and isinstance(value, str) and value.strip() and (
                    key.lower() in SC_INPUTS or key.lower() == GENERIC_SC_INPUT):
                if key.lower() == GENERIC_SC_INPUT and not GUID_RE.fullmatch(value.strip()):
                    continue
                if value not in seen:
                    seen[value] = inputs.line_of(key)
    for sc, line in seen.items():
        result.findings.append(make(ctx, "CICD-001", line, component=wf.label, service_connection=sc,
                                    auth=f"Azure service connection '{sc}' (authentication not verified)",
                                    sp_label=f"Service connection: {sc}"))
        wf.depends_on.append(f"service connection '{sc}'")
        result.facts.setdefault("service_connections", []).append(sc)
    ctx.regions.append(Region(doc.line, doc.end_line, CICD, wf.label))
    result.workflows.append(wf)
    return True
