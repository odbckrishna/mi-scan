"""Repository-level work after every file is scanned: the workflow graph (depends on / used by), cross-file
statuses, service connections, and the run-wide service principal inventory."""

from __future__ import annotations

import copy
import posixpath
import re
from collections import defaultdict

from mi_scan.model import MIGRATED, NEEDS, PARTIAL, Finding, RepoResult, Workflow
from mi_scan.rules import RULES
from mi_scan.rules.base import FileResult, _unique
from mi_scan.rules.cicd import SC_REC_MIGRATED, SC_REC_SECRET
from mi_scan.rules.databricks import NOTEBOOK, notebook_label

_NOTEBOOK_EXT = (".py", ".ipynb", ".scala", ".sql", ".r")


def _primary(f: Finding) -> str:
    return f.rule_id.split(",")[0].strip()


def _strip_workspace(path: str) -> str:
    p = path.strip().strip("\"'").replace("\\", "/")
    p = re.sub(r"^(?:/Workspace)?/Repos/[^/]+/[^/]+/", "", p)  # /Repos/<user or folder>/<repo>/...
    p = re.sub(r"^/Workspace/", "", p)
    p = re.sub(r"^\$\{workspace\.file_path\}/", "", p)
    return p.lstrip("./").lstrip("/")


class _Files:
    """Find repository files from the (often partial) paths that jobs and pipelines use."""

    def __init__(self, paths: list[str]):
        self.paths = sorted(paths)
        self.exact = {p.lower(): p for p in self.paths}
        self.by_stem: dict[str, list[str]] = defaultdict(list)
        for p in self.paths:
            stem, ext = posixpath.splitext(p)
            self.by_stem[stem.lower()].append(p)

    def find(self, target: str, notebook: bool) -> str | None:
        t = _strip_workspace(target)
        if not t or "${" in t or "$(" in t:
            return None
        if t.lower() in self.exact:
            return self.exact[t.lower()]
        stem = posixpath.splitext(t)[0].lower() if posixpath.splitext(t)[1].lower() in _NOTEBOOK_EXT + (".yml", ".yaml", ".ps1", ".sh") else t.lower()
        if stem in self.by_stem:
            return self.by_stem[stem][0]
        segments = stem.split("/")
        for k in range(len(segments), 0, -1):
            suffix = "/".join(segments[-k:])
            if k == 1 and len(self.paths) > 1 and not notebook:
                break
            matches = [p for s, ps in self.by_stem.items() if s == suffix or s.endswith("/" + suffix) for p in ps]
            if notebook:
                matches = [m for m in matches if m.lower().endswith(_NOTEBOOK_EXT)] or matches
            if len(matches) == 1 or (matches and k >= 2):
                return sorted(matches)[0]
        return None


def _key(kind: str, name: str) -> tuple[str, str]:
    return kind, str(name).strip().lower()


def build_graph(result: RepoResult, files: dict[str, FileResult]) -> None:
    """Resolve every workflow's references to other workflows, components and files; fill depends_on / used_by."""
    workflows = result.workflows
    finder = _Files(list(files))
    index: dict[tuple[str, str], Workflow] = {}
    for wf in workflows:
        k = wf.kind.lower()
        cls = ("databricks job" if k == "databricks job" else "dlt" if k.startswith("databricks pipeline") else
               "adf pipeline" if k.endswith(" pipeline") and k.split()[0] in ("adf", "synapse") else
               "adf linked service" if k.endswith("linked service") else
               "adf data flow" if k.endswith("data flow") else "adf credential" if k.endswith(" credential") else
               "adf trigger" if k.endswith(" trigger") else
               "github" if k.startswith("github") else "pipeline file")
        index.setdefault(_key(cls, wf.name), wf)
        index.setdefault(_key("path:" + cls, wf.path), wf)
        for rkind, target in wf.refs:
            if rkind == "bundle-key":
                index.setdefault(_key(cls, target), wf)
    datasets: dict[str, str] = {}
    for fr in files.values():
        for name, ls in fr.facts.get("adf_datasets", {}).items():
            datasets[name.lower()] = ls
    extra: dict[str, Workflow] = {}  # notebooks and scripts referenced by workflows (inventory components)

    def component_for(path: str, kind: str) -> Workflow:
        if path in extra:
            return extra[path]
        fr = files.get(path)
        category = (fr.facts.get("category") if fr else None) or "Other"
        if kind == "notebook" or (fr and fr.facts.get("kind") == "notebook"):
            wf = Workflow(kind=NOTEBOOK, name=posixpath.splitext(path)[0], path=path, line=1, category=category,
                          is_workflow=False)
        else:
            wf = Workflow(kind="Script" if kind == "script" else "File", name=path, path=path, line=1, category=category,
                          is_workflow=False)
        extra[path] = wf
        return wf

    edges: list[tuple[Workflow, Workflow]] = []
    for wf in workflows:
        for rkind, target in wf.refs:
            if rkind == "bundle-key":
                continue
            dest: Workflow | None = None
            text: str | None = None
            if rkind in ("notebook", "file", "script"):
                found = finder.find(target, notebook=rkind == "notebook")
                if found:
                    dest = component_for(found, rkind)
                else:
                    text = f"{rkind} {target} (not in this repository)"
            elif rkind == "job":
                dest = index.get(_key("databricks job", target))
                text = None if dest else f"Databricks job {target} (not in this repository)"
            elif rkind == "dlt":
                dest = index.get(_key("dlt", target))
                text = None if dest else f"DLT pipeline {target} (not in this repository)"
            elif rkind == "adf pipeline":
                dest = index.get(_key("adf pipeline", target))
            elif rkind == "adf linked service":
                dest = index.get(_key("adf linked service", target))
            elif rkind == "adf dataset":
                ls = datasets.get(str(target).lower())
                dest = index.get(_key("adf linked service", ls)) if ls else None
            elif rkind == "adf data flow":
                dest = index.get(_key("adf data flow", target))
            elif rkind == "adf credential":
                dest = index.get(_key("adf credential", target))
            elif rkind == "adf any":
                for cls in ("adf pipeline", "adf linked service", "adf data flow"):
                    dest = dest or index.get(_key(cls, target))
                ls = datasets.get(str(target).lower())
                dest = dest or (index.get(_key("adf linked service", ls)) if ls else None)
            elif rkind == "synapse notebook":
                text = f"Synapse notebook {target}"
            elif rkind == "template":
                if "@" in target:
                    path, _, alias = target.rpartition("@")
                    text = f"template {path} from repository resource '{alias}'"
                else:
                    found = finder.find(target, notebook=False)
                    dest = index.get(_key("path:pipeline file", found)) if found else None
                    if found and dest is None:
                        dest = component_for(found, "file")
                    text = None if dest else f"template {target} (not in this repository)"
            elif rkind == "github workflow":
                if target.startswith((".github/", "github/")):
                    found = finder.find(target if target.startswith(".") else "." + target, notebook=False)
                    dest = index.get(_key("path:github", found)) if found else None
                text = None if dest else f"reusable workflow {target}"
            elif rkind == "github workflow by name":
                dest = index.get(_key("github", target))
            elif rkind == "azure pipeline by name":
                text = None  # already described in depends_on
            if dest is not None and dest is not wf:
                edges.append((wf, dest))
            elif text and text not in wf.depends_on:
                wf.depends_on.append(text)
    for src, dst in edges:
        if dst.label not in src.depends_on:
            src.depends_on.append(dst.label)
        if src.label not in dst.used_by:
            dst.used_by.append(src.label)
    for wf in extra.values():
        if wf not in workflows:
            workflows.append(wf)
    # Notebooks with change points are components too, even when no job in this repository runs them.
    listed = {w.path for w in workflows if w.kind == NOTEBOOK}
    for f in result.findings:
        if f.component.startswith(f"{NOTEBOOK}: ") and f.path not in listed:
            workflows.append(Workflow(kind=NOTEBOOK, name=posixpath.splitext(f.path)[0], path=f.path, line=1,
                                      category=f.category, is_workflow=False))
            listed.add(f.path)
    _attach_to_findings(result)


def _attach_to_findings(result: RepoResult) -> None:
    by_label = {w.label: w for w in result.workflows}
    by_path: dict[str, list[Workflow]] = defaultdict(list)
    for w in result.workflows:
        if not w.is_workflow and w.kind in (NOTEBOOK, "Script", "File"):
            by_path[w.path].append(w)
    for f in result.findings:
        wf = by_label.get(f.component)
        if wf is not None:
            f.depends_on = _unique(f.depends_on + [d for d in wf.depends_on if not d.startswith("task '")])
            f.used_by = _unique(f.used_by + wf.used_by)
        for comp in by_path.get(f.path, []):
            f.used_by = _unique(f.used_by + comp.used_by)


def unique_components(result: RepoResult) -> None:
    """Two workflows with the same label in one repository (e.g. two factories) get the file path added."""
    seen: dict[str, list[Workflow]] = defaultdict(list)
    for w in result.workflows:
        seen[w.label].append(w)
    for label, items in seen.items():
        paths = {w.path for w in items}
        if len(items) > 1 and len(paths) > 1:
            for w in items:
                old = w.label
                w.name = f"{w.name} ({w.path})"
                for f in result.findings:
                    if f.component == old and f.path == w.path:
                        f.component = w.label
        elif len(items) > 1:  # the same workflow found twice in one file: keep one
            for w in items[1:]:
                result.workflows.remove(w)


def cross_file_statuses(result: RepoResult, files: dict[str, FileResult]) -> None:
    findings = result.findings
    # DefaultAzureCredential (or Active Directory Default) next to AZURE_CLIENT_SECRET: the secret wins.
    env_secret = [f for f in findings if f.status != MIGRATED and "AZURE_CLIENT_SECRET" in f.code]
    if env_secret:
        where = f"{env_secret[0].path} (line {env_secret[0].line})"
        for f in findings:
            if _primary(f) in ("APP-M02", "APP-M03") and f.status == MIGRATED and (
                    _primary(f) == "APP-M02" or "Default" in f.code):
                f.status = PARTIAL
                f.notes.append(f"AZURE_CLIENT_SECRET is set in {where}: DefaultAzureCredential signs in with that "
                               "service principal before it tries the managed identity. Remove the secret setting.")
    # A job / pipeline definition that still passes service principal settings to code that already uses a
    # managed identity.
    by_path: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_path[f.path].append(f)
    for wf in result.workflows:
        if not wf.is_workflow:
            continue
        own = [f for f in findings if f.component == wf.label and f.status == NEEDS and RULES[_primary(f)].dual_path]
        if not own:
            continue
        code_paths = [w.path for w in result.workflows if w.label in wf.depends_on and w.kind in (NOTEBOOK, "Script", "File")]
        migrated_code = [p for p in code_paths if by_path.get(p) and
                         all(f.status == MIGRATED for f in by_path[p])]
        if migrated_code:
            for f in own:
                f.status = PARTIAL
                f.notes.append(f"The code it runs ({', '.join(migrated_code[:3])}) already uses a managed identity: "
                               f"remove the service principal settings from the {wf.kind.lower()} definition.")
    # ADF linked services that use a credential: a service principal credential is not a managed identity.
    credentials: dict[str, str] = {}
    for fr in files.values():
        credentials.update({k.lower(): v for k, v in fr.facts.get("adf_credentials", {}).items()})
    for f in findings:
        if f.sp_label.startswith("ADF credential: ") and _primary(f) in ("ADF-M01", "ADF-M03"):
            name = f.sp_label.split(": ", 1)[1]
            ctype = credentials.get(name.lower(), "")
            if "serviceprincipal" in ctype.lower():
                f.rule_id = "ADF-009"
                f.status = NEEDS
                f.auth = f"Service principal (ADF credential '{name}')"
                f.recommendation = RULES["ADF-009"].recommendation
                f.credential = "secret"


_PARAM_SC = re.compile(r"^\$\{\{\s*parameters\.([\w.-]+)\s*\}\}$")


def resolve_template_parameters(result: RepoResult, files: dict[str, FileResult]) -> None:
    """A template's service connection given as ${{ parameters.x }}: use the value each calling pipeline passes."""
    passed: dict[str, list[dict]] = defaultdict(list)
    for fr in files.values():
        for item in fr.facts.get("template_params", []):
            passed[item["template"].lower()].append(item)
    if not passed:
        return
    added: list[Finding] = []
    for f in list(result.findings):
        if _primary(f) != "CICD-001" or not f.service_connection:
            continue
        m = _PARAM_SC.match(f.service_connection.strip())
        if not m:
            continue
        values: dict[str, list[str]] = {}
        for call in passed.get(f.path.lower(), []):
            value = call["values"].get(m.group(1))
            if value:
                values.setdefault(value, []).append(f"{call['caller']} (line {call['line']})")
        if not values:
            continue
        result.findings.remove(f)
        written = f.service_connection
        for value, callers in values.items():
            g = copy.deepcopy(f)
            g.service_connection = value
            g.auth = f"Azure service connection '{value}' (authentication not verified)"
            g.sp_label = f"Service connection: {value}"
            g.notes = [n for n in g.notes if "connection name comes from" not in n]
            g.notes.append(f"The template's parameter '{m.group(1)}' is set to '{value}' by {', '.join(callers[:5])}.")
            if "$(" in value or "${{" in value:
                g.notes.append(f"The connection name comes from {value}: check which service connection it resolves to.")
            g.depends_on = [d.replace(written, value) for d in g.depends_on]
            added.append(g)
        for w in result.workflows:
            if w.path == f.path:
                label = f"service connection '{written}'"
                if label in w.depends_on:
                    i = w.depends_on.index(label)
                    w.depends_on[i:i + 1] = [f"service connection '{v}'" for v in values]
    result.findings.extend(added)


def merge_service_connections(result: RepoResult) -> None:
    """One change point per service connection per repository, whatever the number of pipelines using it."""
    groups: dict[str, list[Finding]] = defaultdict(list)
    for f in result.findings:
        if _primary(f) == "CICD-001" and f.service_connection:
            groups[f.service_connection.strip().lower()].append(f)
    for items in groups.values():
        items.sort(key=lambda f: (f.path, f.line))
        primary = items[0]
        others = []
        for f in items[1:]:
            others.append(f"{f.path} (line {f.line})")
            primary.used_by = _unique(primary.used_by + [f.component])
            primary.notes = _unique(primary.notes + [n for n in f.notes if "addSpnToEnvironment" in n])
            result.findings.remove(f)
        primary.used_by = _unique([primary.component] + primary.used_by)
        if others:
            primary.notes.append(f"Also used in {len(others)} other place(s): {', '.join(others[:10])}"
                                 f"{' …' if len(others) > 10 else ''}.")


def apply_service_connections(result: RepoResult) -> None:
    """Set the status of service connection change points from what Azure DevOps says about each connection."""
    lookup = {k.lower(): v for k, v in (result.service_connections or {}).items()}
    for f in result.findings:
        if _primary(f) != "CICD-001" or not f.service_connection:
            continue
        sc = lookup.get(f.service_connection.strip().lower())
        name = f.service_connection
        if sc is None:
            if lookup.get("__checked__") and "$(" not in name and "${{" not in name:
                f.notes.append(f"No service connection named '{name}' was found in project "
                               f"{result.target.project or '?'} (it may live in another project or come from a variable).")
            continue
        kind = sc.get("kind")
        f.client_ids = _unique(f.client_ids + ([sc["client_id"].lower()] if sc.get("client_id") else []))
        f.tenant_ids = _unique(f.tenant_ids + ([sc["tenant_id"].lower()] if sc.get("tenant_id") else []))
        f.sp_label = f"Service connection: {sc.get('name') or name}"
        if kind in ("secret", "certificate"):
            f.status = NEEDS
            f.credential = kind
            f.auth = (f"Azure service connection '{sc.get('name') or name}': service principal + "
                      f"{'client secret' if kind == 'secret' else 'certificate'}")
            f.recommendation = " ".join(SC_REC_SECRET.split())
        elif kind in ("wif", "msi"):
            f.status = MIGRATED
            f.credential = "federated" if kind == "wif" else "managed-identity"
            f.auth = (f"Azure service connection '{sc.get('name') or name}': "
                      f"{'workload identity federation' if kind == 'wif' else 'managed identity'}")
            f.recommendation = SC_REC_MIGRATED
        else:
            f.auth = f"Azure service connection '{sc.get('name') or name}' ({sc.get('label') or sc.get('scheme') or 'other'})"


def cross_check_identities(repos: list[RepoResult]) -> None:
    """A client ID used as a managed identity somewhere (ManagedIdentityCredential(client_id=...)) is not a service
    principal: findings that only name it (run_as, settings, role assignments) are marked Migrated."""
    seen: dict[str, set[str]] = defaultdict(set)
    where: dict[str, str] = {}
    naming_only = {"DBX-004", "DBX-009", "CFG-002", "IAC-004", "IAC-003"}
    for repo in repos:
        for f in repo.findings:
            if _primary(f) in naming_only:
                continue
            for cid in f.client_ids:
                seen[cid].add(f.credential or "unknown")
                where.setdefault(cid, f"{repo.name}: {f.path} (line {f.line})")
    for repo in repos:
        for f in repo.findings:
            if _primary(f) not in naming_only or not f.client_ids:
                continue
            kinds = set().union(*(seen.get(c, set()) for c in f.client_ids))
            if kinds and kinds <= {"managed-identity"}:
                f.status = MIGRATED
                f.notes.append(f"This ID is used as a managed identity in {where[f.client_ids[0]]}.")
            elif kinds & {"secret", "certificate"}:
                f.notes.append(f"This service principal signs in with a secret or certificate in {where[f.client_ids[0]]}.")


def finalize_repo(result: RepoResult, files: dict[str, FileResult]) -> None:
    resolve_template_parameters(result, files)
    merge_service_connections(result)
    apply_service_connections(result)
    build_graph(result, files)
    unique_components(result)
    cross_file_statuses(result, files)
    _attach_to_findings(result)
    repo, branch = result.target.display, result.target.branch
    for item in (*result.findings, *result.workflows):  # components added while resolving have none yet
        item.repo, item.branch = item.repo or repo, item.branch or branch
    result.findings.sort(key=lambda f: (f.category, f.path, f.line))
    result.workflows.sort(key=lambda w: (w.category, not w.is_workflow, w.kind, w.name.lower()))


# ---------------------------------------------------------------------------------------- service principal inventory

_CRED_TEXT = {"secret": "client secret", "certificate": "certificate", "federated": "workload identity federation",
              "managed-identity": "managed identity", "token": "access token", "unknown": "not visible in the code"}


def service_principals(repos: list[RepoResult]) -> list[dict]:
    rows: dict[str, dict] = {}
    for repo in repos:
        for f in repo.findings:
            if f.credential == "managed-identity":
                continue
            keys = f.client_ids or ([f.sp_label] if f.sp_label else [])
            if not keys:
                id_refs = [r for r in f.secret_refs if re.search(r"(?i)client[-_ ]?id|app[-_ ]?id", r)]
                keys = id_refs[:1] or ["(identity not named in the code)"]
            for key in keys:
                row = rows.setdefault(key, {"identity": key, "tenants": [], "auth": [], "status": set(), "repos": [],
                                            "uses": [], "change_points": 0, "rules": [], "notes": []})
                row["tenants"] = _unique(row["tenants"] + f.tenant_ids)
                row["auth"] = _unique(row["auth"] + [_CRED_TEXT.get(f.credential or "unknown", f.credential)])
                row["status"].add(f.status)
                row["repos"] = _unique(row["repos"] + [f"{repo.name} ({repo.target.branch})"])
                row["uses"].append(f"{repo.name}: {f.path}:{f.lines} ({_primary(f)})")
                row["change_points"] += 1
                row["rules"] = _unique(row["rules"] + [r.strip() for r in f.rule_id.split(",")])
                if f.sp_label and f.sp_label != key:
                    row["notes"] = _unique(row["notes"] + [f.sp_label])
    out = []
    for row in rows.values():
        statuses = row.pop("status")
        row["status"] = NEEDS if NEEDS in statuses else PARTIAL if PARTIAL in statuses else MIGRATED
        out.append(row)
    out.sort(key=lambda r: (r["identity"].startswith("("), r["status"] != NEEDS, -r["change_points"], r["identity"]))
    return out
