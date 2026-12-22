"""Azure Data Factory and Synapse: linked services, pipelines, datasets, triggers, data flows and credentials,
from the factory's Git JSON or from ARM templates (ARMTemplateForFactory.json on the adf_publish branch)."""

from __future__ import annotations

import posixpath
import re

from mi_scan.jsonpos import JDict, JList, dicts
from mi_scan.model import ADF, MIGRATED, NEEDS, PARTIAL, Workflow
from mi_scan.rules.base import (CERTIFICATE, FEDERATED, FileContext, FileResult, GUID_RE, MANAGED, Region, SECRET, TOKEN,
                                describe_ref, is_placeholder_guid, make, rule)

_SP_REC = """Switch the linked service to managed identity authentication (system-assigned, or a user-assigned
identity through an ADF credential), give the factory's identity the access the service principal has, then remove
the service principal properties and its secret."""

rule("ADF-001", ADF, "Linked service authenticates with a service principal key",
     "Service principal + key (stored in the factory)", NEEDS, "Medium", _SP_REC, detector="adf", credential=SECRET, dual_path=False)
rule("ADF-002", ADF, "Linked service authenticates with a service principal key from Key Vault",
     "Service principal + key (Key Vault secret)", NEEDS, "Medium", _SP_REC, detector="adf", credential=SECRET, dual_path=False)
rule("ADF-003", ADF, "Linked service authenticates with a service principal certificate",
     "Service principal + certificate", NEEDS, "Medium", _SP_REC, detector="adf", credential=CERTIFICATE, dual_path=False)
rule("ADF-004", ADF, "Databricks linked service uses an access token",
     "Databricks access token (personal access token)", NEEDS, "Small",
     """Switch the Azure Databricks linked service to managed identity authentication (authentication: MSI with
     workspaceResourceId, or a user-assigned identity through an ADF credential), give the factory's identity the
     Contributor role on the workspace, then delete the token from Key Vault and revoke it.""",
     detector="adf", credential=TOKEN, dual_path=False)
rule("ADF-005", ADF, "Pipeline activity calls an API with a service principal",
     "Service principal + key (Web / WebHook activity)", NEEDS, "Small",
     """Set the activity's authentication to System-assigned (or User-assigned) Managed Identity with the same
     resource, give the factory's identity the API's role, then remove the service principal key.""",
     detector="adf", credential=SECRET, dual_path=False)
rule("ADF-006", ADF, "Linked service connector without managed identity support uses a service principal",
     "Service principal (connector without managed identity support)", NEEDS, "Large",
     """This connector cannot use a managed identity. Keep the service principal but use a certificate kept in Key
     Vault instead of a key, record an exception for it, and re-check the connector documentation for managed
     identity support.""",
     detector="adf", credential=SECRET, dual_path=False)
rule("ADF-007", ADF, "Deployment parameter carries a linked service's service principal",
     "Service principal ID / key (ARM template parameter)", NEEDS, "Small",
     """Remove these parameters from the factory's ARM parameter files and from the release pipeline's override
     parameters once the linked service uses the managed identity.""",
     detector="adf", credential=SECRET, dual_path=False)
rule("ADF-008", ADF, "Linked service uses a managed identity but still has service principal properties",
     "Managed identity + leftover service principal properties", PARTIAL, "Small",
     """Remove the leftover service principal properties (and the secret they point to) from the linked service:
     it already authenticates with the managed identity.""",
     detector="adf", credential=SECRET, dual_path=False)
rule("ADF-009", ADF, "ADF credential holds a service principal",
     "Service principal + key (ADF credential)", NEEDS, "Medium",
     """Replace the service principal credential with a managed identity credential (user-assigned identity) and
     point the linked services at it; then remove the service principal key.""",
     detector="adf", credential=SECRET, dual_path=False)
rule("ADF-M01", ADF, "Linked service uses a managed identity", "Managed identity (linked service)", MIGRATED, "None",
     "Already uses the factory's managed identity (or a user-assigned identity through an ADF credential).",
     detector="adf", credential=MANAGED, evidence=True)
rule("ADF-M02", ADF, "Pipeline activity uses a managed identity", "Managed identity (Web / WebHook activity)", MIGRATED,
     "None", "Already calls the API with the factory's managed identity.", detector="adf", credential=MANAGED, evidence=True)
rule("ADF-M03", ADF, "Databricks linked service uses a managed identity", "Managed identity (Databricks linked service)",
     MIGRATED, "None", "Already connects to Databricks with the factory's managed identity.", detector="adf",
     credential=MANAGED, evidence=True)

NO_MI_TYPES = {"office365", "sharepointonlinelist"}
MI_VALUES = re.compile(r"managed\s*identity|managedserviceidentity|^msi$|systemassigned|userassigned", re.I)
SP_VALUES = re.compile(r"serviceprincipal|aadserviceprincipal", re.I)
_SP_KEYS = ("servicePrincipalId", "servicePrincipalKey", "servicePrincipalCredential", "servicePrincipalCredentialType",
            "servicePrincipalEmbeddedCert", "servicePrincipalEmbeddedCertPassword")

ROLE_HINTS = {
    "azureblobfs": "'Storage Blob Data Reader' or 'Storage Blob Data Contributor' on the storage account",
    "azureblobstorage": "'Storage Blob Data Reader' or 'Storage Blob Data Contributor' on the storage account",
    "azurefilestorage": "'Storage File Data Privileged Contributor' on the storage account",
    "azuretablestorage": "'Storage Table Data Contributor' on the storage account",
    "azuresqldatabase": "a contained database user (CREATE USER [<factory name>] FROM EXTERNAL PROVIDER) with db_datareader / db_datawriter",
    "azuresqldw": "a contained database user (CREATE USER [<factory name>] FROM EXTERNAL PROVIDER) with the roles the service principal has",
    "azuresqlmi": "a database user (CREATE USER [<factory name>] FROM EXTERNAL PROVIDER) with the roles the service principal has",
    "azuresynapseanalytics": "a database user (CREATE USER [<factory name>] FROM EXTERNAL PROVIDER) with the roles the service principal has",
    "azurekeyvault": "'Key Vault Secrets User' on the vault",
    "azuredatabricks": "'Contributor' on the Databricks workspace",
    "azuredatabricksdeltalake": "'Contributor' on the Databricks workspace",
    "cosmosdb": "'Cosmos DB Built-in Data Reader / Contributor' (data-plane role) on the account",
    "cosmosdbsqlapi": "'Cosmos DB Built-in Data Reader / Contributor' (data-plane role) on the account",
    "azuredataexplorer": "the 'viewer' / 'ingestor' database role in Azure Data Explorer",
    "azuresearch": "'Search Index Data Contributor' on the search service",
    "azurepostgresql": "a Microsoft Entra database user for the factory's identity",
    "azuremysql": "a Microsoft Entra database user for the factory's identity",
    "commondataserviceforapps": "an application user for the identity in Dataverse",
    "dynamics": "an application user for the identity in Dataverse",
    "dynamicscrm": "an application user for the identity in Dataverse",
    "restservice": "the API's app role (or Azure role) for the factory's identity",
    "azurefunction": "access to the function app (its Microsoft Entra authentication must accept the factory's identity)",
}

PIPELINE, TRIGGER, LINKED, DATAFLOW, CREDENTIAL, DATASET = "pipeline", "trigger", "linkedservice", "dataflow", "credential", "dataset"
_TYPE_KIND = {"pipelines": PIPELINE, "triggers": TRIGGER, "linkedservices": LINKED, "dataflows": DATAFLOW,
              "credentials": CREDENTIAL, "datasets": DATASET}
_FOLDER_KIND = {"pipeline": PIPELINE, "trigger": TRIGGER, "linkedservice": LINKED, "dataflow": DATAFLOW,
                "credential": CREDENTIAL, "dataset": DATASET}


def labels(synapse: bool) -> dict[str, str]:
    p = "Synapse" if synapse else "ADF"
    return {PIPELINE: f"{p} pipeline", TRIGGER: f"{p} trigger", LINKED: f"{p} linked service",
            DATAFLOW: f"{p} data flow", CREDENTIAL: f"{p} credential", DATASET: f"{p} dataset"}


def _arm_name(value: str) -> str:
    """[concat(parameters('factoryName'), '/ls_adls')] -> ls_adls; factory/ls_adls -> ls_adls."""
    m = re.search(r"'/([^']+)'\s*\)\s*\]\s*$", value or "")
    if m:
        return m.group(1)
    return (value or "").rstrip("]").split("/")[-1].strip("')\" ")


def entities(doc, ctx: FileContext) -> list[tuple[str, str, JDict, JDict, bool]]:
    """(kind, name, properties, node, synapse) for every ADF / Synapse entity in the document."""
    out = []
    if not isinstance(doc, JDict):
        return out
    schema = str(doc.get("$schema", "")).lower()
    if "deploymenttemplate" in schema and isinstance(doc.get("resources"), JList):
        stack = list(doc["resources"])
        while stack:
            res = stack.pop(0)
            if not isinstance(res, JDict):
                continue
            rtype = str(res.get("type", "")).lower()
            if rtype.startswith(("microsoft.datafactory/factories/", "microsoft.synapse/workspaces/")):
                kind = _TYPE_KIND.get(rtype.rsplit("/", 1)[-1])
                props = res.get("properties")
                if kind and isinstance(props, JDict):
                    out.append((kind, _arm_name(str(res.get("name", ""))), props, res, "synapse" in rtype))
            if isinstance(res.get("resources"), JList):
                stack.extend(res["resources"])
        return out
    props = doc.get("properties")
    if not isinstance(props, JDict):
        return out
    rtype = str(doc.get("type", "")).lower()
    kind = None
    if rtype.startswith(("microsoft.datafactory/", "microsoft.synapse/")):
        kind = _TYPE_KIND.get(rtype.rsplit("/", 1)[-1])
    if kind is None:
        folders = [s.lower() for s in ctx.path.split("/")[:-1]]
        for folder in reversed(folders):
            if folder in _FOLDER_KIND:
                kind = _FOLDER_KIND[folder]
                break
    if kind is None:
        if isinstance(props.get("activities"), JList):
            kind = PIPELINE
        elif isinstance(props.get("pipelines"), JList) or isinstance(props.get("pipeline"), JDict) and "type" in props:
            kind = TRIGGER
        elif isinstance(props.get("linkedServiceName"), JDict) and "type" in props:
            kind = DATASET
        elif isinstance(props.get("typeProperties"), JDict) and isinstance(props.get("type"), str) and (
                "connectVia" in props or any(k in props["typeProperties"] for k in (*_SP_KEYS, "connectionString", "url", "baseUrl", "domain"))):
            kind = LINKED
    if kind is None:
        return out
    name = str(doc.get("name") or posixpath.splitext(posixpath.basename(ctx.path))[0])
    out.append((kind, name, props, doc, "synapse" in rtype))
    return out


def _ref_name(value) -> str | None:
    if isinstance(value, JDict):
        name = value.get("referenceName")
        return str(name) if name else None
    return None


def _activities(acts, depth: int = 0):
    if not isinstance(acts, JList) or depth > 20:
        return
    for a in acts:
        if not isinstance(a, JDict):
            continue
        yield a
        tp = a.get("typeProperties") if isinstance(a.get("typeProperties"), JDict) else JDict()
        for key in ("activities", "ifTrueActivities", "ifFalseActivities", "defaultActivities"):
            yield from _activities(tp.get(key), depth + 1)
        cases = tp.get("cases")
        if isinstance(cases, JList):
            for case in cases:
                if isinstance(case, JDict):
                    yield from _activities(case.get("activities"), depth + 1)


def _find_keys(node: JDict, wanted: tuple[str, ...], depth: int = 0) -> dict[str, tuple[object, int]]:
    """Case-insensitive search for keys in an object and its nested objects (not lists)."""
    found: dict[str, tuple[object, int]] = {}
    if not isinstance(node, JDict) or depth > 3:
        return found
    low = {w.lower(): w for w in wanted}
    for k, v in node.items():
        if isinstance(k, str) and k.lower() in low and low[k.lower()] not in found:
            found[low[k.lower()]] = (v, node.line_of(k))
        if isinstance(v, JDict):
            for kk, vv in _find_keys(v, wanted, depth + 1).items():
                found.setdefault(kk, vv)
    return found


def _secret_store(value) -> tuple[str, str] | None:
    if isinstance(value, JDict) and str(value.get("type", "")).lower() == "azurekeyvaultsecret":
        store = _ref_name(value.get("store")) or "?"
        secret = value.get("secretName")
        if isinstance(secret, JDict):  # an expression
            secret = secret.get("value")
        return store, str(secret or "?")
    return None


def analyze_linked_service(ctx: FileContext, result: FileResult, name: str, props: JDict, node: JDict, label: str) -> None:
    ls_type = str(props.get("type", ""))
    tp = props.get("typeProperties") if isinstance(props.get("typeProperties"), JDict) else JDict()
    keys = _find_keys(tp, (*_SP_KEYS, "tenant", "authenticationType", "authentication", "credential", "accessToken",
                           "workspaceResourceId", "clientId", "clientSecret", "tokenEndpoint", "aadResourceId"))
    auth_type = str((keys.get("authenticationType") or ("", 0))[0] or "")
    auth = str((keys.get("authentication") or ("", 0))[0] or "") if not isinstance((keys.get("authentication") or ("", 0))[0], JDict) else ""
    sp_present = [k for k in _SP_KEYS if k in keys]
    oauth_sp = "clientSecret" in keys and "login.microsoftonline" in str(keys.get("tokenEndpoint", ("", 0))[0]).lower()
    sp = bool(sp_present) or bool(SP_VALUES.search(auth_type)) or oauth_sp
    mi = bool(MI_VALUES.search(auth_type)) or auth.upper() == "MSI" or "credential" in keys
    token = "accessToken" in keys
    cert = "servicePrincipalEmbeddedCert" in keys or "cert" in str((keys.get("servicePrincipalCredentialType") or ("", 0))[0]).lower()
    lines = [line for _, line in keys.values()] or [node.line]
    relevant = [keys[k][1] for k in (*sp_present, "tenant", "authenticationType", "authentication", "credential",
                                     "accessToken", "clientSecret") if k in keys] or lines
    first, last = min(relevant), max(relevant)
    client = keys.get("servicePrincipalId") or keys.get("clientId")
    client_ids, sp_label = [], ""
    if client is not None:
        raw = client[0].get("value") if isinstance(client[0], JDict) else client[0]
        raw = str(raw or "")
        client_ids = [g.lower() for g in GUID_RE.findall(raw) if not is_placeholder_guid(g)]
        if not client_ids and raw:
            sp_label = describe_ref(raw)
    tenant = keys.get("tenant")
    tenant_ids = [g.lower() for g in GUID_RE.findall(str(tenant[0] if tenant else "")) if not is_placeholder_guid(g)]
    secret_refs, follow = [], []
    for key in ("servicePrincipalKey", "servicePrincipalCredential", "clientSecret", "accessToken"):
        if key in keys:
            store = _secret_store(keys[key][0])
            if store:
                secret_refs.append(f"Key Vault secret '{store[1]}' (linked service '{store[0]}')")
                follow.append(f"Delete secret '{store[1]}' from the Key Vault behind linked service '{store[0]}' "
                              "once no linked service uses it, and remove the client secret from the app registration.")
            elif isinstance(keys[key][0], JDict) and str(keys[key][0].get("type", "")).lower() == "securestring":
                secret_refs.append(f"{key} stored in the factory (secure string)")
    hint = ROLE_HINTS.get(ls_type.lower())
    if hint:
        follow.insert(0, f"Give the factory's managed identity {hint}.")
    else:
        follow.insert(0, "Give the factory's managed identity the access the service principal has on the target.")
    common = dict(component=label, client_ids=client_ids, tenant_ids=tenant_ids, sp_label=sp_label,
                  secret_refs=secret_refs)
    type_note = f" ({ls_type})" if ls_type else ""
    if sp and mi:
        result.findings.append(make(ctx, "ADF-008", first, last, follow_ups=follow[1:], **common,
                                    auth=f"Managed identity + leftover service principal properties{type_note}"))
    elif sp:
        if ls_type.lower() in NO_MI_TYPES:
            rule_id = "ADF-006"
        elif cert:
            rule_id = "ADF-003"
        elif any("Key Vault" in r for r in secret_refs):
            rule_id = "ADF-002"
        else:
            rule_id = "ADF-001"
        auth_text = {"ADF-001": "Service principal + key", "ADF-002": "Service principal + key (Key Vault secret)",
                     "ADF-003": "Service principal + certificate", "ADF-006": "Service principal"}[rule_id]
        result.findings.append(make(ctx, rule_id, first, last, follow_ups=follow if rule_id != "ADF-006" else follow[1:],
                                    auth=auth_text + type_note, **common))
    elif token and ls_type.lower().startswith("azuredatabricks"):
        token_refs = secret_refs or ["accessToken"]
        result.findings.append(make(ctx, "ADF-004", first, last, component=label, secret_refs=token_refs,
                                    follow_ups=[f for f in follow if "Delete" in f] or
                                    ["Revoke the Databricks token once the linked service uses the managed identity."]))
    elif mi:
        rule_id = "ADF-M03" if ls_type.lower().startswith("azuredatabricks") else "ADF-M01"
        cred = keys.get("credential")
        cred_name = _ref_name(cred[0]) if cred else None
        f = make(ctx, rule_id, first, last, component=label, client_ids=client_ids,
                 auth=("Managed identity" + (f" (ADF credential '{cred_name}')" if cred_name else "") + type_note))
        if cred_name:
            f.sp_label = f"ADF credential: {cred_name}"
            result.facts.setdefault("adf_credential_refs", []).append(cred_name)
        result.findings.append(f)


def _activity_auth(ctx: FileContext, result: FileResult, act: JDict, label: str) -> None:
    tp = act.get("typeProperties")
    if not isinstance(tp, JDict):
        return
    auth = tp.get("authentication")
    if not isinstance(auth, JDict):
        return
    atype = str(auth.get("type", ""))
    line = tp.line_of("authentication")
    end = auth.end_line or line
    name = act.get("name", "")
    if SP_VALUES.search(atype):
        user = auth.get("username") or auth.get("servicePrincipalId")
        ids = [g.lower() for g in GUID_RE.findall(str(user or "")) if not is_placeholder_guid(g)]
        refs = []
        for key in ("password", "servicePrincipalKey", "pfx"):
            store = _secret_store(auth.get(key))
            if store:
                refs.append(f"Key Vault secret '{store[1]}' (linked service '{store[0]}')")
        result.findings.append(make(ctx, "ADF-005", line, end, component=label, client_ids=ids, secret_refs=refs,
                                    auth=f"Service principal + key (activity '{name}')",
                                    sp_label="" if ids else describe_ref(str(user or ""))))
    elif MI_VALUES.search(atype):
        result.findings.append(make(ctx, "ADF-M02", line, end, component=label, auth=f"Managed identity (activity '{name}')"))


def detect(doc, ctx: FileContext, result: FileResult) -> bool:
    found = entities(doc, ctx)
    if not found:
        return _detect_parameters(doc, ctx, result)
    ctx.category = ADF
    datasets = result.facts.setdefault("adf_datasets", {})
    credentials = result.facts.setdefault("adf_credentials", {})
    for kind, name, props, node, synapse in found:
        names = labels(synapse)
        label = f"{names[kind]}: {name}"
        if kind == DATASET:
            ls = _ref_name(props.get("linkedServiceName"))
            if ls:
                datasets[name] = ls
            continue
        wf = Workflow(kind=names[kind], name=name, path=ctx.path, line=node.line, end_line=node.end_line, category=ADF,
                      is_workflow=kind in (PIPELINE, TRIGGER))
        ctx.regions.append(Region(node.line, node.end_line, ADF, label, claimed=kind in (LINKED, CREDENTIAL)))
        if kind == LINKED:
            analyze_linked_service(ctx, result, name, props, node, label)
            kv = None
            for sub in dicts(props):
                store = _secret_store(sub)
                if store:
                    kv = store[0]
                    if ("adf linked service", kv) not in wf.refs:
                        wf.refs.append(("adf linked service", kv))
            cred = _find_keys(props, ("credential",)).get("credential")
            if cred and _ref_name(cred[0]):
                wf.refs.append(("adf credential", _ref_name(cred[0])))
        elif kind == CREDENTIAL:
            ctype = str(props.get("type", ""))
            credentials[name] = ctype
            if SP_VALUES.search(ctype):
                tp = props.get("typeProperties") if isinstance(props.get("typeProperties"), JDict) else JDict()
                keys = _find_keys(tp, ("servicePrincipalId", "servicePrincipalKey", "tenant"))
                lines = [line for _, line in keys.values()] or [node.line]
                sid = str((keys.get("servicePrincipalId") or ("", 0))[0])
                ids = [g.lower() for g in GUID_RE.findall(sid) if not is_placeholder_guid(g)]
                result.findings.append(make(ctx, "ADF-009", min(lines), max(lines), component=label, client_ids=ids))
        elif kind == PIPELINE:
            for act in _activities(props.get("activities")):
                atype = str(act.get("type", ""))
                tp = act.get("typeProperties") if isinstance(act.get("typeProperties"), JDict) else JDict()
                if atype == "ExecutePipeline":
                    child = _ref_name(tp.get("pipeline"))
                    if child:
                        wf.refs.append(("adf pipeline", child))
                ls = _ref_name(act.get("linkedServiceName"))
                if ls:
                    wf.refs.append(("adf linked service", ls))
                for io in ("inputs", "outputs"):
                    for ref in act.get(io) or []:
                        ds = _ref_name(ref)
                        if ds:
                            wf.refs.append(("adf dataset", ds))
                ds = _ref_name(tp.get("dataset"))
                if ds:
                    wf.refs.append(("adf dataset", ds))
                if atype == "DatabricksNotebook" and tp.get("notebookPath"):
                    path = tp["notebookPath"]
                    wf.refs.append(("notebook", path.get("value", "") if isinstance(path, JDict) else str(path)))
                if atype == "DatabricksSparkPython" and tp.get("pythonFile"):
                    wf.refs.append(("file", str(tp["pythonFile"])))
                flow = _ref_name(tp.get("dataflow") or tp.get("dataFlow"))
                if flow:
                    wf.refs.append(("adf data flow", flow))
                nb = _ref_name(tp.get("notebook"))
                if nb:
                    wf.refs.append(("synapse notebook", nb))
                _activity_auth(ctx, result, act, label)
            wf.refs = list(dict.fromkeys(wf.refs))
        elif kind == TRIGGER:
            pipes = props.get("pipelines") if isinstance(props.get("pipelines"), JList) else []
            single = props.get("pipeline")
            for p in list(pipes) + ([single] if isinstance(single, JDict) else []):
                if isinstance(p, JDict):
                    ref = _ref_name(p.get("pipelineReference"))
                    if ref:
                        wf.refs.append(("adf pipeline", ref))
            state = props.get("runtimeState")
            if state:
                wf.depends_on.append(f"trigger state: {state}")
        elif kind == DATAFLOW:
            tp = props.get("typeProperties") if isinstance(props.get("typeProperties"), JDict) else JDict()
            for side in ("sources", "sinks"):
                for s in tp.get(side) or []:
                    if isinstance(s, JDict):
                        ds = _ref_name(s.get("dataset"))
                        if ds:
                            wf.refs.append(("adf dataset", ds))
                        ls = _ref_name(s.get("linkedService"))
                        if ls:
                            wf.refs.append(("adf linked service", ls))
        result.workflows.append(wf)
    return True


_PARAM_SP = re.compile(r"servicePrincipal(?:Key|Id|Credential|EmbeddedCert)|_tenant$", re.I)


def _detect_parameters(doc, ctx: FileContext, result: FileResult) -> bool:
    """ARM parameter files of a factory (ARMTemplateParametersForFactory.json and environment copies)."""
    if not isinstance(doc, JDict):
        return False
    schema = str(doc.get("$schema", "")).lower()
    params = doc.get("parameters")
    if "deploymentparameters" not in schema or not isinstance(params, JDict):
        return False
    hits = [(name, params.line_of(name), value) for name, value in params.items() if _PARAM_SP.search(name)]
    hits = [h for h in hits if "servicePrincipal" in h[0] or "factory" in ctx.path.lower()]
    if not hits:
        return False
    ctx.category = ADF
    ids, refs = [], []
    for name, line, value in hits:
        if isinstance(value, JDict):
            v = value.get("value")
            ids += [g.lower() for g in GUID_RE.findall(str(v or "")) if not is_placeholder_guid(g)]
            ref = value.get("reference")
            if isinstance(ref, JDict) and ref.get("secretName"):
                refs.append(f"Key Vault secret '{ref['secretName']}'")
    first, last = min(h[1] for h in hits), max(h[1] for h in hits)
    ctx.regions.append(Region(first, last, ADF, claimed=True))
    result.findings.append(make(ctx, "ADF-007", first, last, client_ids=ids, secret_refs=refs,
                                component=f"ARM parameters: {posixpath.basename(ctx.path)}",
                                auth=f"Service principal parameters ({', '.join(h[0] for h in hits[:4])}"
                                     f"{', …' if len(hits) > 4 else ''})"))
    return True
