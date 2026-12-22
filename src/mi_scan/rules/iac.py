"""Infrastructure as code: Terraform, Bicep and ARM templates."""

from __future__ import annotations

import re

from mi_scan.hcl import HBlock, bicep_resources, parse_hcl
from mi_scan.jsonpos import JDict, JList
from mi_scan.model import ADF, DATABRICKS, INFRA, MIGRATED, NEEDS, Workflow
from mi_scan.rules import adf as adf_rules
from mi_scan.rules import databricks as dbx_rules
from mi_scan.rules.base import (CERTIFICATE, FEDERATED, FileContext, FileResult, GUID_RE, MANAGED, Region, SECRET,
                                is_placeholder_guid, make, rule)
from mi_scan.rules.lines import SP_SECRET_NAME_RE

rule("IAC-001", INFRA, "Terraform provider or backend signs in with a service principal secret",
     "Service principal + client secret (Terraform provider)", NEEDS, "Medium",
     """Let the provider sign in without a secret: use_oidc = true (workload identity federation from the pipeline)
     or use_msi = true on a runner with a managed identity; then remove client_secret / client_certificate and the
     variable or pipeline secret that feeds it.""",
     detector="terraform", credential=SECRET)
rule("IAC-002", INFRA, "Creates a client secret or certificate for an app registration",
     "Creates a service principal secret (app registration password / certificate)", NEEDS, "Medium",
     """Replace the app registration with a user-assigned managed identity (azurerm_user_assigned_identity) for
     workloads on Azure, or with a federated identity credential for pipelines and external callers; then remove
     this password / certificate resource and the secret it stores.""",
     detector="terraform", credential=SECRET, dual_path=False)
rule("IAC-003", INFRA, "Creates a service principal (app registration)", "Service principal (app registration)",
     NEEDS, "Small",
     """Review this service principal: if only Azure workloads use it, replace it with a user-assigned managed identity;
     if it must stay (callers outside Azure), give it federated identity credentials instead of secrets.""",
     detector="terraform", dual_path=False)
rule("IAC-004", INFRA, "Role assignment to a service principal", "Role assignment to a service principal", NEEDS, "Small",
     """Grant this role to the managed identity that replaces the service principal (principal_id = the user-assigned
     identity's principal_id, or the resource's system-assigned identity), then remove this assignment.""",
     detector="terraform", dual_path=False)
rule("IAC-005", INFRA, "Key Vault secret stores a service principal secret", "Service principal secret (Key Vault secret)",
     NEEDS, "Small",
     """This writes a service principal secret to Key Vault. Remove it once nothing reads the secret, and delete the
     secret from the vault.""", detector="terraform", credential=SECRET, dual_path=False)
rule("IAC-006", INFRA, "AKS cluster uses a service principal", "Service principal + client secret (AKS cluster)",
     NEEDS, "Large",
     """Move the cluster to a managed identity (identity { type = "SystemAssigned" } / identity: { type:
     'SystemAssigned' } or a user-assigned identity) - an in-place update of the cluster - and give the identity the
     network and registry roles the service principal had.""",
     detector="terraform", credential=SECRET)
rule("IAC-007", INFRA, "Input variable / parameter for a service principal secret",
     "Service principal secret (variable / parameter)", NEEDS, "Small",
     """Remove this variable / parameter (and the pipeline secret or Key Vault reference that fills it) once the
     resource or provider that uses it signs in with a managed identity.""",
     detector="terraform", credential=SECRET, dual_path=False)
rule("IAC-M01", INFRA, "Terraform provider or backend signs in with OIDC or a managed identity",
     "Workload identity federation / managed identity (Terraform provider)", MIGRATED, "None",
     "Already signs in with workload identity federation (OIDC) or a managed identity.",
     detector="terraform", credential=FEDERATED, evidence=True)
rule("IAC-M02", INFRA, "Federated identity credential (no secret)", "Federated identity credential", MIGRATED, "None",
     "Already uses a federated identity credential (workload identity federation) instead of a secret.",
     detector="terraform", credential=FEDERATED)

_PROVIDERS = {"azurerm", "azuread", "databricks", "azapi", "msgraph"}
_SECRET_ATTRS = {"client_secret", "client_certificate", "client_certificate_path", "client_certificate_password",
                 "client_secret_file_path", "azure_client_secret", "client_certificate_file_path"}
_MI_ATTRS = {"use_msi", "use_oidc", "use_aks_workload_identity", "azure_use_msi", "oidc_token", "oidc_token_file_path",
             "oidc_request_token", "ado_pipeline_service_connection_id", "oidc_azure_service_connection_id"}
_APP_SECRETS = {"azuread_application_password", "azuread_service_principal_password", "azuread_application_certificate",
                "azuread_service_principal_certificate"}
_FEDERATED = {"azuread_application_federated_identity_credential", "azuread_application_flexible_federated_identity_credential",
              "azurerm_federated_identity_credential"}
_SP_REF = re.compile(r"\b(?:data\.)?azuread_service_principal\.([\w\-]+)\.(?:object_id|id)\b")
_MI_REF = re.compile(r"azurerm_user_assigned_identity\.|\.identity\[0\]\.principal_id|\.identity\.0\.principal_id|\bidentity\b.*principal_id")


def _ids(text: str) -> list[str]:
    return [g.lower() for g in GUID_RE.findall(text) if not is_placeholder_guid(g)]


def detect_terraform(ctx: FileContext, result: FileResult) -> None:
    blocks = parse_hcl(ctx.text)
    ctx.category = INFRA
    app_resources = []
    for block in blocks:
        if dbx_rules.detect_terraform(block, ctx, result):
            continue
        if block.type in ("provider",) and block.labels and block.labels[0] in _PROVIDERS:
            _auth_block(ctx, result, block, f"Terraform provider: {block.labels[0]}")
        elif block.type == "terraform":
            for backend in block.find("backend"):
                if backend.labels and backend.labels[0] == "azurerm":
                    _auth_block(ctx, result, backend, "Terraform backend: azurerm")
        elif block.type == "variable" and block.labels:
            name = block.labels[0]
            if SP_SECRET_NAME_RE.search(name) or name in {"client_secret", "arm_client_secret", "sp_secret"}:
                ctx.regions.append(Region(block.line, block.end_line, INFRA, f"Terraform variable: {name}", claimed=True))
                result.findings.append(make(ctx, "IAC-007", block.line, block.end_line,
                                            component=f"Terraform variable: {name}"))
        elif block.type == "resource" and len(block.labels) >= 2:
            rtype, rname = block.labels[0], block.labels[1]
            component = f"Terraform {rtype}: {rname}"
            if rtype.startswith("azurerm_data_factory_") or rtype == "azurerm_synapse_linked_service":
                _adf_resource(ctx, result, block, rtype, rname)
                continue
            ctx.regions.append(Region(block.line, block.end_line, INFRA, component))
            if rtype in _APP_SECRETS:
                result.findings.append(make(ctx, "IAC-002", block.line, block.end_line, component=component,
                                            sp_label=_app_label(block)))
                app_resources.append(("secret", block))
            elif rtype in _FEDERATED:
                result.findings.append(make(ctx, "IAC-M02", block.line, block.end_line, component=component,
                                            sp_label=_app_label(block)))
                app_resources.append(("federated", block))
            elif rtype in ("azuread_service_principal", "azuread_application", "azuread_application_registration"):
                app_resources.append(("app", block))
            elif rtype == "azurerm_role_assignment":
                principal = block.attr("principal_id")
                ptype = block.attr("principal_type")
                raw = principal.raw if principal else ""
                sp_ref = _SP_REF.search(raw)
                named_sp = re.search(r"(?i)\b(?:var|local)\.\w*(?:sp|spn|service_?principal)\w*", raw)
                if principal and not _MI_REF.search(raw) and (sp_ref or named_sp or (
                        ptype and (ptype.string() or "") == "ServicePrincipal" and _ids(raw))):
                    role = block.attr("role_definition_name")
                    scope = block.attr("scope")
                    detail = f"role '{role.string() or role.raw}'" if role else "a role"
                    result.findings.append(make(ctx, "IAC-004", block.line, block.end_line, component=component,
                                                client_ids=_ids(raw), sp_label=raw.strip()[:80] if not _ids(raw) else "",
                                                auth=f"Role assignment to a service principal ({detail}"
                                                     f"{' on ' + scope.raw.strip()[:60] if scope else ''})"))
            elif rtype == "azurerm_key_vault_secret":
                name = block.attr("name")
                value = block.attr("value")
                if (name and SP_SECRET_NAME_RE.search((name.string() or name.raw).replace("-", "_"))) or (
                        value and re.search(r"azuread_(?:application|service_principal)_password", value.raw)):
                    result.findings.append(make(ctx, "IAC-005", block.line, block.end_line, component=component))
            elif rtype == "azurerm_kubernetes_cluster":
                for sp in block.find("service_principal"):
                    result.findings.append(make(ctx, "IAC-006", sp.line, sp.end_line, component=component))
    secrets_for = {_app_label(b) for kind, b in app_resources if kind in ("secret", "federated")}
    for kind, block in app_resources:
        if kind == "app" and block.labels[1] not in " ".join(secrets_for):
            component = f"Terraform {block.labels[0]}: {block.labels[1]}"
            result.findings.append(make(ctx, "IAC-003", block.line, min(block.end_line, block.line + 6),
                                        component=component))


def _app_label(block: HBlock) -> str:
    for attr in ("application_id", "application_object_id", "service_principal_id", "application_object_id"):
        a = block.attr(attr)
        if a is not None:
            m = re.search(r"azuread_(?:application|service_principal)\.([\w\-]+)", a.raw)
            return m.group(1) if m else a.raw.strip()[:60]
    return ""


def _auth_block(ctx: FileContext, result: FileResult, block: HBlock, component: str) -> None:
    secret = [a for a in block.attrs.values() if a.name in _SECRET_ATTRS]
    mi = [a for a in block.attrs.values() if a.name in _MI_ATTRS and a.raw.strip().lower() not in ("false", '"false"')]
    auth_type = block.attr("auth_type")
    if auth_type is not None:
        value = (auth_type.string() or auth_type.raw).lower()
        if value in ("azure-msi", "github-oidc", "azure-devops-oidc", "env-oidc"):
            mi.append(auth_type)
        elif value in ("azure-client-secret", "oauth-m2m"):
            secret.append(auth_type)
    ctx.regions.append(Region(block.line, block.end_line, INFRA, component, claimed=True))
    ids = _ids(" ".join(a.raw for a in block.attrs.values() if "client_id" in a.name))
    tenants = _ids(" ".join(a.raw for a in block.attrs.values() if "tenant" in a.name))
    if secret:
        cert = any("certificate" in a.name for a in secret)
        client = block.attr("client_id") or block.attr("azure_client_id")
        related = secret + [a for a in block.attrs.values() if a.name in ("client_id", "azure_client_id", "tenant_id",
                                                                         "azure_tenant_id", "subscription_id")]
        result.findings.append(make(ctx, "IAC-001", min(a.line for a in related), max(a.end_line for a in related),
                                    component=component, client_ids=ids, tenant_ids=tenants,
                                    credential=CERTIFICATE if cert else SECRET,
                                    sp_label="" if ids or client is None else client.raw.strip()[:80],
                                    auth="Service principal + " + ("certificate" if cert else "client secret") +
                                         f" ({component.split(': ')[-1]} {component.split(':')[0].split()[-1]})"))
    if mi:
        result.findings.append(make(ctx, "IAC-M01", min(a.line for a in mi), max(a.end_line for a in mi),
                                    component=component, client_ids=ids))


_TF_LS_SP = ("service_principal_id", "service_principal_key", "service_principal_linked_key_vault_key", "tenant",
             "service_principal_key_vault")


def _adf_resource(ctx: FileContext, result: FileResult, block: HBlock, rtype: str, rname: str) -> None:
    name = (block.attr("name").string() if block.attr("name") else None) or rname
    if "linked_service" in rtype or "linked_custom_service" in rtype:
        label = f"ADF linked service: {name}"
        ctx.regions.append(Region(block.line, block.end_line, ADF, label, claimed=True))
        wf = Workflow(kind="ADF linked service", name=name, path=ctx.path, line=block.line, end_line=block.end_line,
                      category=ADF, is_workflow=False)
        result.workflows.append(wf)
        attrs = {a.name: a for a in block.all_attrs()}
        sp = [attrs[k] for k in _TF_LS_SP if k in attrs]
        sp += [b for b in block.find("service_principal_linked_key_vault_key")]  # type: ignore[misc]
        custom = attrs.get("type_properties_json")
        custom_sp = custom is not None and re.search(r"servicePrincipal(?:Id|Key)", custom.raw)
        mi = [a for k, a in attrs.items() if k in ("use_managed_identity", "msi_work_on_resource_id") and
              a.raw.strip().lower() != "false"]
        token = attrs.get("access_token") or attrs.get("key_vault_password")
        lines = [x.line for x in sp] + ([custom.line] if custom_sp else [])
        if sp or custom_sp:
            kv = any(getattr(x, "type", "") == "service_principal_linked_key_vault_key" for x in sp) or \
                "AzureKeyVaultSecret" in (custom.raw if custom else "")
            ids = _ids(" ".join(getattr(x, "raw", "") for x in sp) + (custom.raw if custom_sp else ""))
            rule_id = "ADF-008" if mi else ("ADF-002" if kv else "ADF-001")
            result.findings.append(make(ctx, rule_id, min(lines), max(getattr(x, "end_line", x.line) for x in sp) if sp else max(lines),
                                        component=label, client_ids=ids))
        elif token is not None and "databricks" in rtype:
            result.findings.append(make(ctx, "ADF-004", token.line, token.end_line, component=label))
        elif mi:
            rule_id = "ADF-M03" if "databricks" in rtype else "ADF-M01"
            result.findings.append(make(ctx, rule_id, mi[0].line, mi[-1].end_line, component=label))
    elif rtype == "azurerm_data_factory_pipeline":
        wf = Workflow(kind="ADF pipeline", name=name, path=ctx.path, line=block.line, end_line=block.end_line, category=ADF)
        acts = block.attr("activities_json")
        if acts is not None:
            for m in re.finditer(r'"referenceName"\s*:\s*"([^"]+)"', acts.raw):
                wf.refs.append(("adf any", m.group(1)))
        ctx.regions.append(Region(block.line, block.end_line, ADF, wf.label))
        result.workflows.append(wf)
    elif rtype.startswith("azurerm_data_factory_trigger"):
        wf = Workflow(kind="ADF trigger", name=name, path=ctx.path, line=block.line, end_line=block.end_line, category=ADF)
        for a in block.all_attrs():
            if a.name in ("pipeline_name", "name") and a is not block.attr("name"):
                m = re.search(r"azurerm_data_factory_pipeline\.([\w\-]+)\.name", a.raw)
                wf.refs.append(("adf pipeline", m.group(1) if m else (a.string() or a.raw)))
        ctx.regions.append(Region(block.line, block.end_line, ADF, wf.label))
        result.workflows.append(wf)
    else:
        ctx.regions.append(Region(block.line, block.end_line, ADF, f"Terraform {rtype}: {name}"))


# ---------------------------------------------------------------------------------------------- Bicep

_BICEP_SP_KEY = re.compile(r"^\s*'?(servicePrincipalId|servicePrincipalKey|servicePrincipalCredential|servicePrincipalCredentialType|servicePrincipalEmbeddedCert)'?\s*:", re.M)
_BICEP_MI = re.compile(r"(?i)^\s*'?(authenticationType|authentication)'?\s*:\s*'(?:MSI|ManagedServiceIdentity|SystemAssignedManagedIdentity|UserAssignedManagedIdentity)'")
_BICEP_TOKEN = re.compile(r"^\s*'?accessToken'?\s*:", re.M)
_BICEP_SECURE_PARAM = re.compile(r"@secure\(\)\s*\n?\s*param\s+([A-Za-z_]\w*)", re.M)


def detect_bicep(ctx: FileContext, result: FileResult) -> None:
    ctx.category = INFRA
    for m in _BICEP_SECURE_PARAM.finditer(ctx.text):
        name = m.group(1)
        if SP_SECRET_NAME_RE.search(name):
            line = ctx.text.count("\n", 0, m.start(1)) + 1
            ctx.regions.append(Region(line, line, INFRA, f"Bicep parameter: {name}", claimed=True))
            result.findings.append(make(ctx, "IAC-007", line, component=f"Bicep parameter: {name}"))
    for res in bicep_resources(ctx.text):
        rtype = res.resource_type.lower()
        body = "\n".join(ctx.lines[res.line - 1:res.end_line])
        if rtype.startswith("microsoft.datafactory/factories/linkedservices"):
            name_m = re.search(r"name:\s*'(?:[^']*/)?([^'/]+)'", body)
            name = name_m.group(1) if name_m else res.symbol
            label = f"ADF linked service: {name}"
            ctx.regions.append(Region(res.line, res.end_line, ADF, label, claimed=True))
            result.workflows.append(Workflow(kind="ADF linked service", name=name, path=ctx.path, line=res.line,
                                             end_line=res.end_line, category=ADF, is_workflow=False))
            sp_lines = [res.line + body.count("\n", 0, k.start()) for k in _BICEP_SP_KEY.finditer(body)]
            mi = _BICEP_MI.search(body) or re.search(r"^\s*credential\s*:", body, re.M)
            if sp_lines:
                kv = "AzureKeyVaultSecret" in body
                rule_id = "ADF-008" if mi else ("ADF-002" if kv else "ADF-001")
                result.findings.append(make(ctx, rule_id, min(sp_lines), max(sp_lines), component=label))
            elif _BICEP_TOKEN.search(body) and "databricks" in body.lower():
                tl = res.line + body.count("\n", 0, _BICEP_TOKEN.search(body).start())
                result.findings.append(make(ctx, "ADF-004", tl, component=label))
            elif mi:
                ml = res.line + body.count("\n", 0, mi.start())
                result.findings.append(make(ctx, "ADF-M03" if "databricks" in body.lower() else "ADF-M01", ml, component=label))
        elif rtype.startswith("microsoft.datafactory/factories/pipelines"):
            name_m = re.search(r"name:\s*'(?:[^']*/)?([^'/]+)'", body)
            wf = Workflow(kind="ADF pipeline", name=name_m.group(1) if name_m else res.symbol, path=ctx.path,
                          line=res.line, end_line=res.end_line, category=ADF)
            ctx.regions.append(Region(res.line, res.end_line, ADF, wf.label))
            result.workflows.append(wf)
        elif rtype == "microsoft.containerservice/managedclusters" and "servicePrincipalProfile" in body:
            sp_m = re.search(r"servicePrincipalProfile\s*:", body)
            if sp_m and not re.search(r"clientId\s*:\s*'msi'", body):
                line = res.line + body.count("\n", 0, sp_m.start())
                result.findings.append(make(ctx, "IAC-006", line, min(line + 3, res.end_line),
                                            component=f"Bicep resource: {res.symbol}"))
        elif rtype == "microsoft.authorization/roleassignments":
            ptype = re.search(r"principalType\s*:\s*'ServicePrincipal'", body)
            pid = re.search(r"principalId\s*:\s*([^\n]+)", body)
            raw = pid.group(1) if pid else ""
            if ptype and pid and not re.search(r"(?i)identity|principalId\s*$|\.properties\.principalId", raw) and \
                    re.search(r"(?i)sp|spn|serviceprincipal|app", raw):
                line = res.line + body.count("\n", 0, pid.start())
                result.findings.append(make(ctx, "IAC-004", line, component=f"Bicep resource: {res.symbol}",
                                            client_ids=_ids(raw), sp_label=raw.strip()[:80] if not _ids(raw) else ""))
        elif rtype == "microsoft.managedidentity/userassignedidentities/federatedidentitycredentials":
            result.findings.append(make(ctx, "IAC-M02", res.line, min(res.end_line, res.line + 6),
                                        component=f"Bicep resource: {res.symbol}"))
        elif rtype == "microsoft.keyvault/vaults/secrets":
            name_m = re.search(r"name:\s*'([^']+)'", body)
            if name_m and SP_SECRET_NAME_RE.search(name_m.group(1).replace("-", "_")):
                result.findings.append(make(ctx, "IAC-005", res.line, min(res.end_line, res.line + 6),
                                            component=f"Bicep resource: {res.symbol}"))
        if not any(r.contains(res.line) and r.component for r in ctx.regions):
            ctx.regions.append(Region(res.line, res.end_line, None, f"Bicep {res.keyword}: {res.symbol}"))


# ---------------------------------------------------------------------------------------------- ARM templates

def is_arm(doc) -> bool:
    return isinstance(doc, JDict) and "deploymenttemplate" in str(doc.get("$schema", "")).lower()


def detect_arm(doc: JDict, ctx: FileContext, result: FileResult) -> None:
    """Non-ADF ARM resources (ADF resources in the same template are handled by the ADF detector)."""
    if ctx.category not in (ADF,):
        ctx.category = INFRA
    params = doc.get("parameters")
    if isinstance(params, JDict):
        for name, spec in params.items():
            if SP_SECRET_NAME_RE.search(name) and isinstance(spec, JDict) and "securestring" in str(spec.get("type", "")).lower():
                if "servicePrincipal" in name and ctx.category == ADF:
                    continue  # ADF linked service parameters: part of the linked service finding
                line = params.line_of(name)
                ctx.regions.append(Region(line, spec.end_line or line, INFRA, f"ARM parameter: {name}", claimed=True))
                result.findings.append(make(ctx, "IAC-007", line, component=f"ARM parameter: {name}"))
    resources = doc.get("resources")
    stack = list(resources) if isinstance(resources, JList) else []
    while stack:
        res = stack.pop(0)
        if not isinstance(res, JDict):
            continue
        rtype = str(res.get("type", "")).lower()
        name = str(res.get("name", ""))
        component = f"ARM {rtype.split('/')[-1] or 'resource'}: {adf_rules._arm_name(name) or name}"
        props = res.get("properties") if isinstance(res.get("properties"), JDict) else JDict()
        if rtype == "microsoft.containerservice/managedclusters":
            sp = props.get("servicePrincipalProfile")
            if isinstance(sp, JDict) and str(sp.get("clientId", "")).lower() != "msi":
                result.findings.append(make(ctx, "IAC-006", props.line_of("servicePrincipalProfile"), sp.end_line,
                                            component=component, client_ids=_ids(str(sp.get("clientId", "")))))
        elif rtype == "microsoft.authorization/roleassignments":
            ptype = str(props.get("principalType", ""))
            pid = str(props.get("principalId", ""))
            if ptype == "ServicePrincipal" and not re.search(r"(?i)identity|principalId'\)", pid) and \
                    re.search(r"(?i)sp|spn|serviceprincipal|app", pid):
                result.findings.append(make(ctx, "IAC-004", props.line_of("principalId"), component=component,
                                            client_ids=_ids(pid), sp_label=pid[:80] if not _ids(pid) else ""))
        elif rtype == "microsoft.managedidentity/userassignedidentities/federatedidentitycredentials":
            result.findings.append(make(ctx, "IAC-M02", res.line, min(res.end_line, res.line + 6), component=component))
        elif rtype == "microsoft.keyvault/vaults/secrets":
            if SP_SECRET_NAME_RE.search(adf_rules._arm_name(name).replace("-", "_")):
                result.findings.append(make(ctx, "IAC-005", res.line, min(res.end_line, res.line + 6), component=component))
        if not rtype.startswith(("microsoft.datafactory/", "microsoft.synapse/")):
            ctx.regions.append(Region(res.line, res.end_line, None, component))
        if isinstance(res.get("resources"), JList):
            stack.extend(res["resources"])
