"""Configuration files: settings that hold a service principal's client ID, tenant, secret or certificate.

Works line by line on appsettings / local.settings JSON, YAML, .env, .properties, .ini, .toml, XML .config
files, Dockerfiles, Kubernetes manifests and .tfvars. Settings close together form one change point.
"""

from __future__ import annotations

import re

from mi_scan.mask import is_placeholder, is_reference, looks_secret
from mi_scan.model import MIGRATED, NEEDS
from mi_scan.rules.base import (AUTO, CERTIFICATE, FileContext, FileResult, GUID_RE, MANAGED, Region, SECRET,
                                describe_ref, is_placeholder_guid, make, rule)
from mi_scan.rules.lines import SP_SECRET_NAME_RE

rule("CFG-001", AUTO, "Setting holds a service principal client secret", "Service principal + client secret (setting)",
     NEEDS, "Small",
     """Remove the client secret setting once the workload signs in with its managed identity (keep only the client
     ID of a user-assigned identity, if one is used), and delete the secret from Key Vault / app settings.""",
     detector="config", credential=SECRET)
rule("CFG-002", AUTO, "Service principal client ID and tenant settings (secret supplied elsewhere)",
     "Service principal (client ID / tenant ID setting)", NEEDS, "Small",
     """These settings name a service principal whose secret is supplied elsewhere (Key Vault, pipeline variable or
     app settings). Switch the workload to its managed identity and remove them; if the client ID belongs to a
     user-assigned managed identity, mark the row Migrated.""",
     detector="config", credential="unknown")
rule("CFG-003", AUTO, "Setting holds a service principal certificate", "Service principal + certificate (setting)",
     NEEDS, "Small",
     """Remove the certificate settings once the workload signs in with its managed identity, then remove the
     certificate from Key Vault and from the app registration.""",
     detector="config", credential=CERTIFICATE)
rule("CFG-004", AUTO, "Key Vault reference to a service principal secret", "Service principal secret (Key Vault reference)",
     NEEDS, "Small",
     """This setting reads a service principal secret from Key Vault. Remove the reference once the workload uses
     its managed identity, then delete the secret from the vault.""",
     detector="config", credential=SECRET)
rule("CFG-M01", AUTO, "Setting selects a managed identity or workload identity", "Managed identity (setting)",
     MIGRATED, "None", "Already configured for a managed identity (or workload identity federation).",
     detector="config", credential=MANAGED, evidence=True)

_KV = re.compile(r"(?:\.local)?(?:[A-Za-z0-9_.\-]+)\s*[:=]?")
_PAIR = re.compile(r"""^\s*(?:-\s+)?(?:export\s+|set\s+|ENV\s+|ARG\s+|\$env:)?["']?([A-Za-z_][\w.:\-\[\]/]*?)["']?\s*(?::=|=|:(?!//)|\s(?=\S))\s*(.*?)\s*,?\s*$""")
_XML_ADD = re.compile(r"""<add\s+key\s*=\s*"([^"]+)"\s+value\s*=\s*"([^"]*)""", re.I)
_XML_ELEM = re.compile(r"<([A-Za-z_][\w.:\-]*)>([^<]*)</\1>")
_K8S_NAME = re.compile(r"""^\s*-?\s*name\s*:\s*["']?([A-Za-z_][\w.\-]*)["']?\s*$""")
_K8S_VALUE = re.compile(r"""^\s*(?:value|valueFrom)\s*:\s*(.*)$""")
_KV_SECRET_NAME = re.compile(r"(?:/secrets/|SecretName\s*=\s*)([A-Za-z0-9\-]+)", re.I)


def _norm(key: str) -> str:
    last = re.split(r"[:./]|__", key.strip("[]"))[-1] if not key.lower().endswith("__credential") else "credential"
    return re.sub(r"[^a-z0-9]", "", last.lower())


_SECRET_KEYS = {"clientsecret", "azureclientsecret", "armclientsecret", "databricksclientsecret", "serviceprincipalkey",
                "serviceprincipalsecret", "spsecret", "spnsecret", "spnkey", "sppassword", "spnpassword", "aadclientsecret",
                "clientsecretvalue", "applicationsecret", "appsecret", "appkey", "azureclientsecretvalue", "clientpassword",
                "secretvalue"}
_CERT_KEYS = {"clientcertificate", "clientcertificates", "certificatethumbprint", "clientcertificatepath",
              "azureclientcertificatepath", "armclientcertificatepath", "clientcertificatepassword",
              "azureclientcertificatepassword", "certificatepath", "clientcertificatethumbprint", "certthumbprint",
              "spcertificate", "spncertificate"}
_CLIENT_KEYS = {"clientid", "azureclientid", "armclientid", "databricksclientid", "applicationid", "appid",
                "serviceprincipalid", "spclientid", "spnclientid", "spnid", "spid", "serviceprincipalclientid", "spappid"}
_STRONG_SP = {"serviceprincipalid", "spclientid", "spnclientid", "spnid", "spid", "armclientid", "databricksclientid",
              "serviceprincipalclientid", "spappid"}
_TENANT_KEYS = {"tenantid", "tenant", "directoryid", "azuretenantid", "armtenantid", "aadtenantid"}
_CERT_SOURCES = {"storewiththumbprint", "storewithdistinguishedname", "keyvault", "path", "base64encoded", "certificate"}


def _classify(key: str, value: str) -> str | None:
    """secret | cert | client | tenant | mi | None."""
    k = _norm(key)
    raw_key = key.lower()
    v = value.strip().strip("\"',").strip()
    vl = v.lower()
    if k == "sourcetype":
        if vl == "clientsecret":
            return "secret"
        if vl in _CERT_SOURCES:
            return "cert"
        if vl in {"signedassertionfrommanagedidentity", "signedassertionfilepath"}:
            return "mi"
        return None
    if k == "credential" and raw_key.endswith("__credential"):
        return "mi" if vl == "managedidentity" else None
    if "managedidentity" in k or k in {"azurefederatedtokenfile", "useworkloadidentity", "usemsi", "armusemsi",
                                       "armuseoidc", "managedidentityenabled", "msienabled"}:
        if vl in {"false", "0", "no", "off"}:
            return None
        return "mi"
    if k in {"authenticationtype", "authtype", "authentication", "auth"}:
        if re.search(r"managed\s*identity|msi|workload\s*identity", vl):
            return "mi"
        if re.search(r"service\s*principal|client\s*secret|clientcredentials?", vl):
            return "secret" if "cert" not in vl else "cert"
        return None
    if k in _SECRET_KEYS or (SP_SECRET_NAME_RE.search(raw_key.replace("-", "_")) and not k.endswith(("id", "name", "uri", "url"))):
        if k == "appkey" and not re.search(r"ida:|azuread|aad", raw_key):
            return None
        if "cert" in k:
            return "cert"
        return "secret"
    if k in _CERT_KEYS:
        return "cert"
    if k in _CLIENT_KEYS:
        return "client"
    if k in _TENANT_KEYS:
        return "tenant"
    return None


def _pairs(ctx: FileContext):
    """(line, key, value) for every setting-like line."""
    pending_name: tuple[int, str] | None = None
    for n, text in enumerate(ctx.lines, start=1):
        stripped = text.strip()
        if not stripped or stripped.startswith(("#", "//", ";", "<!--", "REM ", "rem ")):
            continue
        for m in _XML_ADD.finditer(text):
            yield n, m.group(1), m.group(2)
        for m in _XML_ELEM.finditer(text):
            yield n, m.group(1), m.group(2)
        if stripped.startswith("<"):
            continue
        name = _K8S_NAME.match(text)
        if name:
            pending_name = (n, name.group(1))
            continue
        if pending_name is not None:
            value = _K8S_VALUE.match(text)
            if value and n - pending_name[0] <= 2:
                yield pending_name[0], pending_name[1], value.group(1)
                pending_name = None
                continue
            pending_name = None
        m = _PAIR.match(text)
        if m:
            yield n, m.group(1), m.group(2)


def detect(ctx: FileContext, result: FileResult) -> None:
    hits: list[tuple[int, str, str, str]] = []  # (line, kind, key, value)
    for n, key, value in _pairs(ctx):
        if ctx.claimed(n):
            continue
        kind = _classify(key, value)
        if kind:
            hits.append((n, kind, key, value))
        elif "@microsoft.keyvault" in value.lower() or "vault.azure.net/secrets/" in value.lower():
            sm = _KV_SECRET_NAME.search(value)
            if sm and SP_SECRET_NAME_RE.search(sm.group(1).replace("-", "_")):
                hits.append((n, "kvref", key, value))
    if not hits:
        return
    groups: list[list[tuple[int, str, str, str]]] = []
    for hit in hits:
        if groups and hit[0] - groups[-1][-1][0] <= 8:
            groups[-1].append(hit)
        else:
            groups.append([hit])
    for group in groups:
        kinds = {h[1] for h in group}
        sp_lines = [h for h in group if h[1] in {"secret", "cert", "client", "tenant", "kvref"}]
        client_ids = [g.lower() for h in group if h[1] == "client" for g in GUID_RE.findall(h[3]) if not is_placeholder_guid(g)]
        tenant_ids = [g.lower() for h in group if h[1] == "tenant" for g in GUID_RE.findall(h[3]) if not is_placeholder_guid(g)]
        client_refs = [describe_ref(h[3]) for h in group if h[1] == "client" and not GUID_RE.search(h[3])]
        secret_refs, notes = [], []
        for h in group:
            if h[1] in {"secret", "cert", "kvref"}:
                value = h[3].strip().strip("\"',")
                if looks_secret(value) and not is_reference(value) and not is_placeholder(value):
                    ctx.known_secrets.add(value)
                    notes.append(f"The value of '{h[2]}' is written in the file: rotate the secret now (it stays in "
                                 "the repository's history).")
                elif value:
                    ref = describe_ref(value)
                    if ref:
                        secret_refs.append(f"{h[2]} = {ref}")
        start, end = min(h[0] for h in group), max(h[0] for h in group)
        mi_lines = [h[0] for h in group if h[1] == "mi"]
        label = client_refs[0] if client_refs and not client_ids else ""
        if "secret" in kinds or "cert" in kinds:
            sp_start = min(h[0] for h in sp_lines)
            sp_end = max(h[0] for h in sp_lines)
            rule_id = "CFG-001" if "secret" in kinds else "CFG-003"
            follow = [f"Delete the secret it points to ({ref}) once nothing reads it." for ref in secret_refs
                      if "Key Vault" in ref or "secret scope" in ref][:3]
            result.findings.append(make(ctx, rule_id, sp_start, sp_end, client_ids=client_ids, tenant_ids=tenant_ids,
                                        sp_label=label, secret_refs=secret_refs, notes=notes, follow_ups=follow))
        elif "kvref" in kinds:
            first = min(h[0] for h in group if h[1] == "kvref")
            last = max(h[0] for h in group if h[1] == "kvref")
            result.findings.append(make(ctx, "CFG-004", first, last, client_ids=client_ids, tenant_ids=tenant_ids,
                                        secret_refs=[describe_ref(h[3]) for h in group if h[1] == "kvref"],
                                        follow_ups=["Delete the referenced secret from the vault once nothing reads it."]))
        elif "client" in kinds and not mi_lines:
            strong = any(_norm(h[2]) in _STRONG_SP for h in group if h[1] == "client")
            env_pair = {_norm(h[2]) for h in group} >= {"azureclientid", "azuretenantid"}
            if strong or env_pair:
                c_lines = [h[0] for h in sp_lines]
                result.findings.append(make(ctx, "CFG-002", min(c_lines), max(c_lines), client_ids=client_ids,
                                            tenant_ids=tenant_ids, sp_label=label))
        if mi_lines:
            result.findings.append(make(ctx, "CFG-M01", min(mi_lines), max(mi_lines), client_ids=client_ids))
        ctx.regions.append(Region(start, end, claimed=True))
