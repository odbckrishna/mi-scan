"""Rule registry and the per-file context the rules work with (modelled on DDF-Scan's content_rule/@check).

A rule has an ID, a category, what it means ("Auth type found"), a default status, a recommended change
and a default effort. Line rules carry a regular expression and run on every line of the file kinds they
name. Structural detectors (JSON, YAML, HCL parsers) live in the other modules of this package and
report findings under rule IDs registered here, so every finding traces back to one documented rule.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Iterable

from mi_scan.mask import is_placeholder, is_reference, looks_secret, mask_text, redact
from mi_scan.model import (ADF, APPCODE, CATEGORIES, CICD, CONFIG, DATABRICKS, INFRA, MIGRATED, NEEDS, OTHER, PARTIAL,
                           Finding, Workflow)

AUTO = "auto"  # category taken from the file (and the block the line is in)

# File kinds ------------------------------------------------------------------------------------------------
PYTHON, NOTEBOOK, SQL, SCALA, CSHARP, JAVA, JS, GO = "python", "notebook", "sql", "scala", "csharp", "java", "js", "go"
GENERIC = "code"  # other programming languages
POWERSHELL, SHELL, BATCH, MAKEFILE, DOCKERFILE = "powershell", "shell", "batch", "makefile", "dockerfile"
YAML, JSON, TERRAFORM, BICEP, CONFIGFILE, DOCS, TEXT = "yaml", "json", "terraform", "bicep", "config", "docs", "text"

CODE = frozenset({PYTHON, NOTEBOOK, SQL, SCALA, CSHARP, JAVA, JS, GO, GENERIC})
SCRIPTS = frozenset({POWERSHELL, SHELL, BATCH, MAKEFILE, DOCKERFILE})
DATA = frozenset({YAML, JSON, TERRAFORM, BICEP, CONFIGFILE})
ALL = frozenset(CODE | SCRIPTS | DATA | {DOCS, TEXT})
NOT_DOCS = ALL - {DOCS}

# Credential kinds recorded for the Service Principals sheet.
SECRET, CERTIFICATE, FEDERATED, MANAGED, TOKEN, UNKNOWN = "secret", "certificate", "federated", "managed-identity", "token", "unknown"


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    title: str
    auth: str
    status: str
    effort: str
    recommendation: str
    pattern: re.Pattern | None = None
    kinds: frozenset[str] = ALL
    credential: str = ""
    evidence: bool = False  # a managed-identity use that makes other service-principal uses in the file "partially migrated"
    dual_path: bool = True  # becomes "Partially migrated" when the same file already uses a managed identity
    group: str = ""  # findings of this rule close together in one file are one change point
    extract: Callable | None = None  # (match, line_text, ctx) -> dict of finding fields, or None to drop the match
    detector: str = "line"  # "line", or the name of the structural detector that reports it

    def to_dict(self) -> dict:
        return {"id": self.id, "category": self.category, "title": self.title, "auth": self.auth, "status": self.status,
                "effort": self.effort, "recommendation": self.recommendation, "detector": self.detector,
                "pattern": self.pattern.pattern if self.pattern is not None else None, "kinds": sorted(self.kinds)}


RULES: dict[str, Rule] = {}


def rule(id: str, category: str, title: str, auth: str, status: str, effort: str, recommendation: str,
         pattern: str | None = None, kinds: Iterable[str] = ALL, flags: int = re.I, **extra) -> Rule:
    if id in RULES:
        raise ValueError(f"Duplicate rule ID {id}")
    if category != AUTO and category not in CATEGORIES:
        raise ValueError(f"{id}: unknown category {category}")
    if status not in (NEEDS, PARTIAL, MIGRATED):
        raise ValueError(f"{id}: unknown status {status}")
    r = Rule(id=id, category=category, title=title, auth=auth, status=status, effort=effort,
             recommendation=" ".join(recommendation.split()),
             pattern=re.compile(pattern, flags) if pattern else None, kinds=frozenset(kinds),
             detector="line" if pattern else extra.pop("detector", "structural"), **extra)
    RULES[id] = r
    return r


def get(rule_id: str) -> Rule:
    return RULES[rule_id]


# Identifiers -------------------------------------------------------------------------------------------------
GUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
GUID_RE = re.compile(rf"(?<![0-9a-fA-F-]){GUID}(?![0-9a-fA-F-])")
# Application (client) IDs of Microsoft services and resources, which are never the scanned workload's own identity.
WELL_KNOWN_IDS = {
    "2ff814a6-3304-4ab8-85cb-cd0e6f879c1d": "Azure Databricks",
    "499b84ac-1321-427f-aa17-267ca6975798": "Azure DevOps",
    "00000003-0000-0000-c000-000000000000": "Microsoft Graph",
    "00000002-0000-0000-c000-000000000000": "Azure AD Graph",
    "797f4846-ba00-4fd7-ba43-dac1f8f63013": "Azure Resource Manager",
    "04b07795-8ddb-461a-bbee-02f9e1bf7b46": "Azure CLI",
    "1950a258-227b-4e31-a9cf-717495945fc2": "Azure PowerShell",
    "cfa8b339-82a2-471a-a3c9-0fc0be7a4093": "Azure Key Vault",
    "e406a681-f3d4-42a8-90b6-c2b029497af1": "Azure Storage",
    "022907d3-0f1b-48f7-badc-1ba6abab6d66": "Azure SQL Database",
    "872cd9fa-d31f-45e0-9eab-6e460a02d1f1": "Visual Studio",
}
CLIENT_KEY = (r"(?:client[_\-. ]?id|clientid|app(?:lication)?[_\-. ]?id|appid|service[_\-. ]?principal[_\-. ]?(?:id|name)|"
              r"serviceprincipalid|spn?[_\-. ]?(?:client[_\-. ]?)?id|principal[_\-. ]?id|username|-u|--username|"
              r"-ApplicationId|azure_client_id|arm_client_id|databricks_client_id|OAuth2ClientId|aadSecurePrincipalId)")
TENANT_KEY = r"(?:tenant[_\-. ]?id|tenantid|tenant|directory[_\-. ]?id|userTenant|--tenant|-Tenant|-TenantId|arm_tenant_id|azure_tenant_id)"
_CLIENT_NEAR = re.compile(rf"(?i){CLIENT_KEY}[\"'\]\s]*(?:[:=]|=>|\s)\s*[\"'\[(]*\s*({GUID})")
_TENANT_NEAR = re.compile(rf"(?i){TENANT_KEY}[\"'\]\s]*(?:[:=]|=>|\s)\s*[\"'\[(]*\s*({GUID})")
_AUTHORITY_TENANT = re.compile(rf"(?i)login\.microsoftonline\.com/({GUID})")


def is_placeholder_guid(value: str) -> bool:
    v = value.lower()
    if v in WELL_KNOWN_IDS:
        return True
    digits = v.replace("-", "")
    return len(set(digits)) <= 2 or digits.startswith("12345678") or digits in {"0123456789abcdef0123456789abcdef"}


def client_ids_in(text: str) -> list[str]:
    return _unique(g.lower() for g in _CLIENT_NEAR.findall(text) if not is_placeholder_guid(g))


def tenant_ids_in(text: str) -> list[str]:
    found = list(_TENANT_NEAR.findall(text)) + _AUTHORITY_TENANT.findall(text)
    return _unique(g.lower() for g in found if not is_placeholder_guid(g))


def _unique(items: Iterable[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item and item not in out:
            out.append(item)
    return out


# Secret values in a line: the value of a secret-named key, or a token in a known secret format.
_SECRET_VALUE = re.compile(
    r"""(?i)([A-Za-z_]*(?:secret|password|pwd|servicePrincipalKey|client[_-]?key|sp[_-]?key|access[_-]?token)[A-Za-z_]*)["']?\s*(?::=|=>|[:=])\s*["']([^"'\s]{8,})["']""")
# Keys that name or point to a secret rather than hold it: secretName, password_ref, client_secret_id, ...
_NOT_A_VALUE = re.compile(r"(?i)(?:name|names|ref|reference|id|path|file|uri|url|type|version|scope|policy|expiry|"
                          r"expires|header|field|label|setting|kind|length|rotation)$")
_ENTRA_SECRET = re.compile(r"\b([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.\-]{31,34})\b")


def literal_secrets(text: str) -> list[str]:
    """Secret values written literally in the text (not references, not placeholders, not secret names)."""
    found = [m.group(1) for m in _ENTRA_SECRET.finditer(text)]
    for m in _SECRET_VALUE.finditer(text):
        key, value = m.group(1), m.group(2)
        if _NOT_A_VALUE.search(key):
            continue
        if looks_secret(value) and not value.startswith(("$", "{", "@", "[", "%", "#")):
            found.append(value)
    return _unique(found)


_SCOPE_REF = re.compile(r"""dbutils\.secrets\.get(?:Bytes)?\(\s*(?:scope\s*=\s*)?["']([^"']+)["']\s*,\s*(?:key\s*=\s*)?["']([^"']+)["']""")
_TEMPLATE_SCOPE_REF = re.compile(r"\{\{\s*secrets/([^/\s}]+)/([^}\s]+)\s*\}\}")
_KV_REF = re.compile(r"@Microsoft\.KeyVault\(([^)]*)\)", re.I)
_PIPE_VAR = re.compile(r"\$\(\s*([\w.\-]+)\s*\)")
_GH_SECRET = re.compile(r"\$\{\{\s*secrets\.([\w\-]+)\s*\}\}")
_TF_VAR = re.compile(r"\bvar\.([A-Za-z_][\w\-]*)")
_SECRETISH = re.compile(r"(?i)secret|password|pwd|key|cred|cert|token")


def secret_refs_in(text: str) -> list[str]:
    """Where the secret on these lines comes from: secret scopes, Key Vault references, pipeline variables."""
    refs = [f"secret scope '{m.group(1)}', key '{m.group(2)}'" for m in _SCOPE_REF.finditer(text)]
    refs += [f"secret scope '{m.group(1)}', key '{m.group(2)}'" for m in _TEMPLATE_SCOPE_REF.finditer(text)]
    refs += [f"Key Vault reference ({m.group(1)[:100]})" for m in _KV_REF.finditer(text)]
    refs += [f"pipeline variable $({m.group(1)})" for m in _PIPE_VAR.finditer(text) if _SECRETISH.search(m.group(1))]
    refs += [f"GitHub secret {m.group(1)}" for m in _GH_SECRET.finditer(text) if _SECRETISH.search(m.group(1))]
    refs += [f"Terraform variable {m.group(1)}" for m in _TF_VAR.finditer(text) if _SECRETISH.search(m.group(1))]
    return _unique(refs)


# Per-file context ----------------------------------------------------------------------------------------


@dataclass
class Region:
    """Lines that belong to one workflow or component (a job, a linked service, a resource, a step)."""

    start: int
    end: int
    category: str | None = None
    component: str | None = None
    claimed: bool = False  # a structural detector reported this part: generic line rules stay quiet here

    def contains(self, line: int) -> bool:
        return self.start <= line <= self.end


@dataclass
class FileContext:
    path: str
    kind: str
    text: str
    category: str  # the file's own category (used for rules with category "auto")
    lines: list[str] = field(default_factory=list)
    regions: list[Region] = field(default_factory=list)
    known_secrets: set[str] = field(default_factory=set)
    component: str = ""  # default component (e.g. "Notebook: /src/ingest")
    line_map: dict[int, int] | None = None  # notebook (.ipynb): line of the extracted code -> line in the file
    facts: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.lines:
            self.lines = self.text.splitlines()

    def line_text(self, line: int) -> str:
        return self.lines[line - 1] if 1 <= line <= len(self.lines) else ""

    def region_at(self, line: int) -> Region | None:
        best = None
        for region in self.regions:
            if region.contains(line) and (best is None or region.end - region.start < best.end - best.start):
                best = region
        return best

    def category_at(self, line: int, rule_category: str = AUTO) -> str:
        if rule_category != AUTO:
            return rule_category
        region = self.region_at(line)
        return region.category if region is not None and region.category else self.category

    def component_at(self, line: int) -> str:
        best = None
        for region in self.regions:
            if region.component and region.contains(line) and (best is None or region.end - region.start < best.end - best.start):
                best = region
        return best.component if best is not None else self.component

    def claimed(self, line: int) -> bool:
        return any(r.claimed and r.contains(line) for r in self.regions)

    def snippet(self, line: int, end_line: int | None = None, limit: int = 8) -> str:
        end_line = max(line, end_line or line)
        rows = [self.line_text(n).rstrip() for n in range(line, min(end_line, line + limit - 1) + 1)]
        rows = [r if len(r) <= 240 else r[:239] + "…" for r in rows]
        indent = min((len(r) - len(r.lstrip()) for r in rows if r.strip()), default=0)
        text = "\n".join(r[indent:] for r in rows)
        if end_line - line + 1 > limit:
            text += f"\n… ({end_line - line + 1 - limit} more line(s))"
        return mask_text(text, self.known_secrets)

    def file_line(self, line: int) -> int:
        """The line in the file itself (differs from the extracted text for .ipynb notebooks)."""
        if self.line_map is None:
            return line
        return self.line_map.get(line, line)


def make(ctx: FileContext, rule_id: str, line: int, end_line: int | None = None, *, component: str | None = None,
         category: str | None = None, auth: str | None = None, status: str | None = None,
         recommendation: str | None = None, extra_recommendation: str = "", client_ids: Iterable[str] = (),
         tenant_ids: Iterable[str] = (), sp_label: str = "", credential: str | None = None,
         secret_refs: Iterable[str] = (), follow_ups: Iterable[str] = (), notes: Iterable[str] = (), group: str = "",
         service_connection: str = "", code: str | None = None, depends_on: Iterable[str] = ()) -> Finding:
    r = RULES[rule_id]
    end_line = max(line, end_line or line)
    text = "\n".join(ctx.line_text(n) for n in range(line, end_line + 1))
    secrets = literal_secrets(text)
    ctx.known_secrets.update(secrets)
    notes = list(notes)
    if secrets and r.status != MIGRATED and not any("rotate" in n for n in notes):
        notes.append("A secret value is written in this file: rotate the secret now (it is in the repository's history) "
                     "and remove it from the code.")
    secret_refs = list(secret_refs)
    if r.status != MIGRATED:
        for ref in secret_refs_in(text):
            if ref not in secret_refs:
                secret_refs.append(ref)
    rec = recommendation if recommendation is not None else r.recommendation
    if extra_recommendation:
        rec = f"{rec} {extra_recommendation}"
    return Finding(
        rule_id=rule_id,
        category=category or ctx.category_at(line, r.category),
        path=ctx.path,
        line=line,  # lines in the scanned text; mapped to the file's own lines (notebooks) when the file is done
        end_line=end_line,
        code=code if code is not None else ctx.snippet(line, end_line),
        auth=auth or r.auth,
        status=status or r.status,
        recommendation=rec,
        component=component if component is not None else (ctx.component_at(line) or ctx.path),
        client_ids=_unique(list(client_ids) + client_ids_in(text)),
        tenant_ids=_unique(list(tenant_ids) + tenant_ids_in(text)),
        sp_label=sp_label,
        credential=credential if credential is not None else r.credential,
        secret_refs=secret_refs,
        follow_ups=list(follow_ups),
        notes=notes,
        group=group,
        service_connection=service_connection,
        depends_on=list(depends_on),
    )


@dataclass
class FileResult:
    findings: list[Finding] = field(default_factory=list)
    workflows: list[Workflow] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # e.g. "Read as plain text: invalid YAML at line 12"
    facts: dict = field(default_factory=dict)


def describe_ref(value: str) -> str:
    """A short, safe description of where an identity or secret comes from."""
    v = (value or "").strip().strip("\"'")
    if not v:
        return ""
    if looks_secret(v) and not is_reference(v):
        return redact(v)
    m = re.search(r"""dbutils\.secrets\.get\(\s*(?:scope\s*=\s*)?["']([^"']+)["']\s*,\s*(?:key\s*=\s*)?["']([^"']+)["']""", v)
    if m:
        return f"secret scope '{m.group(1)}', key '{m.group(2)}'"
    m = re.search(r"\{\{\s*secrets/([^/\s}]+)/([^}\s]+)\s*\}\}", v)
    if m:
        return f"secret scope '{m.group(1)}', key '{m.group(2)}'"
    m = re.search(r"@Microsoft\.KeyVault\(([^)]*)\)", v, re.I)
    if m:
        return f"Key Vault reference ({m.group(1)[:120]})"
    if is_placeholder(v):
        return ""
    return v[:120]


__all__ = [n for n in dir() if not n.startswith("_")] + ["_unique"]
CATEGORY_NAMES = {DATABRICKS, ADF, CICD, INFRA, APPCODE, CONFIG, OTHER}
