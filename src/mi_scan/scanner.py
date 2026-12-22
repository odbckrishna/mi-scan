"""Scan one file: work out what kind of file it is, run the structural detectors and the line rules,
then merge findings that describe the same change and mark dual auth paths as partially migrated."""

from __future__ import annotations

import posixpath
import re

from mi_scan.jsonpos import JDict, JList, ParseError, parse_json, parse_yaml
from mi_scan.model import (ADF, APPCODE, CICD, CONFIG, DATABRICKS, INFRA, MIGRATED, NEEDS, OTHER, PARTIAL, Finding)
from mi_scan.rules import RULES, adf, cicd, config, databricks, iac
from mi_scan.rules.base import (BATCH, BICEP, CODE, CONFIGFILE, CSHARP, DOCKERFILE, DOCS, GENERIC, GO, JAVA, JS, JSON,
                                MAKEFILE, NOTEBOOK, POWERSHELL, PYTHON, SCALA, SCRIPTS, SHELL, SQL, TERRAFORM, TEXT, YAML,
                                FileContext, FileResult, client_ids_in, make, tenant_ids_in, _unique)
from mi_scan.rules.lines import ALWAYS, PRIORITY

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tiff", ".psd", ".pdf", ".svg",
    ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".tar", ".jar", ".war", ".ear", ".dbc",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".msi", ".msix", ".appx", ".apk", ".ipa", ".dmg", ".iso",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".avi", ".wav", ".flac", ".ogg",
    ".class", ".pyc", ".pyd", ".o", ".obj", ".a", ".lib", ".pdb", ".nupkg", ".snupkg", ".whl", ".egg",
    ".sqlite", ".db", ".mdb", ".accdb", ".parquet", ".avro", ".orc", ".onnx", ".pt", ".h5", ".pkl", ".joblib",
    ".xlsx", ".xls", ".xlsm", ".docx", ".doc", ".pptx", ".ppt", ".vsdx", ".pbix", ".pbit", ".crt", ".cer", ".pfx",
    ".p12", ".der", ".keystore", ".jks", ".snk",
}
GENERATED = re.compile(r"(?i)(?:^|/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock|Pipfile\.lock|"
                       r"Cargo\.lock|composer\.lock|Gemfile\.lock|packages\.lock\.json|go\.sum)$|\.min\.(?:js|css)$|\.map$")

_EXT_KIND = {
    ".py": PYTHON, ".pyw": PYTHON, ".ipynb": NOTEBOOK, ".sql": SQL, ".scala": SCALA, ".sc": SCALA,
    ".cs": CSHARP, ".vb": CSHARP, ".fs": CSHARP, ".csx": CSHARP, ".java": JAVA, ".kt": JAVA, ".kts": JAVA,
    ".groovy": JAVA, ".js": JS, ".mjs": JS, ".cjs": JS, ".ts": JS, ".tsx": JS, ".jsx": JS, ".go": GO,
    ".r": GENERIC, ".rb": GENERIC, ".php": GENERIC, ".rs": GENERIC, ".swift": GENERIC, ".cpp": GENERIC, ".c": GENERIC,
    ".h": GENERIC, ".hpp": GENERIC, ".m": GENERIC, ".pl": GENERIC, ".lua": GENERIC, ".dart": GENERIC,
    ".ps1": POWERSHELL, ".psm1": POWERSHELL, ".psd1": POWERSHELL, ".sh": SHELL, ".bash": SHELL, ".zsh": SHELL,
    ".ksh": SHELL, ".cmd": BATCH, ".bat": BATCH, ".mk": MAKEFILE,
    ".yml": YAML, ".yaml": YAML, ".json": JSON, ".jsonc": JSON, ".json5": JSON, ".tf": TERRAFORM, ".tfvars": TERRAFORM,
    ".hcl": TERRAFORM, ".bicep": BICEP, ".bicepparam": BICEP,
    ".config": CONFIGFILE, ".xml": CONFIGFILE, ".properties": CONFIGFILE, ".ini": CONFIGFILE, ".cfg": CONFIGFILE,
    ".conf": CONFIGFILE, ".toml": CONFIGFILE, ".env": CONFIGFILE, ".settings": CONFIGFILE, ".pubxml": CONFIGFILE,
    ".cscfg": CONFIGFILE, ".csdef": CONFIGFILE, ".plist": CONFIGFILE,
    ".md": DOCS, ".markdown": DOCS, ".txt": DOCS, ".rst": DOCS, ".adoc": DOCS, ".html": DOCS, ".htm": DOCS,
    ".http": TEXT, ".rest": TEXT,
}
_NAME_KIND = {"dockerfile": DOCKERFILE, "makefile": MAKEFILE, "jenkinsfile": SHELL, ".databrickscfg": CONFIGFILE,
              ".env": CONFIGFILE, "procfile": CONFIGFILE, "vagrantfile": GENERIC, "rakefile": GENERIC}
_DEFAULT_CATEGORY = {NOTEBOOK: DATABRICKS, PYTHON: APPCODE, SQL: APPCODE, SCALA: APPCODE, CSHARP: APPCODE,
                     JAVA: APPCODE, JS: APPCODE, GO: APPCODE, GENERIC: APPCODE, POWERSHELL: CICD, SHELL: CICD,
                     BATCH: CICD, MAKEFILE: CICD, DOCKERFILE: CONFIG, YAML: CONFIG, JSON: CONFIG, TERRAFORM: INFRA,
                     BICEP: INFRA, CONFIGFILE: CONFIG, DOCS: OTHER, TEXT: OTHER}
_NOTEBOOK_HEADER = re.compile(r"^\s*(?:#|//|--)\s*Databricks notebook source")
_SPARK_MARKERS = re.compile(r"\bdbutils\.|\bspark\.(?:conf|read|sql|table)\b|\bfrom pyspark\b|\bimport pyspark\b|\bdisplay\(spark")
_DBX_PATH = re.compile(r"(?i)(?:^|/)(?:databricks|notebooks?|dbx|lakehouse)(?:/|$)")


def kind_of(path: str) -> str | None:
    """The kind of a file from its name; None for binary files (not scanned)."""
    name = posixpath.basename(path).lower()
    ext = posixpath.splitext(name)[1]
    if ext in BINARY_EXTENSIONS:
        return None
    if name in _NAME_KIND:
        return _NAME_KIND[name]
    if name.startswith("dockerfile") or name.endswith(".dockerfile"):
        return DOCKERFILE
    if name.startswith(".env.") or name.endswith(".env"):
        return CONFIGFILE
    if name.startswith(("appsettings", "local.settings")) and ext == ".json":
        return JSON
    return _EXT_KIND.get(ext, TEXT)


def skip_reason(path: str) -> str | None:
    if kind_of(path) is None:
        return "binary file"
    if GENERATED.search(path):
        return "generated / lock file"
    return None


def decode(data: bytes) -> str | None:
    """File bytes as text; None for binary content."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            return None
    head = data[:8192]
    if b"\x00" in head:
        return None
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


# ---------------------------------------------------------------------------------------------------- comments

_COMMENT = {
    PYTHON: re.compile(r"^\s*#(?!\s*MAGIC)"), SHELL: re.compile(r"^\s*#(?!!)"), POWERSHELL: re.compile(r"^\s*#"),
    YAML: re.compile(r"^\s*#"), TERRAFORM: re.compile(r"^\s*(?:#|//)"), MAKEFILE: re.compile(r"^\s*#"),
    DOCKERFILE: re.compile(r"^\s*#"), CONFIGFILE: re.compile(r"^\s*(?:#|;|<!--)"), BATCH: re.compile(r"^\s*(?:rem\b|::)", re.I),
    SQL: re.compile(r"^\s*--"), CSHARP: re.compile(r"^\s*(?://|/\*|\*)"), JAVA: re.compile(r"^\s*(?://|/\*|\*)"),
    JS: re.compile(r"^\s*(?://|/\*|\*)"), GO: re.compile(r"^\s*//"), SCALA: re.compile(r"^\s*(?://|/\*|\*)"),
    BICEP: re.compile(r"^\s*//"),
}


def _notebook_comment(line: str) -> bool:
    s = line.strip()
    if s.startswith("# MAGIC") or s.startswith("// MAGIC") or s.startswith("-- MAGIC"):
        return False
    return s.startswith(("#", "//", "--"))


def is_comment(line: str, kind: str) -> bool:
    if kind == NOTEBOOK:
        return _notebook_comment(line)
    pattern = _COMMENT.get(kind)
    return bool(pattern and pattern.match(line))


def _markdown_lines(lines: list[str]) -> set[int]:
    """Lines of markdown cells in a Databricks source-format notebook (# MAGIC %md ...)."""
    out, inside = set(), False
    for n, line in enumerate(lines, start=1):
        s = line.strip()
        if "COMMAND ----------" in s:
            inside = False
            continue
        if re.match(r"^(?:#|//|--)\s*MAGIC\s+%md", s):
            inside = True
        if inside:
            out.add(n)
    return out


# ---------------------------------------------------------------------------------------------------- notebooks

def _ipynb(text: str) -> tuple[str, dict[int, int], bool] | None:
    """Code cells of a Jupyter notebook as text, with a map to the file's lines, and whether it is a Databricks notebook."""
    try:
        doc = parse_json(text)
    except ParseError:
        return None
    if not isinstance(doc, JDict) or not isinstance(doc.get("cells"), JList):
        return None
    out: list[str] = []
    line_map: dict[int, int] = {}
    for cell in doc["cells"]:
        if not isinstance(cell, JDict) or cell.get("cell_type") != "code":
            continue
        source = cell.get("source")
        if isinstance(source, JList):
            for i, piece in enumerate(source):
                for sub in str(piece).splitlines() or [""]:
                    out.append(sub)
                    line_map[len(out)] = source.line_of(i)
        elif isinstance(source, str):
            for sub in source.splitlines():
                out.append(sub)
                line_map[len(out)] = cell.line_of("source")
        out.append("")
        line_map[len(out)] = cell.end_line or cell.line
    meta = doc.get("metadata")
    dbx = isinstance(meta, JDict) and any("databricks" in str(k).lower() for k in meta)
    return "\n".join(out), line_map, dbx


# ---------------------------------------------------------------------------------------------------- symbols

_DEF = {
    PYTHON: re.compile(r"^(\s*)(?:async\s+)?(?:def|class)\s+([A-Za-z_]\w*)"),
    NOTEBOOK: re.compile(r"^(\s*)(?:async\s+)?(?:def|class)\s+([A-Za-z_]\w*)"),
    SCALA: re.compile(r"^(\s*)(?:(?:private|protected|override|final|implicit|case)\s+)*(?:def|object|class|trait)\s+([A-Za-z_]\w*)"),
    GO: re.compile(r"^(\s*)func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)"),
    JS: re.compile(r"^(\s*)(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\s*\*?\s*([A-Za-z_$][\w$]*)|class\s+([A-Za-z_$][\w$]*)|"
                   r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>))"),
    CSHARP: re.compile(r"^(\s*)(?:(?:public|private|protected|internal|static|async|override|virtual|sealed|partial|abstract|readonly)\s+)+"
                       r"(?:class\s+([A-Za-z_]\w*)|[\w<>\[\],.?]+\s+([A-Za-z_]\w*)\s*\()"),
    JAVA: re.compile(r"^(\s*)(?:(?:public|private|protected|static|final|synchronized|abstract)\s+)+"
                     r"(?:class\s+([A-Za-z_]\w*)|[\w<>\[\],.?]+\s+([A-Za-z_]\w*)\s*\()"),
}


def enclosing_symbol(ctx: FileContext, line: int) -> str | None:
    pattern = _DEF.get(ctx.kind)
    if pattern is None:
        return None
    here = ctx.line_text(line)
    indent = len(here) - len(here.lstrip())
    for n in range(line - 1, max(0, line - 300), -1):
        m = pattern.match(ctx.line_text(n))
        if not m:
            continue
        name = next((g for g in m.groups()[1:] if g), None)
        if not name:
            continue
        if ctx.kind in (PYTHON, NOTEBOOK) and len(m.group(1)) >= indent and n != line:
            continue
        return name
    return None


# ---------------------------------------------------------------------------------------------------- line rules

_LINE_RULES = [r for r in RULES.values() if r.pattern is not None]
_PREFILTER = re.compile("|".join(f"(?:{r.pattern.pattern})" for r in _LINE_RULES), re.I)
_CONTINUED = re.compile(r"(?:\s\\|`|\s\^)\s*$")
_ENV_GROUPS = {"databricks-sp", "arm-env", "azure-env"}

_SDK_ROLES = [
    (re.compile(r"\b(?:BlobServiceClient|BlobClient|ContainerClient|DataLakeServiceClient|DataLakeFileSystemClient|BlobContainerClient)\b"),
     "'Storage Blob Data Contributor' (or Reader) on the storage account (blob / Data Lake client)"),
    (re.compile(r"\b(?:QueueServiceClient|QueueClient)\b"), "'Storage Queue Data Contributor' on the storage account"),
    (re.compile(r"\b(?:TableServiceClient|TableClient)\b"), "'Storage Table Data Contributor' on the storage account"),
    (re.compile(r"\b(?:ShareServiceClient|ShareClient)\b"), "'Storage File Data Privileged Contributor' on the storage account"),
    (re.compile(r"\bSecretClient\b"), "'Key Vault Secrets User' on the vault (SecretClient)"),
    (re.compile(r"\bKeyClient\b|\bCryptographyClient\b"), "'Key Vault Crypto User' on the vault (KeyClient)"),
    (re.compile(r"\bCertificateClient\b"), "'Key Vault Certificate User' on the vault (CertificateClient)"),
    (re.compile(r"\bServiceBus(?:Client|Sender|Receiver|AdministrationClient)\b"),
     "'Azure Service Bus Data Sender' / 'Data Receiver' on the namespace"),
    (re.compile(r"\bEventHub(?:ProducerClient|ConsumerClient|Client)\b"),
     "'Azure Event Hubs Data Sender' / 'Data Receiver' on the namespace"),
    (re.compile(r"\bCosmosClient\b"), "the 'Cosmos DB Built-in Data Contributor' data-plane role on the account"),
    (re.compile(r"\b(?:SqlConnection|pyodbc|SQLServerDataSource|mssql)\b"),
     "a database user for the identity (CREATE USER [identity] FROM EXTERNAL PROVIDER) with the same roles"),
    (re.compile(r"\b(?:LogsQueryClient|MetricsQueryClient)\b"), "'Log Analytics Reader' / 'Monitoring Reader'"),
    (re.compile(r"\b(?:ConfigurationClient|AzureAppConfigurationClient|AppConfigurationClient)\b"),
     "'App Configuration Data Reader' on the store"),
    (re.compile(r"\bSearchClient\b"), "'Search Index Data Reader' / 'Contributor' on the search service"),
    (re.compile(r"\bContainerRegistryClient\b"), "'AcrPull' on the registry"),
    (re.compile(r"\bGraphServiceClient\b"), "the same Microsoft Graph application permissions (app roles) on the identity"),
    (re.compile(r"\b\w+ManagementClient\b|\bArmClient\b"), "the Azure RBAC roles the service principal has on the subscription / resource groups"),
]
_APP_RULES = {"APP-001", "APP-002", "APP-003", "APP-007", "APP-008", "APP-009"}


def _logical_lines(ctx: FileContext, join: bool):
    n, total = 1, len(ctx.lines)
    while n <= total:
        start, text = n, ctx.lines[n - 1]
        if join:
            while _CONTINUED.search(text) and n < total and n - start < 30:
                n += 1
                text = text.rstrip().rstrip("\\`^") + " " + ctx.lines[n - 1].strip()
        yield start, n, text
        n += 1


def _run_line_rules(ctx: FileContext, result: FileResult) -> None:
    if not _PREFILTER.search(ctx.text):
        return
    markdown = _markdown_lines(ctx.lines) if ctx.kind == NOTEBOOK and ctx.line_map is None else set()
    join = ctx.kind in SCRIPTS or ctx.kind in (YAML, DOCS, TEXT)
    for start, end, text in _logical_lines(ctx, join):
        if start in markdown or is_comment(text, ctx.kind) or not _PREFILTER.search(text):
            continue
        for r in _LINE_RULES:
            if ctx.kind not in r.kinds:
                continue
            m = r.pattern.search(text)
            if not m:
                continue
            if ctx.claimed(start) and r.id not in ALWAYS:
                continue
            extra = r.extract(m, text, ctx, start) if r.extract else {}
            if extra is None:
                continue
            group = extra.pop("group", r.group)
            f = make(ctx, r.id, start, end, group=group, **extra)
            if group in _ENV_GROUPS:
                window = "\n".join(ctx.line_text(k) for k in range(max(1, start - 6), end + 7))
                f.client_ids = _unique(f.client_ids + client_ids_in(window))
                f.tenant_ids = _unique(f.tenant_ids + tenant_ids_in(window))
            if not ctx.component_at(start) and ctx.kind in CODE:
                symbol = enclosing_symbol(ctx, start)
                f.component = f"{ctx.path}: {symbol}" if symbol else ctx.path
            elif not f.component:
                f.component = ctx.path
            result.findings.append(f)


# ---------------------------------------------------------------------------------------------------- merging

_GENERIC_FOLLOW_UPS = {"Delete the client secret from the secret scope and its Key Vault once nothing reads it."}


def _priority(f: Finding) -> int:
    rid = f.rule_id.split(",")[0].strip()
    r = RULES[rid]
    if r.detector != "line":
        return 10
    return PRIORITY.get(rid, 50)


def _merged_status(statuses: set[str]) -> str:
    if MIGRATED in statuses and (NEEDS in statuses or PARTIAL in statuses):
        return PARTIAL
    if NEEDS in statuses:
        return NEEDS
    if PARTIAL in statuses:
        return PARTIAL
    return MIGRATED


def _absorb(primary: Finding, other: Finding) -> None:
    ids = [i.strip() for i in primary.rule_id.split(",")] + [i.strip() for i in other.rule_id.split(",")]
    primary.rule_id = ", ".join(dict.fromkeys(ids))
    primary.line = min(primary.line, other.line)
    primary.end_line = max(primary.end_line, other.end_line)
    primary.status = _merged_status({primary.status, other.status})
    for attr in ("client_ids", "tenant_ids", "secret_refs", "follow_ups", "notes", "depends_on"):
        setattr(primary, attr, _unique(getattr(primary, attr) + getattr(other, attr)))
    rotate = [n for n in primary.notes if "rotate" in n]
    if len(rotate) > 1:  # one warning about a written secret is enough
        primary.notes = [n for n in primary.notes if "rotate" not in n] + rotate[:1]
    if any(x.startswith(("Delete key '", "Delete secret '")) for x in primary.follow_ups):
        primary.follow_ups = [x for x in primary.follow_ups if x not in _GENERIC_FOLLOW_UPS]
    if not primary.sp_label and other.sp_label:
        primary.sp_label = other.sp_label
    if not primary.credential and other.credential:
        primary.credential = other.credential


def _same_group(a: str, b: str) -> bool:
    """Group keys "family:detail" match when the family is the same and the details agree (or one is unknown)."""
    if not a or not b:
        return False
    fa, _, da = a.partition(":")
    fb, _, db = b.partition(":")
    return fa == fb and (da == db or not da or not db)


def merge_findings(ctx: FileContext, findings: list[Finding]) -> list[Finding]:
    findings = sorted(findings, key=lambda f: (f.line, _priority(f)))
    out: list[Finding] = []
    for f in findings:
        target = None
        for g in reversed(out[-12:]):
            same_line = g.line == f.line or (g.line <= f.line <= g.end_line and (
                f.rule_id in ALWAYS or RULES[f.rule_id.split(',')[0]].detector == "line"))
            same_group = _same_group(f.group, g.group) and f.line - g.end_line <= 12
            if (same_line or same_group) and (f.rule_id in ALWAYS or (g.status == MIGRATED) == (f.status == MIGRATED)):
                target = g
                break
        if target is None:
            out.append(f)
            continue
        if _priority(f) < _priority(target):  # the new finding becomes the primary one
            _absorb(f, target)
            out[out.index(target)] = f
            target = f
        else:
            _absorb(target, f)
        target.code = ctx.snippet(target.line, target.end_line)
    return out


def apply_dual_path(findings: list[Finding]) -> None:
    evidence = [f for f in findings if f.status == MIGRATED and RULES[f.rule_id.split(",")[0]].evidence]
    if not evidence:
        return
    ev = evidence[0]
    for f in findings:
        if f.status == NEEDS and RULES[f.rule_id.split(",")[0]].dual_path:
            f.status = PARTIAL
            f.notes.append(f"This file already uses a managed identity (line {ev.line}: {ev.auth}). Finish the "
                           "migration by removing the service principal path.")


def _role_hints(ctx: FileContext, findings: list[Finding]) -> None:
    targets = [f for f in findings if f.status != MIGRATED and set(f.rule_id.replace(" ", "").split(",")) & _APP_RULES]
    if not targets:
        return
    roles = [role for pattern, role in _SDK_ROLES if pattern.search(ctx.text)]
    if not roles:
        return
    text = "Give the managed identity the access the service principal has here: " + "; ".join(roles) + "."
    for f in targets:
        f.follow_ups.insert(0, text)


# ---------------------------------------------------------------------------------------------------- one file

def scan_text(path: str, text: str) -> FileResult:
    kind = kind_of(path) or TEXT
    result = FileResult()
    category = _DEFAULT_CATEGORY.get(kind, OTHER)
    line_map = None
    head = text[:400]
    if kind == NOTEBOOK:  # .ipynb
        extracted = _ipynb(text)
        if extracted is None:
            kind, category = JSON, CONFIG
        else:
            text, line_map, dbx = extracted
            category = DATABRICKS if (dbx or _SPARK_MARKERS.search(text) or _DBX_PATH.search(path)) else APPCODE
    elif kind in (PYTHON, SCALA, SQL, GENERIC) and _NOTEBOOK_HEADER.match(head):
        kind, category = NOTEBOOK, DATABRICKS
    elif kind in (PYTHON, SCALA) and _SPARK_MARKERS.search(text):
        category = DATABRICKS
    if posixpath.basename(path).lower() == ".databrickscfg":
        category = DATABRICKS
    ctx = FileContext(path=path, kind=kind, text=text, category=category, line_map=line_map)
    if kind == NOTEBOOK:
        databricks.notebook_component(ctx)
        if category != DATABRICKS:
            ctx.category = category
            ctx.component = f"Notebook: {posixpath.splitext(path)[0]}"
    _structural(ctx, result)
    _run_line_rules(ctx, result)
    findings = merge_findings(ctx, result.findings)
    apply_dual_path(findings)
    _role_hints(ctx, findings)
    for f in findings:
        f.line, f.end_line = ctx.file_line(f.line), ctx.file_line(f.end_line)
        if f.end_line < f.line:
            f.end_line = f.line
    result.findings = findings
    result.facts["category"] = ctx.category
    result.facts["kind"] = kind
    return result


def _structural(ctx: FileContext, result: FileResult) -> None:
    kind, name = ctx.kind, posixpath.basename(ctx.path).lower()
    try:
        if kind == JSON:
            doc = parse_json(ctx.text)
            handled = adf.detect(doc, ctx, result)
            if iac.is_arm(doc):
                iac.detect_arm(doc, ctx, result)
                handled = True
            handled = handled or databricks.detect_json(doc, ctx, result) or cicd.detect_classic(doc, ctx, result)
            if not handled:
                config.detect(ctx, result)
        elif kind == YAML:
            docs = parse_yaml(ctx.text)
            handled = False
            for doc in docs:
                if cicd.is_github_workflow(ctx.path, doc):
                    cicd.detect_github(doc, ctx, result)
                    handled = True
                elif databricks.is_bundle(doc):
                    databricks.detect_bundle(doc, ctx, result)
                    handled = True
                elif cicd.is_azure_pipeline(ctx.path, doc):
                    cicd.detect_azure_pipeline(doc, ctx, result)
                    handled = True
            if not handled:
                config.detect(ctx, result)
        elif kind == TERRAFORM:
            if name.endswith((".tfvars", ".hcl")) and not name.endswith(".tf.hcl"):
                config.detect(ctx, result)
            else:
                iac.detect_terraform(ctx, result)
        elif kind == BICEP:
            if name.endswith(".bicepparam"):
                config.detect(ctx, result)
            else:
                iac.detect_bicep(ctx, result)
        elif kind in (CONFIGFILE, DOCKERFILE):
            config.detect(ctx, result)
    except ParseError as exc:
        result.notes.append(f"Read as plain text only: {exc}")
        if kind in (JSON, YAML):
            config.detect(ctx, result)
    except RecursionError:
        result.notes.append("Read as plain text only: the file is nested too deeply to parse")
