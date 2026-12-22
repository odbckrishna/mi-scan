"""Secret masking applied to every string MI-Scan stores or shows.

A secret value is shown as its first characters and its length: ``abcd…[40 chars]`` (DDF-Scan's format).
Client, tenant and object IDs are identifiers, not secrets, and are kept in full. Masking happens before
anything is stored, so the database, the API, the dashboard, the workbook and the logs never hold a secret.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter

ELLIPSIS = "…"


def redact(value: str) -> str:
    """``abcd…[n chars]``: enough to recognise a value, never enough to use it."""
    keep = 4 if len(value) > 12 else 2
    return f"{value[:keep]}{ELLIPSIS}[{len(value)} chars]"


def fingerprint(value: str) -> str:
    """A short, one-way identifier of a secret: the same secret in two files gets the same fingerprint."""
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


# Values that name a secret rather than hold one: variables, parameters, Key Vault references, placeholders.
_REFERENCE = re.compile(
    r"""(?ix)^(?:
        [$%#@]|\{\{|\{|<|\[|\(|                                   # $(var) ${var} %VAR% #{var}# @Microsoft.KeyVault {{secrets/..}} <placeholder> [parameters()]
        (?:process\.env|os\.environ|os\.getenv|getenv|env\.|secrets\.|vars\.|var\.|local\.|data\.|module\.|
           parameters\.|variables\.|inputs\.|steps\.|matrix\.|github\.|dbutils\.|spark\.|config\.|settings\.|
           configuration\.|environment\.|system\.|context\.|self\.|this\.|props\.|args\.|params\.|options\.|opts\.)
    )""")
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
_PLACEHOLDER = re.compile(
    r"(?i)(?:example|sample|dummy|changeme|change_me|placeholder|redacted|your[_-]|xxxx|\*\*\*|<[^>]*>|todo|insert|replace[_-]?me|"
    r"^(?:null|none|nil|undefined|empty|secret|password|string|tbd|n/?a)$)")


def is_reference(value: str) -> bool:
    """A variable name, an expression or a reference to a secret store, not the secret itself."""
    v = (value or "").strip().strip("\"'")
    if not v:
        return True
    if _REFERENCE.match(v):
        return True
    if _IDENTIFIER.match(v):
        # snake_case / dotted names (client_secret, var.client_secret, settings.ClientSecret) name something;
        # a single token mixing upper case, lower case and digits is more likely a secret.
        if "." in v or "_" in v:
            return True
        classes = sum(bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]"))
        digits = sum(c.isdigit() for c in v)
        secret_like = ((len(v) >= 16 and (classes >= 3 or digits >= len(v) * 0.25))
                       or (len(v) >= 12 and classes >= 3 and digits >= 3))
        return not secret_like
    return False


def is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.search(value or ""))


# Names, not values: kebab-case, snake_case and dotted names whose parts read as words (a Key Vault secret name
# such as "storage-sp-secret", a setting name), and file paths.
_NAME_LIKE = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:[-_.][A-Za-z0-9]+)+$")
_WORD = re.compile(r"^(?:[a-z]+[0-9]*|[A-Z]+[0-9]*|[A-Z][a-z]+[0-9]*|[0-9]{1,4})$")
_PATH_LIKE = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/]|\.{1,2}[\\/]|~[\\/])|\.(?:pem|pfx|p12|crt|cer|key|json|ya?ml|txt|xml|config|properties)$",
                        re.I)


def is_name_like(value: str) -> bool:
    if _PATH_LIKE.search(value):
        return True
    if not _NAME_LIKE.match(value):
        return False
    parts = re.split(r"[-_.]", value)
    return all(_WORD.match(p) for p in parts) and sum(c.isdigit() for c in value) <= len(value) * 0.3


def looks_secret(value: str, min_len: int = 8, min_entropy: float = 2.5) -> bool:
    """A literal that is probably a real secret: long enough, varied enough, not a reference, placeholder or name."""
    v = (value or "").strip().strip("\"'")
    if len(v) < min_len or is_reference(v) or is_placeholder(v) or is_name_like(v):
        return False
    return entropy(v) >= min_entropy


# Token formats masked wherever they appear (defence in depth, from DDF-Scan's wfx_loot/mask.py).
_SECRET_PATTERNS = [
    re.compile(r"\b[a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.\-]{31,34}\b"),  # Microsoft Entra client secret
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),  # GitHub tokens
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    re.compile(r"\b[A-Za-z0-9]{76}AZDO[A-Za-z0-9]{4}\b"),  # Azure DevOps PAT (84-character format)
    re.compile(r"(?<![A-Za-z0-9])[a-z2-7]{52}(?![A-Za-z0-9])"),  # Azure DevOps PAT (legacy base32)
    re.compile(r"\bdapi[0-9a-f]{32}(?:-\d)?\b"),  # Databricks personal access token
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),  # AWS access key IDs
    re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),  # Slack
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),  # JWT (access tokens)
]
# Secrets inside connection strings and URLs: AccountKey=..., Password=...;, user:pass@host.
_CONN_SECRET = re.compile(
    r"(?i)\b(AccountKey|SharedAccessKey|AccessKey|Password|Pwd|ClientSecret|Client_Secret|SharedAccessSignature|sig)"
    r"(\s*=\s*)([^;\"'\s&<>]{3,})")
_URL_CRED = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,20}://[^\s:/@\"'<>]{1,64}:)([^\s/@\"'<>]{3,})(@)")
# key = value assignments whose key names a secret.
_ASSIGN = re.compile(
    r"""(?i)(\b[A-Za-z0-9_.\-:]*?(?:secret|password|passwd|pwd|token|api[_-]?key|private[_-]?key|access[_-]?key|credential|"""
    r"""client[_-]?key|app[_-]?key|sp[_-]?key|spn[_-]?key|principal[_-]?key)s?["']?\]?\s*(?::=|=>|[:=])\s*["']?)"""
    r"""([^\s"',;}{)(\]]{6,})""")
_CLI_SECRET = re.compile(
    r"""(?i)((?:\s|^)(?:-p|--password|--secret|-Password|-Secret|--client-secret|-ClientSecret|-ClientSecretValue|--sp-secret)"""
    r"""(?:\s+|=|:)["']?)([^\s"']{6,})""")
# Command-line secrets are masked only on sign-in commands, so -p in "mkdir -p" stays as it is.
_CLI_CONTEXT = re.compile(r"(?i)\b(?:login|Connect-AzAccount|Connect-AzureAD|Connect-MgGraph|sqlcmd|bcp|azcopy|kubelogin|credential|sshpass)\b")
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)")
_HEX40 = re.compile(r"^[0-9a-f]{40}$")


def _keep_or_redact(value: str) -> str:
    if ELLIPSIS in value or is_reference(value) or is_placeholder(value):
        return value
    return redact(value)


def _keep_or_redact_slot(value: str) -> str:
    """For a value in a password slot (Password=...; in a connection string, user:...@ in a URL): it is a secret
    unless it is plainly a reference, a placeholder or a snake_case / dotted name (password=db_password in code).
    A single word such as 'Winter2026' is a password here, not a name."""
    v = value.strip("\"'").rstrip(",)")
    named = bool(_IDENTIFIER.match(v)) and ("_" in v or "." in v)
    if ELLIPSIS in value or _REFERENCE.match(v) or is_placeholder(v) or named:
        return value
    return redact(value)


def mask_text(text: str, known: tuple[str, ...] | list[str] | set[str] = ()) -> str:
    """Mask every secret in a line or snippet: the values a rule captured (``known``) first, then known token
    formats, connection-string secrets, credentials in URLs, secret-named assignments and command-line secrets."""
    if not text:
        return text
    for value in sorted((v for v in known if v and len(v) >= 3), key=len, reverse=True):
        text = text.replace(value, redact(value))
    text = _PEM.sub("-----BEGIN PRIVATE KEY----- [masked] -----END PRIVATE KEY-----", text)
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(lambda m: m.group(0) if (_HEX40.match(m.group(0)) or ELLIPSIS in m.group(0)) else redact(m.group(0)), text)
    text = _CONN_SECRET.sub(lambda m: m.group(1) + m.group(2) + _keep_or_redact_slot(m.group(3)), text)
    text = _URL_CRED.sub(lambda m: m.group(1) + _keep_or_redact_slot(m.group(2)) + m.group(3), text)

    def assign(m: re.Match) -> str:
        value = m.group(2)
        after = m.string[m.end():m.end() + 1]
        if after == "(":  # a call such as dbutils.secrets.get(...): not a value
            return m.group(0)
        return m.group(1) + _keep_or_redact(value)

    text = _ASSIGN.sub(assign, text)
    if _CLI_CONTEXT.search(text):
        text = _CLI_SECRET.sub(lambda m: m.group(1) + _keep_or_redact(m.group(2)), text)
    return text
