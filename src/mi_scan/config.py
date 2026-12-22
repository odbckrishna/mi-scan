"""Runtime settings, read from environment variables (12-factor style).

Every variable starts with MI_. The sign-in variables also accept DDF-Scan's names (DDF_AZURE_CLIENT_ID,
DDF_AZURE_TENANT_ID, ...) so a team that already registered an app for DDF-Scan can reuse it.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_ALLOWED_HOSTS = "dev.azure.com,*.visualstudio.com"
# Folders that hold third-party or generated code: never scanned (listed as skipped in the workbook).
DEFAULT_SKIP_DIRS = (
    "node_modules,bower_components,vendor,dist,.venv,venv,site-packages,__pycache__,.terraform,.tox,.gradle,"
    ".mypy_cache,.pytest_cache,.git,.ipynb_checkpoints"
)


def _env(*names: str, default: str | None = None) -> str | None:
    """The first of the variables that is set and not blank."""
    for name in names:
        value = os.environ.get(name)
        if value is not None and value.strip():
            return value.strip()
    return default


def _env_bool(*names: str, default: bool = False) -> bool:
    value = _env(*names)
    if value is None:
        return default
    return value.lower() in {"1", "true", "yes", "on"}


def _env_int(*names: str, default: int) -> int:
    value = _env(*names)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        return default


def _env_list(*names: str, default: str = "") -> list[str]:
    raw = _env(*names, default=default) or ""
    return [item.strip() for item in raw.split(",") if item.strip()]


@dataclass
class Settings:
    host: str = "0.0.0.0"
    port: int = 8080
    data_dir: Path = field(default_factory=lambda: Path(".mi_data"))

    # Sign-in. Access tokens are held in memory only, never written anywhere.
    azure_client_id: str | None = None
    azure_tenant_id: str = "organizations"
    azure_redirect_uri: str | None = None
    azure_cli: bool = False  # use the Azure CLI sign-in (`az login`) of the account running MI-Scan
    azure_token: str | None = None  # set at run time (CLI, Azure Pipelines), never from a file
    azure_orgs: list[str] = field(default_factory=list)  # organizations offered in the browser (empty: discover)

    # Network guard rails: which hosts may be scanned (SSRF protection).
    allowed_hosts: list[str] = field(default_factory=lambda: DEFAULT_ALLOWED_HOSTS.split(","))
    allow_private_hosts: bool = False
    # Local folders on the MI-Scan machine (home screen "Local folder"). Off by default.
    allow_local: bool = False
    local_roots: list[Path] = field(default_factory=list)

    # Scanning.
    workers: int = 3
    clone_timeout: int = 900
    http_timeout: int = 30
    verify_tls: bool = True
    keep_clones: bool = False
    max_file_bytes: int = 5_000_000
    max_repo_bytes: int = 500_000_000
    skip_dirs: list[str] = field(default_factory=lambda: DEFAULT_SKIP_DIRS.split(","))
    # Read each Azure Pipelines service connection's sign-in type (GET, read-only) to tell secrets from
    # workload identity federation. Needs Service Connections (Read); without it the type is "not verified".
    lookup_service_connections: bool = True

    # Effort estimation: a YAML file with the size rules and day weights (default: the bundled effort.yaml).
    effort_config: Path | None = None

    # Web app.
    basic_auth: str | None = None
    demo: bool = False

    @classmethod
    def from_env(cls) -> "Settings":
        effort = _env("MI_EFFORT_CONFIG")
        return cls(
            host=_env("MI_HOST", default="0.0.0.0") or "0.0.0.0",
            port=_env_int("MI_PORT", default=8080),
            data_dir=Path(_env("MI_DATA_DIR", default=".mi_data") or ".mi_data"),
            azure_client_id=_env("MI_AZURE_CLIENT_ID", "DDF_AZURE_CLIENT_ID"),
            azure_tenant_id=_env("MI_AZURE_TENANT_ID", "DDF_AZURE_TENANT_ID", default="organizations") or "organizations",
            azure_redirect_uri=_env("MI_AZURE_REDIRECT_URI", "DDF_AZURE_REDIRECT_URI"),
            azure_cli=_env_bool("MI_AZURE_CLI", "DDF_AZURE_CLI"),
            azure_orgs=_env_list("MI_AZURE_ORGS", "DDF_AZURE_ORGS"),
            allowed_hosts=[h.lower() for h in _env_list("MI_ALLOWED_HOSTS", default=DEFAULT_ALLOWED_HOSTS)],
            allow_private_hosts=_env_bool("MI_ALLOW_PRIVATE_HOSTS"),
            allow_local=_env_bool("MI_ALLOW_LOCAL"),
            local_roots=[Path(p) for p in _env_list("MI_LOCAL_ROOTS")],
            workers=max(1, _env_int("MI_WORKERS", default=3)),
            clone_timeout=_env_int("MI_CLONE_TIMEOUT", default=900),
            http_timeout=_env_int("MI_HTTP_TIMEOUT", default=30),
            verify_tls=_env_bool("MI_VERIFY_TLS", default=True),
            keep_clones=_env_bool("MI_KEEP_CLONES"),
            max_file_bytes=_env_int("MI_MAX_FILE_BYTES", default=5_000_000),
            max_repo_bytes=_env_int("MI_MAX_SCAN_BYTES", default=500_000_000),
            skip_dirs=_env_list("MI_SKIP_DIRS", default=DEFAULT_SKIP_DIRS),
            lookup_service_connections=_env_bool("MI_LOOKUP_SERVICE_CONNECTIONS", default=True),
            effort_config=Path(effort) if effort else None,
            basic_auth=_env("MI_BASIC_AUTH"),
            demo=_env_bool("MI_DEMO"),
        )

    @property
    def db_path(self) -> Path:
        return self.data_dir / "mi_scan.sqlite3"

    @property
    def work_dir(self) -> Path:
        return self.data_dir / "work"
