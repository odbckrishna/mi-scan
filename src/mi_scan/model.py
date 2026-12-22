"""The scan's data: change points (findings), workflows and per-repository results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

NEEDS = "Needs change"
PARTIAL = "Partially migrated"
MIGRATED = "Migrated"
STATUSES = (NEEDS, PARTIAL, MIGRATED)

SMALL, MEDIUM, LARGE, NONE = "Small", "Medium", "Large", "None"
EFFORTS = (SMALL, MEDIUM, LARGE)

DATABRICKS = "Databricks"
ADF = "ADF"
CICD = "CI-CD Pipelines"
INFRA = "Infrastructure"
APPCODE = "Application Code"
CONFIG = "Configuration"
OTHER = "Other"
CATEGORIES = (DATABRICKS, ADF, CICD, INFRA, APPCODE, CONFIG, OTHER)

REVIEW_STATUSES = ("Not started", "In progress", "Done", "Not applicable")


@dataclass
class Finding:
    """One change point: a place in a file where a service principal is used (or a managed identity already is)."""

    rule_id: str
    category: str
    path: str
    line: int
    end_line: int
    code: str  # masked
    auth: str  # "Auth type found"
    status: str
    recommendation: str
    effort: str = ""  # Small | Medium | Large | None (Migrated); set by the effort rules
    component: str = ""  # "Workflow / Component"
    client_ids: list[str] = field(default_factory=list)  # literal GUIDs or the expression that supplies the ID
    tenant_ids: list[str] = field(default_factory=list)
    sp_label: str = ""  # how the identity is named when there is no literal client ID (service connection, variable)
    credential: str = ""  # secret | certificate | federated | managed-identity | token | unknown
    secret_refs: list[str] = field(default_factory=list)  # where the secret lives (Key Vault secret, secret scope key)
    follow_ups: list[str] = field(default_factory=list)  # role assignments, clean-up
    depends_on: list[str] = field(default_factory=list)
    used_by: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    repo: str = ""
    branch: str = ""
    link: str = ""
    group: str = ""  # findings with the same group key in one file are merged into one change point
    service_connection: str = ""  # name or id of an Azure DevOps service connection (CICD-001)

    @property
    def lines(self) -> str:
        return str(self.line) if self.end_line <= self.line else f"{self.line}-{self.end_line}"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["lines"] = self.lines
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)


@dataclass
class Workflow:
    """A workflow (job, pipeline, trigger) or a component it uses (linked service, notebook, template)."""

    kind: str  # e.g. "Databricks job", "ADF pipeline", "ADF linked service", "Azure Pipeline"
    name: str
    path: str
    line: int
    category: str
    is_workflow: bool = True  # False for components (linked services, templates, notebooks)
    depends_on: list[str] = field(default_factory=list)  # labels of other workflows/components
    used_by: list[str] = field(default_factory=list)
    refs: list[tuple[str, str]] = field(default_factory=list)  # unresolved (kind, name) references, resolved later
    repo: str = ""
    branch: str = ""
    link: str = ""
    end_line: int = 0

    @property
    def label(self) -> str:
        return f"{self.kind}: {self.name}"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["label"] = self.label
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "Workflow":
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        known["refs"] = [tuple(r) for r in known.get("refs", [])]
        return cls(**known)


@dataclass
class Target:
    """One repository and branch to scan."""

    url: str
    branch: str
    provider: str = "azure"  # azure | local | folder
    organization: str | None = None
    project: str | None = None
    repository: str = ""
    path: str | None = None
    web_url: str | None = None

    @property
    def display(self) -> str:
        return f"{self.project}/{self.repository}" if self.project else self.repository

    def to_dict(self) -> dict:
        return asdict(self) | {"display": self.display}

    @classmethod
    def from_dict(cls, data: dict) -> "Target":
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)


@dataclass
class RepoResult:
    target: Target
    status: str = "queued"  # queued | cloning | scanning | done | failed
    message: str = ""
    error: str = ""
    commit: str = ""
    files_total: int = 0
    files_scanned: int = 0
    bytes_scanned: int = 0
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (path, reason)
    skipped_count: int = 0
    findings: list[Finding] = field(default_factory=list)
    workflows: list[Workflow] = field(default_factory=list)
    service_connections: dict[str, dict] = field(default_factory=dict)  # name/id -> auth summary (from Azure DevOps)
    notes: list[str] = field(default_factory=list)
    started: float = 0.0
    finished: float = 0.0

    @property
    def name(self) -> str:
        return self.target.display

    @property
    def duration(self) -> float:
        return max(0.0, self.finished - self.started) if self.finished and self.started else 0.0

    def to_dict(self, light: bool = False) -> dict:
        data = {
            "target": self.target.to_dict(), "status": self.status, "message": self.message, "error": self.error,
            "commit": self.commit, "files_total": self.files_total, "files_scanned": self.files_scanned,
            "bytes_scanned": self.bytes_scanned, "skipped_count": self.skipped_count, "notes": self.notes,
            "started": self.started, "finished": self.finished, "change_points": len(self.findings),
        }
        if not light:
            data["skipped"] = [list(s) for s in self.skipped]
            data["findings"] = [f.to_dict() for f in self.findings]
            data["workflows"] = [w.to_dict() for w in self.workflows]
            data["service_connections"] = self.service_connections
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "RepoResult":
        result = cls(target=Target.from_dict(data["target"]))
        for key in ("status", "message", "error", "commit", "files_total", "files_scanned", "bytes_scanned",
                    "skipped_count", "notes", "started", "finished", "service_connections"):
            if key in data:
                setattr(result, key, data[key])
        result.skipped = [tuple(s) for s in data.get("skipped", [])]
        result.findings = [Finding.from_dict(f) for f in data.get("findings", [])]
        result.workflows = [Workflow.from_dict(w) for w in data.get("workflows", [])]
        return result
