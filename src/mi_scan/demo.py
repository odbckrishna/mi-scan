"""Demo mode: a fictitious Azure DevOps organization ("acme-demo") with three repositories and several branches.

The repositories are built as real git repositories on this computer (with `git fast-import`, no network), so a demo
scan runs exactly the code a real scan runs. Every name, identifier and "secret" is made up.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import threading
import uuid
from pathlib import Path

from mi_scan.azure import service_connection_auth
from mi_scan.config import Settings
from mi_scan.demo_content import CATALOG, SERVICE_CONNECTIONS
from mi_scan.gitops import build_env, force_rmtree
from mi_scan.model import Target

DEMO_ORG = "acme-demo"
DEMO_USER = "Demo User (acme-demo)"
DEMO_VERSION = "1"  # change it when the demo content changes: the repositories are then built again
_NS = uuid.UUID("6f1d8c4e-3b2a-4e5f-9a7b-1c2d3e4f5a6b")
_PLACEHOLDER = re.compile(r"\{\{(GUID|SECRET):([A-Za-z0-9_.-]+)\}\}")
_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_lock = threading.Lock()


def guid(label: str) -> str:
    return str(uuid.uuid5(_NS, label))


def fake_secret(label: str) -> str:
    """A made-up string in the shape of a Microsoft Entra client secret (so the masking can be seen working)."""
    digest = hashlib.sha256(f"mi-scan-demo:{label}".encode()).digest() * 2
    chars = "".join(_ALPHABET[b % len(_ALPHABET)] for b in digest)
    return f"{chars[:3]}{digest[0] % 10}Q~{chars[3:37]}"


def render(text: str) -> str:
    return _PLACEHOLDER.sub(lambda m: guid(m.group(2)) if m.group(1) == "GUID" else fake_secret(m.group(2)), text)


def _entries() -> list[tuple[str, str, dict]]:
    return [(p["project"], r["name"], r) for p in CATALOG for r in p["repos"]]


def _entry(project: str, repo: str) -> dict | None:
    for p, r, entry in _entries():
        if p.lower() == project.lower() and r.lower() == repo.lower():
            return entry
    return None


def branch_files(entry: dict, branch: str) -> dict[str, bytes]:
    base, changes = entry["branches"][branch]
    files = {path: render(text).encode("utf-8") for path, text in base.items()}
    for path, text in changes.items():
        if text is None:
            files.pop(path, None)
        else:
            files[path] = render(text).encode("utf-8")
    files.update(entry.get("binary") or {})
    return files


def _fast_import_stream(entry: dict) -> bytes:
    out = bytearray()
    when = 1765800000  # a fixed time keeps the commit IDs the same on every build
    for i, branch in enumerate(entry["branches"]):
        message = f"Demo content for {branch}\n".encode()
        out += f"commit refs/heads/{branch}\n".encode()
        out += f"committer Demo User <demo.user@acme.test> {when + i * 3600} +0000\n".encode()
        out += f"data {len(message)}\n".encode() + message
        out += b"deleteall\n"
        for path, data in sorted(branch_files(entry, branch).items()):
            out += f"M 100644 inline {path}\n".encode() + f"data {len(data)}\n".encode() + data + b"\n"
        out += b"\n"
    return bytes(out)


def demo_root(settings: Settings) -> Path:
    return settings.data_dir / "demo" / f"v{DEMO_VERSION}"


def build_repositories(settings: Settings) -> Path:
    """Build the demo repositories once (bare git repositories under the data folder) and return their folder."""
    root = demo_root(settings)
    done = root / ".complete"
    with _lock:
        if done.exists():
            return root
        if root.exists():
            force_rmtree(root)
        env = build_env(settings.work_dir / "_git", None, allow_file=True)
        for project, name, entry in _entries():
            if not entry["branches"]:
                continue
            git_dir = root / project / f"{name}.git"
            git_dir.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "init", "--bare", "--quiet", str(git_dir)], env=env, check=True,
                           capture_output=True, timeout=60)
            subprocess.run(["git", f"--git-dir={git_dir}", "fast-import", "--quiet"], env=env, check=True,
                           input=_fast_import_stream(entry), capture_output=True, timeout=120)
            subprocess.run(["git", f"--git-dir={git_dir}", "symbolic-ref", "HEAD", f"refs/heads/{entry['default']}"],
                           env=env, check=True, capture_output=True, timeout=60)
        done.write_text("ok", encoding="utf-8")
    return root


def target(settings: Settings, project: str, repo: str, branch: str) -> Target:
    entry = _entry(project, repo)
    if entry is None:
        raise ValueError(f"'{project}/{repo}' is not a demo repository.")
    root = build_repositories(settings)
    return Target(url=f"https://dev.azure.com/{DEMO_ORG}/{project}/_git/{repo}", branch=branch, provider="demo",
                  organization=DEMO_ORG, project=project, repository=repo,
                  path=str(root / project / f"{repo}.git"), web_url=None)


def default_targets(settings: Settings) -> list[Target]:
    """The scannable demo repositories on their default branches."""
    return [target(settings, p, r, e["default"]) for p, r, e in _entries() if e["branches"] and not e.get("disabled")]


def service_connections(project: str) -> list[dict]:
    rows = []
    for endpoint in SERVICE_CONNECTIONS.get(project, []):
        rendered = _render_tree(endpoint)
        rows.append(service_connection_auth(rendered))
    return rows


def _render_tree(value):
    if isinstance(value, str):
        return render(value)
    if isinstance(value, dict):
        return {k: _render_tree(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_render_tree(v) for v in value]
    return value


class DemoCatalog:
    """The demo organization, answering like AzureCatalog (projects, repositories, branches, service connections)."""

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        pass

    def projects(self) -> list[dict]:
        return [{"id": guid("project:" + p["project"]), "name": p["project"], "description": p["description"],
                 "visibility": "private"} for p in CATALOG]

    def repositories(self, project: str | None = None) -> list[dict]:
        rows = []
        for p, name, entry in _entries():
            if project and p.lower() != project.lower():
                continue
            rows.append({"id": guid(f"repo:{p}/{name}"), "name": name, "project": p,
                         "default_branch": entry["default"] if entry["branches"] else None,
                         "size": 1024 if entry["branches"] else 0, "disabled": bool(entry.get("disabled")),
                         "web_url": None, "empty": not entry["branches"]})
        return sorted(rows, key=lambda r: (r["project"].lower(), r["name"].lower()))

    def repository(self, project: str, repo: str) -> dict:
        for row in self.repositories(project):
            if row["name"].lower() == repo.lower():
                return row
        raise ValueError(f"Repository '{project}/{repo}' not found in the demo organization.")

    def branches(self, project: str, repo: str) -> dict:
        info = self.repository(project, repo)
        entry = _entry(project, repo) or {"branches": {}}
        names = sorted(entry["branches"], key=str.lower) if not info["disabled"] else []
        default = info["default_branch"]
        if default in names:
            names.remove(default)
            names.insert(0, default)
        return {"default_branch": default, "branches": names, "disabled": info["disabled"], "empty": info["empty"]}

    def service_connections(self, project: str) -> list[dict]:
        return service_connections(project)
