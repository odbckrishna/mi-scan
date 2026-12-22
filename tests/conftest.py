"""Shared fixtures: settings in a temporary data folder, one demo scan per test session, small git repositories."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from textwrap import dedent

import pytest

from mi_scan import demo
from mi_scan.config import Settings
from mi_scan.demo_content import CATALOG
from mi_scan.effort import load as load_effort
from mi_scan.engine import RunState, TokenSource, run_scan

# Made-up identifiers. Not placeholders (MI-Scan ignores GUIDs such as 00000000-... or 12345678-...).
CID = "3f2b8c1d-4e5a-4b6c-9d7e-8f9a0b1c2d3e"
TID = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
# A made-up value in the shape of a Microsoft Entra client secret, built at run time so that the repository itself
# holds nothing a secret scanner would report.
SECRET = demo.fake_secret("tests")


def text(s: str) -> str:
    """A test file's content: indentation removed, no leading blank line."""
    return dedent(s).lstrip("\n")


def rule_ids(finding) -> list[str]:
    return [r.strip() for r in finding.rule_id.split(",")]


def demo_secrets() -> set[str]:
    """Every fake secret value the demo repositories contain ({{SECRET:label}} placeholders)."""
    labels: set[str] = set()

    def walk(value) -> None:
        if isinstance(value, str):
            labels.update(re.findall(r"\{\{SECRET:([A-Za-z0-9_.-]+)\}\}", value))
        elif isinstance(value, dict):
            for v in value.values():
                walk(v)
        elif isinstance(value, (list, tuple)):
            for v in value:
                walk(v)

    walk(CATALOG)
    return {demo.fake_secret(label) for label in labels}


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(data_dir=tmp_path / "data", workers=2)


@pytest.fixture(scope="session")
def demo_run(tmp_path_factory):
    """The demo organization scanned once: (settings, run state, effort config)."""
    s = Settings(data_dir=tmp_path_factory.mktemp("demo-data"), workers=3)
    effort = load_effort()
    state = RunState(id="20261222-000000-demo00", targets=demo.default_targets(s), who=demo.DEMO_USER,
                     organization=demo.DEMO_ORG, name="Demo scan")
    run_scan(state, s, TokenSource(None), effort)
    assert state.status == "done", state.error
    return s, state, effort


def git(cwd: Path, *args: str) -> str:
    """Run git with a fixed identity, independent of the user's own git configuration."""
    out = subprocess.run(
        ["git", "-c", "user.name=MI-Scan Tests", "-c", "user.email=tests@example.invalid", "-c", "commit.gpgsign=false",
         "-c", "core.autocrlf=false", "-c", "init.defaultBranch=main", *args],
        cwd=cwd, check=True, capture_output=True, text=True)
    return out.stdout.strip()


def write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8", newline="\n")


@pytest.fixture
def local_repo(tmp_path: Path) -> Path:
    """A git repository: 'main' signs in with a client secret, 'feature/mi' with a managed identity, and the
    working folder has an uncommitted change on top of main."""
    repo = tmp_path / "lakehouse"
    repo.mkdir()
    git(repo, "init", "--quiet")
    write_files(repo, {
        "src/storage.py": text("""
            from azure.identity import ClientSecretCredential

            def client():
                cred = ClientSecretCredential(tenant_id, client_id, client_secret)
                return BlobServiceClient(account_url, credential=cred)
            """),
        "README.md": "# lakehouse\n",
    })
    git(repo, "add", "-A")
    git(repo, "commit", "--quiet", "-m", "main")
    git(repo, "checkout", "--quiet", "-b", "feature/mi")
    write_files(repo, {"src/storage.py": text("""
        from azure.identity import ManagedIdentityCredential

        def client():
            return BlobServiceClient(account_url, credential=ManagedIdentityCredential())
        """)})
    git(repo, "commit", "--quiet", "-am", "managed identity")
    git(repo, "checkout", "--quiet", "main")
    write_files(repo, {"scripts/login.sh": 'az login --service-principal -u "$ID" -p "$SECRET" --tenant "$TENANT"\n'})
    return repo
