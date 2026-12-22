"""Parse and validate repository URLs and local folders (adapted from DDF-Scan).

Supports:
  * Azure DevOps Services   https://dev.azure.com/{org}/{project}/_git/{repo}
                            https://{org}@dev.azure.com/{org}/{project}/_git/{repo}
                            https://{org}.visualstudio.com/[DefaultCollection/]{project}/_git/{repo}
  * Azure DevOps Server     https://{server}/[tfs/]{collection}/{project}/_git/{repo}
  * A folder on this machine, when MI_ALLOW_LOCAL is set (a git repository, or any folder as it is on disk).

A URL copied from the browser may carry the branch (?version=GBmain); it is offered as the branch.
The host allow-list and private-address check stop the scanner from reaching internal services (SSRF).
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from mi_scan.config import Settings

WORKING_FOLDER = "(working folder)"  # the "branch" of a local folder scanned as it is on disk


class RepoUrlError(ValueError):
    """The URL or folder is malformed or not allowed."""


@dataclass
class RepoRef:
    url: str
    clone_url: str
    host: str
    provider: str  # azure | local (a git repository on disk) | folder (plain folder)
    repository: str
    organization: str | None = None
    project: str | None = None
    path: str | None = None  # local folders only
    branch_hint: str | None = None  # from ?version=GB<branch>
    credentials_stripped: bool = False

    @property
    def display_name(self) -> str:
        if self.project:
            return f"{self.project}/{self.repository}"
        return self.repository

    @property
    def web_url(self) -> str | None:
        """Repository page in the Azure Repos web UI (links in the workbook); None for local folders."""
        return self.url if self.provider == "azure" else None

    def to_dict(self) -> dict:
        return {"url": self.url, "host": self.host, "provider": self.provider, "organization": self.organization,
                "project": self.project, "repository": self.repository, "display_name": self.display_name,
                "path": self.path, "branch_hint": self.branch_hint}


_BRANCH_RE = re.compile(r"^(?![-/.])(?!.*(?:\.\.|//|@\{|\.lock(?:/|$)))[^\x00-\x20~^:?*\[\\\x7f]{1,250}(?<![./])$")


def valid_branch(name: str | None) -> bool:
    """A name git accepts for a branch (refs/heads/<name>); the working-folder marker too."""
    return bool(name) and (name == WORKING_FOLDER or bool(_BRANCH_RE.match(name)))  # type: ignore[arg-type]


def split_target(spec: str, settings: Settings) -> tuple[str, str | None]:
    """'<repo-url>@<branch>' (command line) -> (url, branch); the branch is None when not given.

    The branch follows the last '@' after '/_git/' (an '@' before it belongs to https://org@dev.azure.com).
    For a local folder, the part before the last '@' must be an existing folder.
    """
    spec = (spec or "").strip()
    marker = spec.lower().find("/_git/")
    if marker >= 0:
        at = spec.rfind("@")
        if at > marker:
            return spec[:at], spec[at + 1:] or None
        return spec, None
    at = spec.rfind("@")
    if at > 0 and Path(spec[:at]).is_dir():
        return spec[:at], spec[at + 1:] or None
    return spec, None


def parse_repo_url(raw: str, settings: Settings, check_host: bool = True) -> RepoRef:
    raw = (raw or "").strip()
    if not raw:
        raise RepoUrlError("Enter a repository URL.")
    if len(raw) > 2048:
        raise RepoUrlError("URL is too long.")
    if any(ord(ch) < 32 for ch in raw):
        raise RepoUrlError("URL contains control characters.")
    if settings.allow_local:
        local = _parse_local(raw, settings)
        if local is not None:
            return local
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme != "https":
        if scheme in {"ssh", "git", "file", "http"} or raw.startswith("git@"):
            raise RepoUrlError("Only https:// Azure DevOps URLs are supported (SSH, git://, http:// and file:// are blocked).")
        raise RepoUrlError("Enter a full Azure DevOps URL, e.g. https://dev.azure.com/org/project/_git/repo")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise RepoUrlError("URL has no host.")
    try:
        port = parts.port
    except ValueError as exc:
        raise RepoUrlError("URL has an invalid port.") from exc
    netloc = host if port in (None, 443) else f"{host}:{port}"
    segs = [s for s in parts.path.split("/") if s]
    if any(s in {".", ".."} for s in segs):
        raise RepoUrlError("URL path may not contain '.' or '..' segments.")
    if "_git" not in segs:
        raise RepoUrlError("Not an Azure Repos URL: expected https://dev.azure.com/{organization}/{project}/_git/{repository}")
    if check_host:
        validate_host(host, settings)
    ref = _parse_azure(host, netloc, segs)
    ref.credentials_stripped = bool(parts.password)
    version = parse_qs(parts.query).get("version", [""])[0]
    if version.startswith("GB") and valid_branch(version[2:]):
        ref.branch_hint = version[2:]
    return ref


def _parse_azure(host: str, netloc: str, segs: list[str]) -> RepoRef:
    i = segs.index("_git")
    if i + 1 >= len(segs):
        raise RepoUrlError("Azure Repos URL is missing the repository name after /_git/.")
    repo_enc = segs[i + 1]
    if repo_enc.lower().endswith(".git"):
        repo_enc = repo_enc[:-4]
    prefix = segs[:i]
    if host == "dev.azure.com":
        if len(prefix) == 2:
            org_enc, project_enc = prefix
        elif len(prefix) == 1:
            org_enc, project_enc = prefix[0], repo_enc
        else:
            raise RepoUrlError("Expected https://dev.azure.com/{organization}/{project}/_git/{repository}.")
        collection = f"https://dev.azure.com/{org_enc}"
    elif host.endswith(".visualstudio.com"):
        org_enc = host.split(".")[0]
        rest = [p for p in prefix if p.lower() != "defaultcollection"]
        has_dc = len(rest) != len(prefix)
        if len(rest) > 1:
            raise RepoUrlError("Expected https://{org}.visualstudio.com/{project}/_git/{repository}.")
        project_enc = rest[0] if rest else repo_enc
        collection = f"https://{netloc}" + ("/DefaultCollection" if has_dc else "")
    else:  # Azure DevOps Server (on-premises): https://server/[tfs/]Collection/Project/_git/Repo
        if len(prefix) >= 2:
            project_enc, coll_segs = prefix[-1], prefix[:-1]
        elif len(prefix) == 1:
            project_enc, coll_segs = repo_enc, prefix
        else:
            raise RepoUrlError("Expected https://{server}/{collection}/{project}/_git/{repository}.")
        org_enc = coll_segs[-1]
        collection = f"https://{netloc}/" + "/".join(coll_segs)
    clone_url = f"{collection}/{project_enc}/_git/{repo_enc}"
    return RepoRef(url=clone_url, clone_url=clone_url, host=host, provider="azure", repository=unquote(repo_enc),
                   organization=unquote(org_enc), project=unquote(project_enc))


# ---------------------------------------------------------------------------------------- local folders


def _parse_local(raw: str, settings: Settings) -> RepoRef | None:
    try:
        path = _local_path(raw)
        if path is None or not path.is_dir():
            return None
    except (OSError, RepoUrlError):
        return None
    return _local_ref(path, settings)


def parse_local_folder(raw: str, settings: Settings) -> RepoRef:
    """The home screen's "Local folder": a full path to a folder on the machine running MI-Scan. Only read."""
    if not settings.allow_local:
        raise RepoUrlError("Local folder scanning is turned off on this server. "
                           "Start MI-Scan with `uv run mi-scan serve --allow-local` or set MI_ALLOW_LOCAL=1.")
    raw = (raw or "").strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":  # "Copy as path" in Windows Explorer adds quotes
        raw = raw[1:-1].strip()
    if not raw:
        raise RepoUrlError("Enter the full path of a folder.")
    if len(raw) > 4096 or any(ord(ch) < 32 for ch in raw):
        raise RepoUrlError("Invalid path.")
    path = _local_path(raw)
    if path is None or not path.is_absolute():
        example = r"C:\code\my-repo" if os.name == "nt" else "/home/me/code/my-repo"
        raise RepoUrlError(f"Enter the full path of a folder, e.g. {example}")
    _check_roots(Path(os.path.abspath(path)), settings)
    try:
        if not path.is_dir():
            raise RepoUrlError(f"Folder not found: {path}")
    except OSError as exc:
        raise RepoUrlError(f"Cannot open {path}: {exc.strerror or exc}") from exc
    return _local_ref(path, settings)


def _local_path(raw: str) -> Path | None:
    """Network (UNC) paths are refused: on Windows, opening one sends the server's credentials to that host."""
    if raw.lower().startswith(("https:", "http:", "ssh:", "git@")):
        return None
    if raw.startswith(("\\\\", "//")):
        raise RepoUrlError("Network (UNC) paths are not supported. Use a folder on a local disk.")
    if raw.startswith("~"):
        raw = os.path.expanduser(raw)
    return Path(raw)


def _check_roots(path: Path, settings: Settings) -> None:
    roots = settings.local_roots
    if not roots:
        return
    for root in roots:
        try:
            base = Path(os.path.abspath(os.path.expanduser(str(root))))
            real = base.resolve()
        except OSError:
            continue
        if any(path == b or path.is_relative_to(b) for b in (base, real)):
            return
    listed = ", ".join(str(r) for r in roots)
    raise RepoUrlError(f"{path} is outside the folders this server may scan ({listed}). Set MI_LOCAL_ROOTS to change them.")


def is_git_folder(path: Path) -> bool:
    try:
        return (path / ".git").exists()
    except OSError:
        return False


def _local_ref(path: Path, settings: Settings) -> RepoRef:
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise RepoUrlError(f"Folder not found: {path}") from exc
    _check_roots(resolved, settings)  # again, after symbolic links and junctions are followed
    git = is_git_folder(resolved)
    return RepoRef(url=resolved.as_uri(), clone_url=str(resolved), host="local", provider="local" if git else "folder",
                   repository=resolved.name or str(resolved), path=str(resolved))


def validate_host(host: str, settings: Settings) -> None:
    if not any(fnmatch(host, pattern) for pattern in settings.allowed_hosts):
        raise RepoUrlError(f"Host '{host}' is not allowed. Add it to MI_ALLOWED_HOSTS to scan it.")
    if settings.allow_private_hosts:
        return
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise RepoUrlError(f"Cannot resolve host '{host}'.") from exc
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            raise RepoUrlError(f"Host '{host}' resolves to a private address ({ip}). "
                               "Set MI_ALLOW_PRIVATE_HOSTS=1 to scan an on-premises Azure DevOps Server.")
