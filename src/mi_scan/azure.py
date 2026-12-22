"""Minimal, read-only Azure DevOps REST client (adapted from DDF-Scan).

* ``AzureCatalog``: projects, repositories, branches and service connections of one organization.
* ``discover_organizations``: the organizations the signed-in user can see.

Only GET requests are issued, to dev.azure.com and (for organization discovery) app.vssps.visualstudio.com.
Nothing in Azure DevOps is ever changed.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Iterator
from urllib.parse import quote

import httpx

from mi_scan import APP_SLUG, __version__

log = logging.getLogger(__name__)


class AzureApiError(RuntimeError):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


# Azure DevOps organization names: letters, digits, '-', '_', '.'; at most 50 characters.
ORG_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,49}$")
# Project / repository names: no control characters, at most 256 characters (Azure's limits are lower).
_NAME_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,256}$")


def valid_org(name: str | None) -> bool:
    return bool(name) and bool(ORG_NAME_RE.match(name))  # type: ignore[arg-type]


def valid_name(name: str | None) -> bool:
    return bool(name) and bool(_NAME_RE.match(name)) and name.strip() == name  # type: ignore[union-attr]


def repo_url_for(org: str, project: str, repo: str) -> str:
    """Canonical Azure Repos clone URL for an organization/project/repository triple."""
    return f"https://dev.azure.com/{quote(org, safe='')}/{quote(project, safe='')}/_git/{quote(repo, safe='')}"


def file_link(repo_url: str, path: str, branch: str, line: int | None = None, end_line: int | None = None) -> str:
    """Link to a file (and line range) on a branch in the Azure Repos web UI."""
    params = [f"path={quote('/' + path.lstrip('/'), safe='/')}", f"version=GB{quote(branch, safe='')}"]
    if line:
        params += [f"line={line}", f"lineEnd={end_line or line}", "lineStartColumn=1", "lineEndColumn=1", "lineStyle=plain"]
    params.append("_a=contents")
    return f"{repo_url}?{'&'.join(params)}"


class _AzureHttp:
    """Shared read-only transport: auth, API-version fallback, sign-in detection, paging."""

    scope_hint = "Code (Read)"

    def __init__(self, token: str | None, timeout: int = 30, verify: bool = True):
        self.api_version = "7.1"
        headers = {"Accept": "application/json", "User-Agent": f"{APP_SLUG}/{__version__}"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.http = httpx.Client(timeout=timeout, verify=verify, follow_redirects=False, headers=headers)

    def close(self) -> None:
        self.http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _get(self, url: str, params: dict[str, Any] | None = None) -> tuple[Any, httpx.Headers]:
        query = dict(params or {})
        query.setdefault("api-version", self.api_version)
        try:
            resp = self.http.get(url, params=query)
        except httpx.HTTPError as exc:
            raise AzureApiError(f"Network error calling Azure DevOps: {exc.__class__.__name__}") from exc
        if resp.status_code == 400 and "api-version" in resp.text.lower() and self.api_version != "6.0":
            self.api_version = "6.0"  # older Azure DevOps Server
            return self._get(url, {k: v for k, v in query.items() if k != "api-version"})
        ctype = resp.headers.get("content-type", "")
        if resp.status_code in (401, 403) or resp.status_code == 203 or 300 <= resp.status_code < 400:
            raise AzureApiError(
                "Azure DevOps refused the request (authentication or permission). "
                f"Sign in with Microsoft Entra ID or the Azure CLI; the account needs {self.scope_hint} access.",
                resp.status_code,
            )
        if resp.status_code == 404:
            raise AzureApiError("Not found in Azure DevOps (check the organization, project, repository and branch).", 404)
        if resp.status_code >= 400:
            raise AzureApiError(f"Azure DevOps API error HTTP {resp.status_code}", resp.status_code)
        if "json" not in ctype:
            raise AzureApiError("Azure DevOps returned a non-JSON response (likely a sign-in page).", resp.status_code)
        return resp.json(), resp.headers

    def _paged_token(self, url: str, params: dict[str, Any], limit: int) -> Iterator[dict]:
        token = None
        count = 0
        while True:
            query = dict(params)
            if token:
                query["continuationToken"] = token
            data, headers = self._get(url, query)
            items = data.get("value", []) if isinstance(data, dict) else []
            for item in items:
                yield item
                count += 1
                if count >= limit:
                    return
            token = headers.get("x-ms-continuationtoken")
            if not token or not items:
                return


def _project_row(item: dict) -> dict:
    return {
        "id": item.get("id"),
        "name": item.get("name") or "",
        "description": (item.get("description") or "")[:300],
        "visibility": item.get("visibility") or "private",
    }


def _short_branch(ref: str | None) -> str | None:
    if not ref:
        return None
    return ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ref


def _repo_row(item: dict) -> dict:
    project = item.get("project") or {}
    default = item.get("defaultBranch") or ""
    return {
        "id": item.get("id"),
        "name": item.get("name") or "",
        "project": project.get("name") or "",
        "default_branch": _short_branch(default),
        "size": item.get("size"),
        "disabled": bool(item.get("isDisabled")),
        "web_url": item.get("webUrl"),
        # An empty repository has no default branch and size 0: nothing to scan yet.
        "empty": not default and not item.get("size"),
    }


def service_connection_auth(endpoint: dict) -> dict:
    """How an Azure Pipelines service connection signs in, without any secret: kind is secret, certificate,
    wif (workload identity federation), msi (managed identity) or other."""
    auth = endpoint.get("authorization") or {}
    params = auth.get("parameters") or {}
    data = endpoint.get("data") or {}
    scheme = str(auth.get("scheme") or "")
    low = scheme.lower()
    if low == "workloadidentityfederation":
        identity = str(data.get("identityType") or "")
        kind, label = "wif", "Workload identity federation" + (" (managed identity)" if identity.lower() == "managedidentity" else "")
    elif low == "managedserviceidentity":
        kind, label = "msi", "Managed identity"
    elif low == "serviceprincipal":
        if str(params.get("authenticationType") or "").lower() == "spncertificate":
            kind, label = "certificate", "Service principal certificate"
        else:
            kind, label = "secret", "Service principal secret"
    else:
        kind, label = "other", scheme or "Unknown"
    return {
        "id": endpoint.get("id"),
        "name": endpoint.get("name") or "",
        "type": endpoint.get("type") or "",
        "scheme": scheme,
        "kind": kind,
        "label": label,
        "client_id": (str(params.get("serviceprincipalid") or "").lower() or None),
        "tenant_id": (str(params.get("tenantid") or "").lower() or None),
        "creation_mode": data.get("creationMode"),
    }


class AzureCatalog(_AzureHttp):
    """Projects, repositories, branches and service connections of one Azure DevOps Services organization."""

    scope_hint = "Project and Team (Read) and Code (Read)"

    def __init__(self, org: str, token: str | None, timeout: int = 30, verify: bool = True):
        if not valid_org(org):
            raise ValueError("Invalid Azure DevOps organization name.")
        super().__init__(token, timeout, verify)
        self.org = org
        self.base = f"https://dev.azure.com/{quote(org, safe='')}"

    def projects(self, limit: int = 5000) -> list[dict]:
        rows = [_project_row(item) for item in
                self._paged_token(f"{self.base}/_apis/projects", {"$top": 500, "stateFilter": "wellFormed"}, limit)]
        return sorted(rows, key=lambda r: r["name"].lower())

    def repositories(self, project: str | None = None) -> list[dict]:
        """Repositories of one project, or of every project the user can read when ``project`` is None."""
        if project is None:
            url = f"{self.base}/_apis/git/repositories"
        else:
            if not valid_name(project):
                raise ValueError("Invalid project name.")
            url = f"{self.base}/{quote(project, safe='')}/_apis/git/repositories"
        data, _ = self._get(url)
        items = data.get("value", []) if isinstance(data, dict) else []
        rows = [_repo_row(item) for item in items if isinstance(item, dict)]
        return sorted(rows, key=lambda r: (r["project"].lower(), r["name"].lower()))

    def repository(self, project: str, repo: str) -> dict:
        if not valid_name(project) or not valid_name(repo):
            raise ValueError("Invalid project or repository name.")
        data, _ = self._get(f"{self.base}/{quote(project, safe='')}/_apis/git/repositories/{quote(repo, safe='')}")
        return _repo_row(data if isinstance(data, dict) else {})

    def branches(self, project: str, repo: str, limit: int = 5000) -> dict:
        """{"default_branch": ..., "branches": [names, default first then alphabetical]}."""
        info = self.repository(project, repo)
        url = f"{self.base}/{quote(project, safe='')}/_apis/git/repositories/{quote(repo, safe='')}/refs"
        names = [_short_branch(item.get("name")) for item in self._paged_token(url, {"filter": "heads/", "$top": 1000}, limit)]
        names = sorted({n for n in names if n}, key=str.lower)
        default = info.get("default_branch")
        if default in names:
            names.remove(default)
            names.insert(0, default)
        return {"default_branch": default, "branches": names, "disabled": info.get("disabled"), "empty": info.get("empty")}

    def service_connections(self, project: str) -> list[dict]:
        """The project's service connections and how each signs in (needs Service Connections (Read))."""
        if not valid_name(project):
            raise ValueError("Invalid project name.")
        self.scope_hint = "Service Connections (Read)"
        data, _ = self._get(f"{self.base}/{quote(project, safe='')}/_apis/serviceendpoint/endpoints")
        items = data.get("value", []) if isinstance(data, dict) else []
        return [service_connection_auth(item) for item in items if isinstance(item, dict)]


class _ProfileClient(_AzureHttp):
    scope_hint = "User Profile (Read)"


def discover_organizations(token: str | None, timeout: int = 30, verify: bool = True) -> list[str]:
    """Organizations the signed-in user belongs to."""
    if not token:
        raise AzureApiError("No Microsoft Entra sign-in is active.", 401)
    with _ProfileClient(token, timeout, verify) as client:
        profile, _ = client._get("https://app.vssps.visualstudio.com/_apis/profile/profiles/me")
        member = profile.get("id") if isinstance(profile, dict) else None
        if not member:
            raise AzureApiError("Could not identify the signed-in user.")
        data, _ = client._get("https://app.vssps.visualstudio.com/_apis/accounts", {"memberId": member})
    items = data.get("value", []) if isinstance(data, dict) else []
    names = {item.get("accountName") for item in items if isinstance(item, dict)}
    return sorted((n for n in names if valid_org(n)), key=str.lower)
