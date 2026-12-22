"""Web application: a JSON API and the single-page UI (local assets only: no CDN, no external fonts).

Read-only towards Azure DevOps: every call it makes there is a GET (listing organizations, projects, repositories,
branches and service connections) or a git fetch. Access tokens stay in memory; nothing is sent to third parties.
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import logging
import mimetypes
import os
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Callable

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from mi_scan import APP_NAME, APP_TAGLINE, RULES_VERSION, __version__, demo, theme
from mi_scan.azure import AzureApiError, AzureCatalog, discover_organizations, repo_url_for, valid_name, valid_org
from mi_scan.azure_auth import ADO_SCOPE
from mi_scan.azure_cli import AzureCliCredential, account_name
from mi_scan.config import Settings
from mi_scan.effort import EffortConfig, EffortConfigError
from mi_scan.effort import load as load_effort
from mi_scan.engine import RunState, TokenSource, new_run_id
from mi_scan.gitops import GitError, build_env, open_local
from mi_scan.model import Target
from mi_scan.repo_url import (WORKING_FOLDER, RepoRef, RepoUrlError, parse_local_folder, parse_repo_url, valid_branch,
                              validate_host)
from mi_scan.rules import RULES
from mi_scan.runs import dashboard, execute, report, settings_info, stored_report, workbook
from mi_scan.store import Store

log = logging.getLogger("mi_scan")
mimetypes.add_type("image/svg+xml", ".svg")
WEB_DIR = Path(__file__).parent / "web"
MAX_TARGETS = 200
CATALOG_TTL = 300  # seconds an organization / project / repository listing is reused
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
       "connect-src 'self' https://login.microsoftonline.com; font-src 'self'; frame-ancestors 'none'; "
       "base-uri 'none'; form-action 'self'; object-src 'none'")


class TargetIn(BaseModel):
    """One repository and branch to scan: from the organization browser (org, project, repo), a pasted URL, or a
    local folder (path, only when local folders are enabled)."""

    org: str | None = Field(None, max_length=50)
    project: str | None = Field(None, max_length=256)
    repo: str | None = Field(None, max_length=256)
    url: str | None = Field(None, max_length=2048)
    path: str | None = Field(None, max_length=4096)
    branch: str = Field(..., min_length=1, max_length=250)


class RunRequest(BaseModel):
    name: str | None = Field(None, max_length=120)
    targets: list[TargetIn] = Field(..., min_length=1, max_length=MAX_TARGETS)


class ResolveRequest(BaseModel):
    url: str | None = Field(None, max_length=2048)
    path: str | None = Field(None, max_length=4096)


def css_string(text: str) -> str:
    """A CSS string literal: everything but plain letters, digits and spaces is hex-escaped. Each escape ends with a
    space, which CSS reads as the end of the escape (so a real space after it is kept)."""
    out = []
    for ch in text:
        out.append(ch if ch.isascii() and (ch.isalnum() or ch == " ") else f"\\{ord(ch):06x} ")
    return '"' + "".join(out) + '"'


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    store = Store(settings.db_path)
    try:
        effort_cfg = load_effort(str(settings.effort_config) if settings.effort_config else None)
    except EffortConfigError as exc:
        raise SystemExit(f"MI_EFFORT_CONFIG: {exc}") from exc
    run_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="mi-run")
    live: dict[str, RunState] = {}
    live_lock = threading.Lock()
    app = FastAPI(title=APP_NAME, version=__version__, docs_url="/api/docs", redoc_url=None,
                  openapi_url="/api/openapi.json")
    app.state.settings = settings
    app.state.store = store
    app.state.effort = effort_cfg
    app.state.live = live

    expected_auth = None
    if settings.basic_auth:
        expected_auth = "Basic " + base64.b64encode(settings.basic_auth.encode()).decode()

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if expected_auth and request.url.path != "/api/health":
            supplied = request.headers.get("authorization", "")
            if not secrets.compare_digest(supplied.encode(), expected_auth.encode()):
                return Response(status_code=401, headers={"WWW-Authenticate": f'Basic realm="{APP_NAME}"'})
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    # ------------------------------------------------------------------ sign-in

    az_cli = AzureCliCredential(settings.azure_tenant_id) if settings.azure_cli else None

    def signed_in_token(request: Request) -> tuple[str | None, str]:
        """The browser's Microsoft sign-in if any, else the Azure CLI sign-in (--azure-cli), else the pipeline's
        SYSTEM_ACCESSTOKEN. Returns (token, cache key)."""
        token = request.headers.get("x-azure-devops-token", "").strip()
        if token:
            if len(token) > 16_384 or any(ch.isspace() for ch in token):
                raise HTTPException(status_code=400, detail="Invalid Azure DevOps access token.")
            return token, hashlib.sha256(token.encode("utf-8")).hexdigest()
        if az_cli:
            cli_token = az_cli.try_token()
            if cli_token:
                return cli_token, "azure-cli"
        if settings.azure_token:
            return settings.azure_token, "pipeline"
        return None, "anonymous"

    def who_and_tokens(request: Request) -> tuple[str, TokenSource]:
        browser = request.headers.get("x-azure-devops-token", "").strip()
        if browser:
            token, _ = signed_in_token(request)
            return account_name(token or "") or "Microsoft sign-in user", TokenSource(lambda: token)
        if az_cli:
            status = az_cli.status()
            return status.get("account") or "Azure CLI user", TokenSource(az_cli.try_token)
        if settings.azure_token:
            pipeline_token = settings.azure_token
            who = os.environ.get("BUILD_REQUESTEDFOR") or "Azure Pipelines"
            return who, TokenSource(lambda: pipeline_token)
        try:
            return getpass.getuser(), TokenSource(None)
        except Exception:  # noqa: BLE001 - no user name on this system
            return "(not known)", TokenSource(None)

    def oauth_enabled() -> bool:
        return bool(settings.azure_client_id)

    def redirect_uri() -> str:
        return settings.azure_redirect_uri or f"http://localhost:{settings.port}/"

    def not_connected() -> str:
        if az_cli:
            return az_cli.status()["error"] or "Azure CLI sign-in unavailable."
        if oauth_enabled():
            return "Sign in with Microsoft to list your organizations, or enter an organization name."
        return ("Not connected to Azure DevOps. Run `az login`, then restart MI-Scan with `uv run mi-scan serve "
                "--azure-cli` (or set MI_AZURE_CLIENT_ID for Microsoft sign-in in the browser).")

    def browse_enabled() -> bool:
        return any(fnmatch("dev.azure.com", pattern) for pattern in settings.allowed_hosts)

    def is_demo_org(org: str | None) -> bool:
        return settings.demo and (org or "").lower() == demo.DEMO_ORG

    cache: dict[tuple, tuple[float, Any]] = {}
    cache_lock = threading.Lock()

    def cached(key: tuple, producer: Callable[[], Any], refresh: bool = False) -> Any:
        now = time.monotonic()
        with cache_lock:
            hit = cache.get(key)
            if hit and hit[0] > now and not refresh:
                return hit[1]
        value = producer()
        with cache_lock:
            cache[key] = (now + CATALOG_TTL, value)
            if len(cache) > 512:
                for k in [k for k, (exp, _) in cache.items() if exp <= now] or list(cache)[:128]:
                    cache.pop(k, None)
        return value

    def check_org(org: str) -> str:
        if not valid_org(org):
            raise HTTPException(status_code=400, detail="Invalid organization name.")
        if is_demo_org(org):
            return demo.DEMO_ORG
        if not browse_enabled():
            raise HTTPException(status_code=403, detail="dev.azure.com is not in MI_ALLOWED_HOSTS.")
        if settings.azure_orgs and org.lower() not in {o.lower() for o in settings.azure_orgs}:
            raise HTTPException(status_code=403, detail="This organization is not in MI_AZURE_ORGS.")
        return org

    def catalog_call(org: str, token: str | None, fn: Callable[[Any], Any]) -> Any:
        client = demo.DemoCatalog() if is_demo_org(org) else AzureCatalog(org, token, settings.http_timeout,
                                                                          settings.verify_tls)
        try:
            return fn(client)
        except AzureApiError as exc:
            if exc.status == 404:
                raise HTTPException(status_code=404, detail=f"Not found in organization '{org}'.") from exc
            if exc.status in (401, 403, 203) or (exc.status and 300 <= exc.status < 400):
                hint = "" if token else " " + not_connected()
                raise HTTPException(status_code=403, detail=str(exc) + hint) from exc
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            client.close()

    # ------------------------------------------------------------------ meta and sign-in configuration

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__}

    @app.get("/api/auth/config")
    def auth_config():
        return {"configured": oauth_enabled(), "client_id": settings.azure_client_id,
                "tenant_id": settings.azure_tenant_id, "redirect_uri": redirect_uri(), "scope": ADO_SCOPE}

    @app.get("/api/meta")
    def meta(request: Request):
        browser = bool(request.headers.get("x-azure-devops-token", "").strip())
        token, _ = signed_in_token(request)
        return {
            "app": APP_NAME, "tagline": APP_TAGLINE, "version": __version__, "rules_version": RULES_VERSION,
            "rules": len(RULES), "report_name": theme.REPORT_NAME, "org_name": theme.ORG_NAME,
            "azure": {
                "sso_configured": oauth_enabled(),
                "authenticated": bool(token),
                "browser_signed_in": browser,
                "account": account_name(token) if (browser and token) else None,
                "cli": ({"enabled": True, **az_cli.status(), "in_use": not browser} if az_cli else
                        {"enabled": False, "signed_in": False, "error": None, "account": None, "in_use": False}),
                "pipeline_token": bool(settings.azure_token),
                "browse_enabled": browse_enabled() or settings.demo,
                "orgs_restricted": bool(settings.azure_orgs),
                "not_connected": None if token else not_connected(),
            },
            "local_folders": {"enabled": settings.allow_local,
                              "roots": [str(r) for r in settings.local_roots] if settings.allow_local else [],
                              "windows": os.name == "nt"},
            "demo": settings.demo,
            "effort": {"days": effort_cfg.days, "partially_migrated": effort_cfg.partially_migrated,
                       "source": effort_cfg.source},
            "max_targets": MAX_TARGETS,
            "working_folder": WORKING_FOLDER,
        }

    # ------------------------------------------------------------------ organization browser

    @app.get("/api/azure/orgs")
    def azure_orgs(request: Request, refresh: bool = False):
        token, auth_key = signed_in_token(request)
        orgs: list[dict[str, str]] = []
        error = None
        if settings.demo:
            orgs.append({"name": demo.DEMO_ORG, "source": "demo"})
        if settings.azure_orgs:
            orgs += [{"name": o, "source": "config"} for o in settings.azure_orgs if valid_org(o)]
        elif not browse_enabled():
            error = "dev.azure.com is not in MI_ALLOWED_HOSTS."
        elif not token:
            error = not_connected()
        else:
            try:
                names = cached(("orgs", auth_key),
                               lambda: discover_organizations(token, settings.http_timeout, settings.verify_tls), refresh)
                orgs += [{"name": n, "source": "sso"} for n in names]
            except AzureApiError as exc:
                error = f"Organizations could not be listed ({exc}). Enter the organization name instead."
        return {"orgs": orgs, "restricted": bool(settings.azure_orgs), "authenticated": bool(token),
                "discovery_error": error, "demo": settings.demo}

    @app.get("/api/azure/projects")
    def azure_projects(request: Request, org: str, refresh: bool = False):
        org = check_org(org)
        token, auth_key = signed_in_token(request)
        projects = cached(("projects", org.lower(), auth_key),
                          lambda: catalog_call(org, token, lambda c: c.projects()), refresh)
        return {"org": org, "projects": projects}

    @app.get("/api/azure/repos")
    def azure_repos(request: Request, org: str, project: list[str] = Query(default=[]), refresh: bool = False):
        org = check_org(org)
        token, auth_key = signed_in_token(request)
        names = list(dict.fromkeys(p for p in project if p))
        if len(names) > 200 or any(not valid_name(p) for p in names):
            raise HTTPException(status_code=400, detail="Invalid project selection.")
        errors: dict[str, str] = {}
        if not names or len(names) > 8:
            rows = cached(("repos", org.lower(), None, auth_key),
                          lambda: catalog_call(org, token, lambda c: c.repositories(None)), refresh)
            wanted = {n.lower() for n in names}
            rows = [r for r in rows if not wanted or r["project"].lower() in wanted]
        else:
            rows = []
            for name in names:
                try:
                    rows += cached(("repos", org.lower(), name.lower(), auth_key),
                                   lambda name=name: catalog_call(org, token, lambda c: c.repositories(name)), refresh)
                except HTTPException as exc:
                    errors[name] = str(exc.detail)
            if errors and not rows:
                raise HTTPException(status_code=403 if any("refused" in e for e in errors.values()) else 404,
                                    detail=next(iter(errors.values())))
        return {"org": org, "repos": rows, "errors": errors}

    @app.get("/api/azure/branches")
    def azure_branches(request: Request, org: str, project: str, repo: str, refresh: bool = False):
        org = check_org(org)
        if not valid_name(project) or not valid_name(repo):
            raise HTTPException(status_code=400, detail="Invalid project or repository name.")
        token, auth_key = signed_in_token(request)
        info = cached(("branches", org.lower(), project.lower(), repo.lower(), auth_key),
                      lambda: catalog_call(org, token, lambda c: c.branches(project, repo)), refresh)
        return {"org": org, "project": project, "repo": repo, **info}

    # ------------------------------------------------------------------ pasted URLs and local folders

    def local_info(ref: RepoRef) -> dict:
        if ref.provider == "local":
            env = build_env(settings.work_dir / "_git", None, allow_file=True)
            try:
                repo = open_local(Path(ref.path or ""), env)
                branches, head = repo.branches(), repo.head_branch()
            except GitError:
                branches, head = [], None
            return {"kind": "local", "path": ref.path, "display": ref.display_name,
                    "branches": branches + [WORKING_FOLDER], "default_branch": head or WORKING_FOLDER}
        return {"kind": "folder", "path": ref.path, "display": ref.display_name, "branches": [WORKING_FOLDER],
                "default_branch": WORKING_FOLDER}

    @app.post("/api/resolve")
    def resolve(body: ResolveRequest, request: Request):
        """A pasted Azure Repos URL or a local folder: what it is, and its branches (default first)."""
        try:
            if body.path:
                return local_info(parse_local_folder(body.path, settings))
            ref = parse_repo_url(body.url or "", settings, check_host=False)
            if ref.provider != "azure":
                return local_info(ref)
            org = ref.organization or ""
            base = {"kind": "azure", "url": ref.url, "org": org, "project": ref.project, "repo": ref.repository,
                    "display": ref.display_name, "branch_hint": ref.branch_hint}
            if is_demo_org(org):
                return {**base, "kind": "demo", "org": demo.DEMO_ORG,
                        **demo.DemoCatalog().branches(ref.project or "", ref.repository)}
            validate_host(ref.host, settings)
        except RepoUrlError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        if ref.host != "dev.azure.com" and not ref.host.endswith(".visualstudio.com"):
            # Azure DevOps Server: type the branch name (its REST API is not used here).
            return {**base, "branches": [], "default_branch": ref.branch_hint, "manual": True}
        check_org(org)
        token, auth_key = signed_in_token(request)
        project, repo = ref.project or "", ref.repository
        info = cached(("branches", org.lower(), project.lower(), repo.lower(), auth_key),
                      lambda: catalog_call(org, token, lambda c: c.branches(project, repo)))
        return {**base, **info}

    # ------------------------------------------------------------------ runs

    def to_target(t: TargetIn) -> Target:
        branch = t.branch.strip()
        if t.path:
            ref = parse_local_folder(t.path, settings)
            return local_target(ref, branch)
        if not valid_branch(branch):
            raise ValueError(f"'{branch}' is not a valid branch name.")
        if t.org or (t.project and t.repo and not t.url):
            org = check_org(t.org or "")
            if not (t.project and t.repo and valid_name(t.project) and valid_name(t.repo)):
                raise ValueError("Choose a project and a repository.")
            if is_demo_org(org):
                return demo.target(settings, t.project, t.repo, branch)
            url = repo_url_for(org, t.project, t.repo)
        else:
            url = t.url or ""
        ref = parse_repo_url(url, settings, check_host=False)
        if ref.provider != "azure":
            return local_target(ref, branch)
        if is_demo_org(ref.organization):
            return demo.target(settings, ref.project or "", ref.repository, branch)
        validate_host(ref.host, settings)
        if ref.organization and (ref.host == "dev.azure.com" or ref.host.endswith(".visualstudio.com")):
            check_org(ref.organization)
        return Target(url=ref.clone_url, branch=branch, provider="azure", organization=ref.organization,
                      project=ref.project, repository=ref.repository, web_url=ref.web_url)

    def local_target(ref: RepoRef, branch: str) -> Target:
        if not settings.allow_local:
            raise ValueError("Local folder scanning is turned off on this server (start with --allow-local).")
        if branch != WORKING_FOLDER and (ref.provider == "folder" or not valid_branch(branch)):
            raise ValueError(f"Choose a branch of {ref.display_name} (or {WORKING_FOLDER}).")
        return Target(url=ref.url, branch=branch, provider=ref.provider, repository=ref.repository, path=ref.path)

    @app.post("/api/runs", status_code=202)
    def create_run(body: RunRequest, request: Request):
        targets: list[Target] = []
        seen: set[tuple[str, str]] = set()
        for i, item in enumerate(body.targets, start=1):
            try:
                target = to_target(item)
            except HTTPException:
                raise
            except (RepoUrlError, ValueError) as exc:
                raise HTTPException(status_code=400, detail=f"Repository {i}: {exc}") from exc
            key = ((target.path or target.url).lower(), target.branch)
            if key not in seen:
                seen.add(key)
                targets.append(target)
        if all(t.provider == "demo" for t in targets):
            who, tokens = demo.DEMO_USER, TokenSource(None)
        else:
            who, tokens = who_and_tokens(request)
        orgs = sorted({t.organization for t in targets if t.organization})
        state = RunState(id=new_run_id(), targets=targets, who=who, organization=", ".join(orgs),
                         name=(body.name or "").strip())
        store.create(state.id, state.name, state.who, state.organization, state.created, targets)
        with live_lock:
            live[state.id] = state

        def work() -> None:
            try:
                execute(state, settings, tokens, effort_cfg, store)
            except Exception as exc:  # noqa: BLE001 - recorded as a failed run
                log.exception("Run %s failed", state.id)
                state.status, state.error = "failed", f"{type(exc).__name__}: {exc}"[:500]
                store.finish(state.id, "failed", state.finished or state.created, state.error, {}, effort_cfg,
                             settings_info(settings), state.repos)
            finally:
                with live_lock:
                    live.pop(state.id, None)

        run_pool.submit(work)
        return {"id": state.id}

    @app.get("/api/runs")
    def list_runs(limit: int = Query(100, ge=1, le=500)):
        rows = []
        for run in store.list(limit):
            row = run.to_dict()
            with live_lock:
                state = live.get(run.id)
            if state is not None:
                progress = state.progress()
                row["progress"] = {"done": sum(r["status"] in ("done", "failed") for r in progress["repos"]),
                                   "total": len(progress["repos"])}
            rows.append(row)
        return {"runs": rows}

    def stored_or_404(run_id: str, full: bool = True):
        run = store.get(run_id, full=full)
        if run is None:
            raise HTTPException(status_code=404, detail="Scan not found.")
        return run

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str):
        with live_lock:
            state = live.get(run_id)
        if state is not None:
            progress = state.progress()
            if progress["status"] != "running":  # finished, but not saved yet: the dashboard needs the stored run
                progress["status"], progress["phase"] = "running", "saving"
            return progress
        run = stored_or_404(run_id)
        repos = [r.to_dict(light=True) for r in run.repos] or [
            {"target": t.to_dict(), "status": run.status, "message": "", "error": run.error, "change_points": 0}
            for t in run.targets]
        return {"id": run.id, "status": run.status, "created": run.created, "finished": run.finished, "who": run.who,
                "name": run.name, "organization": run.organization, "error": run.error, "repos": repos}

    def finished_run(run_id: str):
        run = stored_or_404(run_id)
        if run.status == "running":
            raise HTTPException(status_code=409, detail="The scan is still running.")
        return run

    @app.get("/api/runs/{run_id}/dashboard")
    def get_dashboard(run_id: str):
        run = finished_run(run_id)
        return dashboard(stored_report(run), run.status, run.finished, run.error)

    @app.get("/api/runs/{run_id}/excel")
    def get_excel(run_id: str):
        run = finished_run(run_id)
        name, data = workbook(stored_report(run))
        return Response(data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.get("/api/runs/{run_id}/print.css", include_in_schema=False)
    def print_css(run_id: str):
        run = stored_or_404(run_id, full=False)
        rep = report(run.id, run.created, run.who, run.organization, [], EffortConfig(), {}, run.name)
        stamp = f"Generated {rep.local_time:%d %b %Y %H:%M}"
        t = theme.TOKENS
        css = f"""@page {{
  size: landscape;
  margin: 16mm 12mm 15mm 12mm;
  @top-left {{ content: {css_string(theme.REPORT_NAME)}; font: bold 9pt Arial, sans-serif; color: {t['primary']}; }}
  @top-right {{ content: {css_string(stamp)}; font: 8pt Arial, sans-serif; color: {t['text_muted']}; }}
  @bottom-left {{ content: "CONFIDENTIAL"; font: bold 8pt Arial, sans-serif; color: {t['accent']}; }}
  @bottom-center {{ content: {css_string(run.name or run.organization or '')}; font: 8pt Arial, sans-serif; color: {t['text_muted']}; }}
  @bottom-right {{ content: "Page " counter(page) " of " counter(pages); font: 8pt Arial, sans-serif; color: {t['text_muted']}; }}
}}
"""
        return Response(css, media_type="text/css")

    @app.delete("/api/runs/{run_id}")
    def delete_run(run_id: str):
        run = stored_or_404(run_id, full=False)
        if run.status == "running":
            raise HTTPException(status_code=409, detail="The scan is still running.")
        store.delete(run_id)
        return {"deleted": run_id}

    # ------------------------------------------------------------------ theme and UI

    @app.get("/api/theme.css", include_in_schema=False)
    def theme_css():
        return Response(theme.css(), media_type="text/css")

    @app.get("/api/logo", include_in_schema=False)
    def logo():
        try:
            data, media = theme.logo_bytes()
        except ValueError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        return Response(data, media_type=media, headers={"Cache-Control": "max-age=3600"})

    app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(WEB_DIR / "index.html", media_type="text/html")

    @app.exception_handler(404)
    async def not_found(request: Request, exc):
        if request.url.path.startswith("/api/") or request.url.path.startswith("/static/"):
            detail = getattr(exc, "detail", "Not found")
            return JSONResponse({"detail": detail}, status_code=404)
        return FileResponse(WEB_DIR / "index.html", media_type="text/html")

    app.state.run_pool = run_pool
    return app
