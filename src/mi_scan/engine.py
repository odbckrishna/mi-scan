"""Run a scan: fetch each repository's branch (read-only), scan its current files, resolve the results.

Repositories are scanned in parallel (MI_WORKERS). One failing repository never stops the others: it is
reported as failed, with the reason. Downloaded copies are deleted when each repository is done.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from mi_scan import RULES_VERSION, __version__
from mi_scan.azure import AzureApiError, AzureCatalog, file_link
from mi_scan.config import Settings
from mi_scan.effort import EffortConfig
from mi_scan.effort import apply as apply_effort
from mi_scan.gitops import (GitError, GitRepo, build_env, fetch_branch, force_rmtree, open_local, read_file,
                            walk_folder)
from mi_scan.model import RepoResult, Target
from mi_scan.repo_url import WORKING_FOLDER
from mi_scan.resolve import cross_check_identities, finalize_repo, service_principals
from mi_scan.rules.base import FileResult
from mi_scan.scanner import decode, scan_text, skip_reason
from mi_scan.summary import summarize

log = logging.getLogger("mi_scan")
MAX_SKIPPED_LISTED = 500  # per repository; the rest is counted


@dataclass
class RunState:
    """A scan in progress or finished. Progress is read by the web page while the scan runs."""

    id: str
    targets: list[Target]
    who: str = ""
    organization: str = ""
    name: str = ""
    status: str = "running"  # running | done | failed
    created: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    finished: str = ""
    repos: list[RepoResult] = field(default_factory=list)
    error: str = ""
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def progress(self) -> dict:
        with self.lock:
            return {"id": self.id, "status": self.status, "created": self.created, "finished": self.finished,
                    "who": self.who, "name": self.name, "organization": self.organization, "error": self.error,
                    "repos": [r.to_dict(light=True) for r in self.repos]}


class TokenSource:
    """Gives the current access token (None for local scans). Tokens stay in memory only."""

    def __init__(self, getter: Callable[[], str | None] | None = None, scheme: str = "Bearer"):
        self._getter = getter
        self.scheme = scheme

    def token(self) -> str | None:
        return self._getter() if self._getter else None


def new_run_id() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]


def scan_repository(target: Target, settings: Settings, tokens: TokenSource, state: RunState | None,
                    result: RepoResult) -> RepoResult:
    """Scan one repository and branch into `result` (updated in place so progress shows while it runs)."""
    result.started = time.time()
    work = settings.work_dir / f"{state.id if state else 'cli'}-{uuid.uuid4().hex[:8]}"

    def set_status(status: str, message: str = "") -> None:
        if state:
            with state.lock:
                result.status, result.message = status, message
        else:
            result.status, result.message = status, message

    try:
        token = tokens.token() if target.provider == "azure" else None
        auth = f"{tokens.scheme} {token}" if token else None
        env = build_env(settings.work_dir / "_git", auth, allow_file=target.provider != "azure")
        files: dict[str, FileResult] = {}
        if target.provider == "azure":
            set_status("cloning", f"Downloading branch {target.branch}")
            repo, commit = fetch_branch(target.url, target.branch, work / "repo.git", env, settings.clone_timeout,
                                        [token] if token else [], notify=lambda m: set_status("cloning", m))
            result.commit = commit
            _scan_tree(repo, commit, settings, result, files, set_status)
        elif target.provider == "demo":
            set_status("cloning", f"Reading branch {target.branch}")
            repo = GitRepo(Path(target.path or ""), env)
            commit = repo.rev_parse(f"refs/heads/{target.branch}")
            if not commit:
                raise GitError(f"Branch '{target.branch}' was not found in {target.display}.")
            result.commit = commit
            _scan_tree(repo, commit, settings, result, files, set_status)
        elif target.provider == "local" and target.branch != WORKING_FOLDER:
            set_status("cloning", f"Reading branch {target.branch}")
            repo = open_local(Path(target.path or target.url), env)
            commit = repo.rev_parse(f"refs/heads/{target.branch}") or repo.rev_parse(target.branch)
            if not commit:
                raise GitError(f"Branch '{target.branch}' was not found in {target.path}.")
            result.commit = commit
            _scan_tree(repo, commit, settings, result, files, set_status)
        else:
            set_status("scanning", "Reading the folder")
            root = Path(target.path or target.url)
            if target.provider == "local":
                try:
                    repo = open_local(root, env)
                    result.commit = (repo.rev_parse("HEAD") or "") + " (working folder)"
                except GitError:
                    result.commit = "(working folder)"
            else:
                result.commit = "(folder)"
            _scan_folder(root, settings, result, files, set_status)
        if target.provider == "azure" and settings.lookup_service_connections and token:
            _lookup_service_connections(target, token, settings, result, files)
        elif target.provider == "demo" and settings.lookup_service_connections and target.project:
            from mi_scan.demo import service_connections as demo_connections

            result.service_connections = _sc_index(demo_connections(target.project))
        finalize_repo(result, files)
        add_links(result)
        set_status("done", f"{len(result.findings)} change point(s)")
    except (GitError, OSError, AzureApiError, ValueError) as exc:
        result.error = str(exc)[:1000]
        set_status("failed", result.error)
        log.warning("Scan of %s failed: %s", target.display, result.error)
    except Exception as exc:  # noqa: BLE001 - one repository must never stop the others
        result.error = f"Unexpected error: {type(exc).__name__}: {str(exc)[:500]}"
        set_status("failed", result.error)
        log.exception("Scan of %s failed", target.display)
    finally:
        result.finished = time.time()
        if not settings.keep_clones:
            try:
                force_rmtree(work)
            except OSError:
                log.warning("Could not delete the work folder %s", work)
    return result


def add_links(result: RepoResult) -> None:
    """Links to the file and lines in the Azure Repos web UI (Azure DevOps repositories only)."""
    target = result.target
    if target.provider != "azure" or not target.web_url:
        return
    for f in result.findings:
        if f.path and not f.link:
            f.link = file_link(target.web_url, f.path, target.branch, f.line or None, f.end_line or None)
    for w in result.workflows:
        if w.path and not w.link:
            w.link = file_link(target.web_url, w.path, target.branch, w.line or None, w.end_line or w.line or None)


def _skip(result: RepoResult, path: str, reason: str) -> None:
    result.skipped_count += 1
    if len(result.skipped) < MAX_SKIPPED_LISTED:
        result.skipped.append((path, reason))


def _in_skipped_dir(path: str, skip_dirs: set[str]) -> str | None:
    parts = path.split("/")[:-1]
    for i, part in enumerate(parts):
        if part.lower() in skip_dirs:
            return "/".join(parts[:i + 1]) + "/"
    return None


def _scan_tree(repo, commit: str, settings: Settings, result: RepoResult, files: dict[str, FileResult], set_status) -> None:
    set_status("scanning", "Listing files")
    entries = repo.tree(commit)
    skip_dirs = {d.lower() for d in settings.skip_dirs}
    skipped_dirs: dict[str, int] = {}
    wanted = []
    for e in entries:
        if e.kind == "commit":
            _skip(result, e.path, "submodule (not scanned: scan its repository separately)")
            continue
        if e.kind != "blob":
            continue
        result.files_total += 1
        folder = _in_skipped_dir(e.path, skip_dirs)
        if folder:
            skipped_dirs[folder] = skipped_dirs.get(folder, 0) + 1
            continue
        if e.is_link:
            _skip(result, e.path, "symbolic link (not followed)")
            continue
        reason = skip_reason(e.path)
        if reason:
            _skip(result, e.path, reason)
            continue
        if e.size > settings.max_file_bytes:
            _skip(result, e.path, f"larger than {settings.max_file_bytes // 1_000_000} MB (MI_MAX_FILE_BYTES)")
            continue
        wanted.append(e)
    for folder, count in sorted(skipped_dirs.items()):
        result.skipped_count += count - 1
        _skip(result, folder, f"folder skipped: vendored, generated or tooling files ({count} file(s); MI_SKIP_DIRS)")
    by_sha: dict[str, list[str]] = {}
    total_bytes = 0
    for e in wanted:
        if total_bytes + max(e.size, 0) > settings.max_repo_bytes:
            _skip(result, e.path, "not read: the repository's scan size limit was reached (MI_MAX_SCAN_BYTES)")
            continue
        total_bytes += max(e.size, 0)
        by_sha.setdefault(e.sha, []).append(e.path)
    set_status("scanning", f"Scanning {sum(len(v) for v in by_sha.values())} file(s)")
    for sha, data in repo.read_blobs(list(by_sha)):
        for path in by_sha.get(sha, []):
            _scan_one(path, data, result, files)


def _scan_folder(root: Path, settings: Settings, result: RepoResult, files: dict[str, FileResult], set_status) -> None:
    entries, skipped = walk_folder(root, settings.skip_dirs)
    for path, reason in skipped:
        _skip(result, path, reason)
    total_bytes = 0
    for e in entries:
        result.files_total += 1
        reason = skip_reason(e.path)
        if reason:
            _skip(result, e.path, reason)
            continue
        if e.size > settings.max_file_bytes:
            _skip(result, e.path, f"larger than {settings.max_file_bytes // 1_000_000} MB (MI_MAX_FILE_BYTES)")
            continue
        if total_bytes + e.size > settings.max_repo_bytes:
            _skip(result, e.path, "not read: the folder's scan size limit was reached (MI_MAX_SCAN_BYTES)")
            continue
        total_bytes += e.size
        try:
            data = read_file(e.full, settings.max_file_bytes)
        except OSError as exc:
            _skip(result, e.path, f"could not be read ({exc.strerror or exc})")
            continue
        _scan_one(e.path, data, result, files)


def _scan_one(path: str, data: bytes, result: RepoResult, files: dict[str, FileResult]) -> None:
    text = decode(data)
    if text is None:
        _skip(result, path, "binary content")
        return
    try:
        fr = scan_text(path, text)
    except RecursionError:
        _skip(result, path, "could not be parsed (nested too deeply)")
        return
    files[path] = fr
    result.files_scanned += 1
    result.bytes_scanned += len(data)
    for note in fr.notes:
        _skip(result, path, note)
    for f in fr.findings:
        f.repo, f.branch = result.target.display, result.target.branch
    result.findings.extend(fr.findings)
    for w in fr.workflows:
        w.repo, w.branch = result.target.display, result.target.branch
    result.workflows.extend(fr.workflows)


def _lookup_service_connections(target: Target, token: str, settings: Settings, result: RepoResult,
                                files: dict[str, FileResult]) -> None:
    """Ask Azure DevOps (GET only) how the service connections the pipelines use sign in."""
    names = {sc for fr in files.values() for sc in fr.facts.get("service_connections", [])}
    if not names or not target.organization or not target.project:
        return
    if not (target.url.startswith("https://dev.azure.com/") or ".visualstudio.com/" in target.url):
        return  # Azure DevOps Server: service connection lookup is not supported
    try:
        with AzureCatalog(target.organization, token, timeout=settings.http_timeout, verify=settings.verify_tls) as catalog:
            connections = catalog.service_connections(target.project)
    except (AzureApiError, ValueError) as exc:
        result.notes.append(f"Service connections could not be read ({exc}); their status is not verified.")
        return
    result.service_connections = _sc_index(connections)


def _sc_index(connections: list[dict]) -> dict[str, dict]:
    """Service connections by lower-case name and id; "__checked__" says the lookup ran."""
    found: dict[str, dict] = {"__checked__": {"kind": "checked"}}
    for sc in connections:
        for key in (sc.get("name"), sc.get("id")):
            if key:
                found[str(key).lower()] = sc
    return found


def run_scan(state: RunState, settings: Settings, tokens: TokenSource, effort: EffortConfig,
             on_done: Callable[[RunState], None] | None = None) -> RunState:
    """Scan every target of the run (in parallel), then resolve, estimate and summarise."""
    with state.lock:
        state.repos = [RepoResult(target=t) for t in state.targets]
    try:
        with ThreadPoolExecutor(max_workers=max(1, settings.workers), thread_name_prefix="mi-scan") as pool:
            futures = [pool.submit(scan_repository, r.target, settings, tokens, state, r) for r in state.repos]
            for fut in futures:
                fut.result()
        cross_check_identities(state.repos)
        for r in state.repos:
            apply_effort(r.findings, effort)
        with state.lock:
            state.status = "done"
    except Exception as exc:  # noqa: BLE001
        log.exception("Scan run %s failed", state.id)
        with state.lock:
            state.status, state.error = "failed", f"{type(exc).__name__}: {exc}"[:500]
    finally:
        with state.lock:
            state.finished = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if on_done:
        on_done(state)
    return state


def report_data(state: RunState, effort: EffortConfig) -> dict:
    """Everything the workbook and the dashboard need, as plain data."""
    return {
        "id": state.id, "name": state.name, "who": state.who, "organization": state.organization,
        "created": state.created, "finished": state.finished, "status": state.status,
        "app_version": __version__, "rules_version": RULES_VERSION,
        "summary": summarize(state.repos, effort),
        "service_principals": service_principals(state.repos),
    }
