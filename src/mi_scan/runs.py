"""A scan run from start to stored result, and the two views of a finished run: the workbook and the dashboard."""

from __future__ import annotations

from datetime import datetime, timezone

from mi_scan import APP_NAME, RULES_VERSION, __version__
from mi_scan.config import Settings
from mi_scan.effort import EffortConfig
from mi_scan.engine import RunState, TokenSource, run_scan
from mi_scan.excel import Report, build_workbook
from mi_scan.model import MIGRATED, NEEDS, PARTIAL, RepoResult
from mi_scan.resolve import service_principals
from mi_scan.store import Store, StoredRun
from mi_scan.summary import summarize


def settings_info(settings: Settings) -> dict[str, str]:
    """The scan settings listed on the Scan Info sheet."""
    return {
        "Repositories scanned in parallel": str(settings.workers),
        "Largest file scanned": f"{settings.max_file_bytes / 1_000_000:g} MB",
        "Largest repository scanned": f"{settings.max_repo_bytes / 1_000_000:g} MB of files",
        "Folders never scanned": ", ".join(settings.skip_dirs),
        "Service connection sign-in lookup": "on (read-only)" if settings.lookup_service_connections else "off",
    }


def execute(state: RunState, settings: Settings, tokens: TokenSource, effort: EffortConfig,
            store: Store | None = None) -> RunState:
    """Scan every target of the run, then store the result (the run must already be created in the store)."""
    run_scan(state, settings, tokens, effort)
    if store is not None:
        store.finish(state.id, state.status, state.finished, state.error, summarize(state.repos, effort)["totals"],
                     effort, settings_info(settings), state.repos)
    return state


def parse_time(value: str) -> datetime:
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return datetime.now(timezone.utc)
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def report(run_id: str, created: str, who: str, organization: str, repos: list[RepoResult], effort: EffortConfig,
           info: dict, name: str = "") -> Report:
    return Report(run_id=run_id, created=parse_time(created), who=who, organization=organization, repos=repos,
                  effort=effort, service_principals=service_principals(repos), settings=dict(info), name=name)


def stored_report(run: StoredRun) -> Report:
    return report(run.id, run.created, run.who, run.organization, run.repos, run.effort or EffortConfig(),
                  run.settings, run.name)


def workbook(rep: Report) -> tuple[str, bytes]:
    return rep.filename, build_workbook(rep)


def dashboard(rep: Report, status: str, finished: str, error: str = "") -> dict:
    """Everything the on-screen dashboard shows: the same figures as the workbook's Summary sheet."""
    summary = summarize(rep.repos, rep.effort)
    sps = rep.service_principals
    return {
        "id": rep.run_id, "name": rep.name, "who": rep.who, "organization": rep.organization,
        "created": rep.created.isoformat(), "finished": finished, "status": status, "error": error,
        "app": APP_NAME, "version": __version__, "rules_version": RULES_VERSION,
        "totals": summary["totals"], "per_repo": summary["per_repo"], "per_category": summary["per_category"],
        "weights": summary["weights"], "effort_source": summary["effort_source"],
        "partially_migrated": summary["partially_migrated"],
        "service_principals": {
            "count": len(sps),
            "needs": sum(r["status"] == NEEDS for r in sps),
            "partial": sum(r["status"] == PARTIAL for r in sps),
            "migrated": sum(r["status"] == MIGRATED for r in sps),
        },
        "repos": [{"name": r.name, "branch": r.target.branch, "status": r.status, "error": r.error,
                   "commit": r.commit, "files_scanned": r.files_scanned, "skipped": r.skipped_count,
                   "change_points": len(r.findings), "provider": r.target.provider} for r in rep.repos],
        "excel_name": rep.filename,
    }
