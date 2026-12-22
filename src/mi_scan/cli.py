"""Command line: `uv run mi-scan [serve|scan|demo|rules|effort-template]`.

  mi-scan serve                     the web application on http://localhost:8080
  mi-scan scan <repo-url>@<branch>  scan from the command line and write the Excel workbook
  mi-scan demo                      scan the fictitious demo organization (no sign-in needed)
  mi-scan rules                     list every detection rule
  mi-scan effort-template           print an effort file to edit (MI_EFFORT_CONFIG / --effort)
"""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

from mi_scan import APP_NAME, RULES_VERSION, __version__
from mi_scan.config import Settings
from mi_scan.model import Target

_LOCAL_HOSTS = ("127.0.0.1", "::1", "localhost")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mi-scan",
        description=f"{APP_NAME}: find service principal sign-ins in Azure DevOps repositories and plan the move to "
                    "managed identities (read-only, rule-based, no AI calls).")
    parser.add_argument("--version", action="version", version=f"mi-scan {__version__} (rules {RULES_VERSION})")
    sub = parser.add_subparsers(dest="cmd")

    p_serve = sub.add_parser("serve", help="Run the web application (default).")
    p_serve.add_argument("--host", default=None, help="Address to listen on (MI_HOST, default 0.0.0.0).")
    p_serve.add_argument("--port", type=int, default=None, help="Port (MI_PORT, default 8080).")
    p_serve.add_argument("--azure-cli", action="store_true",
                         help="Use your Azure CLI sign-in (`az login`) for Azure DevOps: no PAT and no app registration "
                              "(MI_AZURE_CLI=1). Listens on 127.0.0.1 unless --host or MI_HOST says otherwise.")
    p_serve.add_argument("--allow-local", action="store_true",
                         help="Offer 'Local folder' on the home screen (MI_ALLOW_LOCAL=1). Listens on 127.0.0.1 unless "
                              "--host or MI_HOST says otherwise.")
    p_serve.add_argument("--demo", action="store_true",
                         help="Also offer the fictitious demo organization 'acme-demo' (MI_DEMO=1).")

    p_scan = sub.add_parser("scan", help="Scan repositories from the command line and write the Excel workbook.",
                            description="Each target is <repo-url>@<branch>, for example "
                                        "https://dev.azure.com/contoso/Data/_git/lakehouse@main. Without @<branch> the "
                                        "default branch is used. A local folder works too: C:\\code\\repo@main.")
    p_scan.add_argument("targets", nargs="+", metavar="REPO_URL@BRANCH")
    p_scan.add_argument("--out", help="Excel workbook to write (a file, or a folder for the standard file name).")
    p_scan.add_argument("--json", dest="json_out", help="Also write every change point as JSON to this file.")
    p_scan.add_argument("--name", default="", help="A name for this scan (shown in the workbook and the web UI).")
    p_scan.add_argument("--effort", help="Effort rules file (YAML) instead of the built-in one (MI_EFFORT_CONFIG).")
    p_scan.add_argument("--no-login", action="store_true",
                        help="Do not sign in to Azure DevOps (local folders, or public projects only).")
    p_scan.add_argument("--no-store", action="store_true",
                        help="Do not keep this run in the local database (it then does not appear under Past scans).")

    p_demo = sub.add_parser("demo", help="Scan the fictitious demo organization and write its workbook.")
    p_demo.add_argument("--out", help="Excel workbook to write (default: in the data folder).")
    p_demo.add_argument("--serve", action="store_true",
                        help="Then start the web application with the demo organization (on 127.0.0.1 unless --host).")
    p_demo.add_argument("--host", default=None)
    p_demo.add_argument("--port", type=int, default=None)

    p_rules = sub.add_parser("rules", help="List every detection rule.")
    p_rules.add_argument("--json", action="store_true", help="As JSON.")

    p_tpl = sub.add_parser("effort-template", help="Print an effort rules file to edit (all rules, with their defaults).")
    p_tpl.add_argument("--out", help="Write it to this file instead of printing it.")

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        settings = Settings.from_env()
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.cmd in (None, "serve"):
        host = getattr(args, "host", None)
        if getattr(args, "allow_local", False):
            settings.allow_local = True
        if getattr(args, "azure_cli", False):
            settings.azure_cli = True
        if getattr(args, "demo", False):
            settings.demo = True
        personal = settings.allow_local or settings.azure_cli
        if personal and host is None and not os.environ.get("MI_HOST", "").strip():
            host = "127.0.0.1"  # your folders or your Azure DevOps identity: only this computer can connect
        return _serve(settings, host, getattr(args, "port", None))
    if args.cmd == "scan":
        return _scan(settings, args)
    if args.cmd == "demo":
        code = _demo(settings, args.out)
        if code == 0 and args.serve:
            settings.demo = True
            host = args.host or (None if os.environ.get("MI_HOST", "").strip() else "127.0.0.1")
            return _serve(settings, host, args.port)
        return code
    if args.cmd == "rules":
        return _rules(args.json)
    if args.cmd == "effort-template":
        from mi_scan.effort import template

        text = template()
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"Wrote {args.out}")
        else:
            sys.stdout.write(text)
        return 0
    parser.print_help()
    return 1


# ---------------------------------------------------------------------------------------------------- serve

def _serve(settings: Settings, host: str | None, port: int | None) -> int:
    import uvicorn

    from mi_scan.server import create_app

    host = host or settings.host
    port = port or settings.port
    settings.port = port
    app = create_app(settings)
    shown = "localhost" if host in ("0.0.0.0", "::") else host
    print(f"\n  {APP_NAME} {__version__} (rules {RULES_VERSION})  ->  http://{shown}:{port}")
    print(f"  Microsoft sign-in in the browser: {'yes' if settings.azure_client_id else 'no (set MI_AZURE_CLIENT_ID)'}")
    exposed = host not in _LOCAL_HOSTS and not settings.basic_auth
    if settings.azure_cli:
        from mi_scan.azure_cli import AzureCliCredential

        status = AzureCliCredential(settings.azure_tenant_id).status()
        print("  Azure DevOps via Azure CLI: "
              + (f"signed in as {status['account'] or 'your account'}" if status["signed_in"] else str(status["error"])))
        if exposed:
            print("  WARNING: listening on all interfaces without MI_BASIC_AUTH: anyone who can reach this port acts as "
                  "your Azure DevOps account. Use --host 127.0.0.1 or set MI_BASIC_AUTH.")
    elif settings.azure_token:
        print("  Azure DevOps: the pipeline's SYSTEM_ACCESSTOKEN")
    elif not settings.azure_client_id:
        print("  Azure DevOps: not connected (run `az login`, then start with --azure-cli)")
    if settings.allow_local:
        roots = ", ".join(str(r) for r in settings.local_roots) or "any folder this account can read"
        print(f"  Local folder scanning: on ({roots})")
        if exposed:
            print("  WARNING: listening on all interfaces without MI_BASIC_AUTH: anyone who can reach this port can scan "
                  "folders on this machine. Use --host 127.0.0.1, MI_LOCAL_ROOTS or MI_BASIC_AUTH.")
    else:
        print("  Local folder scanning: off (start with --allow-local to enable)")
    if settings.demo:
        print("  Demo organization: acme-demo (fictitious)")
    print(f"  Data folder: {settings.data_dir.resolve()}\n")
    uvicorn.run(app, host=host, port=port, log_level="info", server_header=False, proxy_headers=True)
    return 0


# ---------------------------------------------------------------------------------------------------- sign-in

def sign_in(settings: Settings, no_login: bool = False) -> tuple[str | None, str]:
    """The Azure DevOps token and who is scanning. SYSTEM_ACCESSTOKEN in Azure Pipelines; otherwise Microsoft sign-in
    in the browser when MI_AZURE_CLIENT_ID is set; otherwise your Azure CLI sign-in (`az login`). Kept in memory only."""
    from mi_scan.azure_cli import account_name

    token = os.environ.get("SYSTEM_ACCESSTOKEN", "").strip() or None
    in_pipeline = os.environ.get("TF_BUILD", "").lower() == "true"
    if token or no_login or in_pipeline:
        who = os.environ.get("BUILD_REQUESTEDFOR") if (token or in_pipeline) else None
        return token, who or _os_user()
    if settings.azure_client_id:
        from mi_scan.azure_auth import interactive_access_token

        token = interactive_access_token(settings.azure_client_id, settings.azure_tenant_id)
    else:
        from mi_scan.azure_cli import AzureCliCredential

        token = AzureCliCredential(settings.azure_tenant_id).token()
    return token, account_name(token) or _os_user()


def _os_user() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - no user name on this system
        return "(not known)"


# ---------------------------------------------------------------------------------------------------- scan

def _targets(settings: Settings, specs: list[str], token: str | None) -> list[Target]:
    """Turn '<url>@<branch>' arguments into scan targets (the default branch when none is given)."""
    from mi_scan import demo
    from mi_scan.azure import AzureCatalog
    from mi_scan.gitops import GitError, build_env, open_local
    from mi_scan.repo_url import WORKING_FOLDER, parse_repo_url, split_target, valid_branch, validate_host

    targets: list[Target] = []
    for spec in specs:
        raw, branch = split_target(spec, settings)
        ref = parse_repo_url(raw, settings, check_host=False)
        if ref.provider in ("local", "folder"):
            if branch is None:
                head = None
                if ref.provider == "local":
                    try:
                        head = open_local(Path(ref.path or ""), build_env(settings.work_dir / "_git", None, True)).head_branch()
                    except GitError:
                        head = None
                branch = head or WORKING_FOLDER
                print(f"  {ref.display_name}: no branch given, using {branch}")
            if branch != WORKING_FOLDER and (ref.provider == "folder" or not valid_branch(branch)):
                raise ValueError(f"{spec}: choose a branch of {ref.display_name} or {WORKING_FOLDER}.")
            targets.append(Target(url=ref.url, branch=branch, provider=ref.provider, repository=ref.repository,
                                  path=ref.path))
            continue
        if settings.demo and (ref.organization or "").lower() == demo.DEMO_ORG:
            if branch is None:
                branch = demo.DemoCatalog().branches(ref.project or "", ref.repository)["default_branch"]
            targets.append(demo.target(settings, ref.project or "", ref.repository, branch))
            continue
        validate_host(ref.host, settings)
        if branch is None:
            if not (ref.host == "dev.azure.com" or ref.host.endswith(".visualstudio.com")):
                raise ValueError(f"{spec}: add @<branch> (branches of Azure DevOps Server are not looked up).")
            with AzureCatalog(ref.organization or "", token, settings.http_timeout, settings.verify_tls) as catalog:
                branch = catalog.branches(ref.project or "", ref.repository).get("default_branch")
            if not branch:
                raise ValueError(f"{spec}: the repository has no default branch; add @<branch>.")
            print(f"  {ref.display_name}: no branch given, using the default branch {branch}")
        if not valid_branch(branch):
            raise ValueError(f"{spec}: '{branch}' is not a valid branch name.")
        targets.append(Target(url=ref.clone_url, branch=branch, provider="azure", organization=ref.organization,
                              project=ref.project, repository=ref.repository, web_url=ref.web_url))
    return targets


def _run(settings: Settings, targets: list[Target], who: str, name: str, token: str | None, effort_cfg,
         store_it: bool):
    """Scan every target with live progress on the terminal, store the run (unless told not to) and return it."""
    from mi_scan.engine import RunState, TokenSource, new_run_id
    from mi_scan.runs import execute
    from mi_scan.store import Store

    orgs = sorted({t.organization for t in targets if t.organization})
    state = RunState(id=new_run_id(), targets=targets, who=who, organization=", ".join(orgs), name=name)
    store = Store(settings.db_path) if store_it else None
    if store:
        store.create(state.id, state.name, state.who, state.organization, state.created, targets)
    worker = threading.Thread(target=execute, args=(state, settings, TokenSource(lambda: token), effort_cfg, store),
                              daemon=True)
    worker.start()
    shown: dict[int, str] = {}
    try:
        while worker.is_alive():
            _print_progress(state, shown)
            worker.join(0.4)
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        raise
    _print_progress(state, shown)
    if store:
        store.close()
    return state


def _print_progress(state, shown: dict[int, str]) -> None:
    with state.lock:
        rows = [(i, r.target.display, r.target.branch, r.status, r.message, r.error, len(r.findings))
                for i, r in enumerate(state.repos)]
    for i, display, branch, status, message, error, count in rows:
        line = (f"{count} change point(s)" if status == "done" else f"FAILED: {error}" if status == "failed"
                else message or status)
        key = f"{status}|{line}"
        if shown.get(i) != key and status != "queued":
            shown[i] = key
            print(f"  [{status:>8}] {display} @ {branch}: {line}")


def _print_summary(state, effort_cfg) -> None:
    from mi_scan.summary import summarize

    s = summarize(state.repos, effort_cfg)
    t = s["totals"]
    print(f"\n  {t['change_points']} change point(s) in {t['repositories']} repositories"
          + (f" ({t['failed']} failed)" if t["failed"] else "")
          + f": {t['needs']} need change, {t['partial']} partially migrated, {t['migrated']} migrated.")
    print(f"  Effort: {t['small']} Small, {t['medium']} Medium, {t['large']} Large; rough estimate {t['days']:g} days "
          f"(Small {s['weights']['Small']:g}, Medium {s['weights']['Medium']:g}, Large {s['weights']['Large']:g} days each).")
    width = max([len(r["repository"]) for r in s["per_repo"]] + [10])
    for r in s["per_repo"]:
        state_txt = "FAILED" if r["status"] == "failed" else f"{r['change_points']:>4} change points, {r['days']:g} days"
        print(f"    {r['repository']:<{width}}  {r['branch']:<20}  {state_txt}")


def _write_workbook(state, settings: Settings, effort_cfg, out: str | None) -> Path:
    from mi_scan.runs import report, settings_info, workbook

    rep = report(state.id, state.created, state.who, state.organization, state.repos, effort_cfg,
                 settings_info(settings), state.name)
    name, data = workbook(rep)
    path = Path(out) if out else Path(name)
    if path.is_dir() or (out and out.endswith(("/", "\\"))):
        path = path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _scan(settings: Settings, args) -> int:
    from mi_scan.azure_auth import AzureOAuthError
    from mi_scan.azure_cli import AzureCliError
    from mi_scan.effort import EffortConfigError
    from mi_scan.effort import load as load_effort
    from mi_scan.repo_url import RepoUrlError

    settings.allow_local = True  # the command line already runs as the folder's user
    try:
        effort_cfg = load_effort(args.effort or (str(settings.effort_config) if settings.effort_config else None))
    except EffortConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    needs_azure = any("/_git/" in spec.lower() for spec in args.targets)
    token, who = None, _os_user()
    if needs_azure:
        try:
            token, who = sign_in(settings, args.no_login)
        except (AzureCliError, AzureOAuthError) as exc:
            print(f"error: {exc}\n(Run `az login`, set MI_AZURE_CLIENT_ID for Microsoft sign-in, or use --no-login.)",
                  file=sys.stderr)
            return 2
    print(f"{APP_NAME} {__version__} (rules {RULES_VERSION}): read-only scan, no AI calls")
    try:
        targets = _targets(settings, args.targets, token)
    except (RepoUrlError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - e.g. the default branch could not be looked up
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    state = _run(settings, targets, who, args.name.strip(), token, effort_cfg, not args.no_store)
    if state.status == "failed":
        print(f"error: the scan failed: {state.error}", file=sys.stderr)
        return 1
    _print_summary(state, effort_cfg)
    path = _write_workbook(state, settings, effort_cfg, args.out)
    print(f"\n  Workbook: {path.resolve()}")
    if args.json_out:
        from mi_scan.engine import report_data

        data = report_data(state, effort_cfg)
        data["repositories"] = [r.to_dict() for r in state.repos]
        Path(args.json_out).write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        print(f"  JSON: {Path(args.json_out).resolve()}")
    return 1 if any(r.status == "failed" for r in state.repos) else 0


# ---------------------------------------------------------------------------------------------------- demo

def _demo(settings: Settings, out: str | None) -> int:
    from mi_scan import demo
    from mi_scan.effort import EffortConfigError
    from mi_scan.effort import load as load_effort

    try:
        effort_cfg = load_effort(str(settings.effort_config) if settings.effort_config else None)
    except EffortConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"{APP_NAME} demo: building the fictitious organization '{demo.DEMO_ORG}' (all names and secrets are fake)")
    targets = demo.default_targets(settings)
    state = _run(settings, targets, demo.DEMO_USER, "Demo scan", None, effort_cfg, True)
    if state.status == "failed":
        print(f"error: the demo scan failed: {state.error}", file=sys.stderr)
        return 1
    _print_summary(state, effort_cfg)
    path = _write_workbook(state, settings, effort_cfg, out or str(demo.demo_root(settings).parent) + os.sep)
    print(f"\n  Workbook: {path.resolve()}")
    print("  See it in the web UI: uv run mi-scan demo --serve  (or: uv run mi-scan serve --demo)")
    return 0 if all(r.status == "done" for r in state.repos) else 1


# ---------------------------------------------------------------------------------------------------- rules

def _rules(as_json: bool) -> int:
    from mi_scan.model import CATEGORIES
    from mi_scan.rules import RULES

    rules = sorted(RULES.values(), key=lambda r: (CATEGORIES.index(r.category) if r.category in CATEGORIES else 99, r.id))
    if as_json:
        print(json.dumps([r.to_dict() for r in rules], indent=2))
        return 0
    print(f"{len(rules)} rules (version {RULES_VERSION})\n")
    category = None
    for r in rules:
        if r.category != category:
            category = r.category
            print("Any file (the category comes from the file the line is in)" if category == "auto" else category)
        print(f"  {r.id:<9} {r.status:<19} {r.effort:<7} {r.title}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
