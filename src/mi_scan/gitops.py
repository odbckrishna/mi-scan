"""Hardened, read-only git and folder access (adapted from DDF-Scan's gitlocal.py).

A remote repository is fetched into a bare repository in MI-Scan's data folder: one branch, its
latest commit only (current files, not history). No working tree is checked out, so no smudge or
clean filters, LFS hooks or checkout hooks of the scanned repository ever run. The access token
travels in an HTTP header supplied through GIT_CONFIG_* environment variables, so it never appears
on a command line or in the fetched repository's config. The folder is deleted after the scan.

A local git repository is read in place with plumbing commands only (ls-tree, cat-file); a plain
folder, or a repository's working folder, is read from disk without following links out of it.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Iterator
from urllib.parse import urlsplit

from mi_scan import APP_NAME


class GitError(RuntimeError):
    pass


def _sanitize(text: str, secrets: Iterable[str]) -> str:
    for s in secrets:
        if s:
            text = text.replace(s, "***")
    return text


@dataclass
class TreeEntry:
    path: str
    mode: str
    kind: str  # blob | commit (submodule) | tree
    sha: str
    size: int  # -1 when unknown

    @property
    def is_link(self) -> bool:
        return self.mode == "120000"


class GitRepo:
    def __init__(self, git_dir: Path, env: dict[str, str], secrets: list[str] | None = None):
        self.git_dir = git_dir
        self.env = env
        self._secrets = secrets or []

    def _cmd(self, args: list[str]) -> list[str]:
        return ["git", f"--git-dir={self.git_dir}", *args]

    def run(self, *args: str, timeout: int = 600, check: bool = True, input_text: str | None = None) -> str:
        try:
            proc = subprocess.run(self._cmd(list(args)), env=self.env, capture_output=True, timeout=timeout,
                                  input=input_text.encode("utf-8") if input_text is not None else None)
        except subprocess.TimeoutExpired as exc:
            raise GitError(f"git {args[0]} timed out after {timeout}s") from exc
        if check and proc.returncode != 0:
            err = _sanitize(proc.stderr.decode("utf-8", "replace").strip(), self._secrets)
            if "dubious ownership" in err.lower():
                raise GitError(f"Git refuses to read this repository because another user account owns it. Run {APP_NAME} "
                               f"as the folder's owner. Details: {err[:300]}")
            raise GitError(f"git {args[0]} failed: {err[:500]}")
        return proc.stdout.decode("utf-8", "replace")

    def rev_parse(self, ref: str) -> str | None:
        out = self.run("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", check=False).strip()
        return out or None

    def head_branch(self) -> str | None:
        out = self.run("symbolic-ref", "-q", "--short", "HEAD", check=False).strip()
        return out or None

    def branches(self) -> list[str]:
        out = self.run("for-each-ref", "--format=%(refname)", "refs/heads", check=False)
        names = sorted(line.strip()[len("refs/heads/"):] for line in out.splitlines() if line.strip().startswith("refs/heads/"))
        current = self.head_branch()
        if current in names:
            names.remove(current)
            names.insert(0, current)
        return names

    def tree(self, ref: str) -> list[TreeEntry]:
        """Every file in the tree of `ref`, with its size (one `git ls-tree -r -l` call)."""
        out = self.run("-c", "core.quotePath=false", "ls-tree", "-r", "-l", "-z", "--full-tree", ref, timeout=600)
        entries = []
        for entry in out.split("\0"):
            if not entry:
                continue
            meta, _, path = entry.partition("\t")
            bits = meta.split()
            if len(bits) != 4:
                continue
            mode, kind, sha, size = bits
            entries.append(TreeEntry(path=path, mode=mode, kind=kind, sha=sha, size=int(size) if size.isdigit() else -1))
        return entries

    def read_blobs(self, shas: list[str]) -> Iterator[tuple[str, bytes]]:
        """Stream blob contents through a single `git cat-file --batch` process."""
        if not shas:
            return
        proc = subprocess.Popen(self._cmd(["cat-file", "--batch"]), env=self.env, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        assert proc.stdin is not None and proc.stdout is not None

        def feed() -> None:
            try:
                for sha in shas:
                    proc.stdin.write((sha + "\n").encode())
                proc.stdin.close()
            except (BrokenPipeError, OSError):
                pass

        writer = threading.Thread(target=feed, daemon=True)
        writer.start()
        try:
            stdout = proc.stdout
            while True:
                header = stdout.readline()
                if not header:
                    break
                bits = header.decode("utf-8", "replace").split()
                if len(bits) < 2 or bits[1] == "missing":
                    continue
                size = int(bits[2]) if len(bits) > 2 else 0
                data = stdout.read(size)
                stdout.read(1)  # trailing LF
                if bits[1] == "blob":
                    yield bits[0], data
        finally:
            try:
                proc.kill()
            except OSError:
                pass
            proc.wait()
            writer.join(timeout=5)
            # Close our ends of the pipes: kill() and wait() do not, and the server runs many scans in one process.
            for pipe in (proc.stdout, proc.stdin):
                try:
                    pipe.close()
                except (OSError, ValueError):
                    pass


def build_env(work_dir: Path, auth_header: str | None, allow_file: bool) -> dict[str, str]:
    """Environment for every git invocation: isolated config, no prompts, no hooks, https only."""
    work_dir.mkdir(parents=True, exist_ok=True)
    empty_cfg = work_dir / "empty.gitconfig"
    if not empty_cfg.exists():
        empty_cfg.write_text("", encoding="utf-8")
    hooks_dir = work_dir / "no-hooks"
    hooks_dir.mkdir(exist_ok=True)
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith("GIT_") or k.upper() in {"GIT_SSL_CAINFO", "GIT_SSL_CAPATH"}}
    env.update({
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(empty_cfg),
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GCM_INTERACTIVE": "never",
        "GIT_ASKPASS": "",
        "SSH_ASKPASS": "",
    })
    config = [
        ("core.hooksPath", str(hooks_dir)),
        ("core.askPass", ""),
        ("credential.helper", ""),
        ("protocol.allow", "never"),
        ("protocol.https.allow", "always"),
        ("protocol.file.allow", "always" if allow_file else "never"),
        ("core.longpaths", "true"),
        ("core.fsmonitor", "false"),
        ("http.followRedirects", "initial"),
    ]
    if auth_header:
        config.append(("http.extraHeader", f"Authorization: {auth_header}"))
    env["GIT_CONFIG_COUNT"] = str(len(config))
    for i, (key, value) in enumerate(config):
        env[f"GIT_CONFIG_KEY_{i}"] = key
        env[f"GIT_CONFIG_VALUE_{i}"] = value
    return env


# A download that a retry can fix: the connection was cut mid-transfer (proxies, VPNs and firewalls cut long
# downloads), an HTTP/2 stream was reset, or the server was busy.
_TRANSIENT = re.compile(
    r"rpc failed|early eof|unexpected disconnect|connection (?:was )?reset|remote end hung up|transfer closed"
    r"|curl (?:18|28|52|55|56|92)\b|http/2 stream|index-pack|operation timed out|failed to receive"
    r"|returned error: 5\d\d|timed out after",
    re.I,
)
_HTTP11 = ["-c", "http.version=HTTP/1.1"]  # HTTP/2 streams through proxies are a frequent cause of resets
_TRIES = 3


def _discard_partial(git_dir: Path) -> None:
    """A cut-off download leaves a half-written pack behind: remove it (it can be large)."""
    pack_dir = git_dir / "objects" / "pack"
    for pattern in ("tmp_pack_*", "tmp_idx_*", "tmp_rev_*"):
        for f in pack_dir.glob(pattern):
            try:
                f.unlink()
            except OSError:
                pass


def fetch_branch(clone_url: str, branch: str, dest: Path, env: dict[str, str], timeout: int, secrets: list[str],
                 auth_hint: str = "Sign in again (the account needs Code: Read on the repository).",
                 notify: Callable[[str], None] | None = None,
                 sleep: Callable[[float], None] = time.sleep) -> tuple[GitRepo, str]:
    """Fetch the latest commit of one branch into a new bare repository. Returns the repository and the commit id.

    Only that commit's files are downloaded (--depth=1): MI-Scan reads current files, not history.
    A connection cut mid-download is retried over HTTP/1.1.
    """
    say = notify or (lambda message: None)
    dest.mkdir(parents=True, exist_ok=True)
    init = subprocess.run(["git", "init", "--bare", "--quiet", str(dest)], env=env, capture_output=True, timeout=120)
    if init.returncode != 0:
        raise GitError(f"git init failed: {init.stderr.decode('utf-8', 'replace')[:300]}")
    repo = GitRepo(dest, env, secrets)
    repo.run("config", "remote.origin.url", clone_url)
    ref = f"refs/heads/{branch}"
    args = ["fetch", "--quiet", "--no-tags", "--depth=1", "origin", f"+{ref}:{ref}"]
    deadline = time.monotonic() + 2 * timeout
    rc, err = 1, ""
    for attempt in range(_TRIES):
        cmd = repo._cmd(args)
        if attempt:
            cmd = [cmd[0], *_HTTP11, *cmd[1:]]
        remaining = int(deadline - time.monotonic())
        if remaining <= 0:
            err = f"timed out after {2 * timeout}s"
            break
        try:
            proc = subprocess.run(cmd, env=env, capture_output=True, timeout=min(timeout, remaining))
            rc, err = proc.returncode, _sanitize(proc.stderr.decode("utf-8", "replace").strip(), secrets)
        except subprocess.TimeoutExpired:
            rc, err = 1, f"git fetch timed out after {min(timeout, remaining)}s"
        if rc == 0:
            break
        _discard_partial(dest)
        if not _TRANSIENT.search(err) or attempt + 1 >= _TRIES or time.monotonic() >= deadline:
            break
        say(f"The connection was reset during the download; retrying over HTTP/1.1 ({attempt + 2}/{_TRIES})")
        sleep(min(30, 5 * 2 ** attempt))
    if rc != 0:
        lowered = err.lower()
        if "couldn't find remote ref" in lowered or "could not find remote ref" in lowered:
            raise GitError(f"Branch '{branch}' was not found in the repository (it may have been deleted or renamed).")
        if "authentication" in lowered or "403" in lowered or "401" in lowered or "could not read username" in lowered:
            raise GitError(f"Download was refused: authentication required. {auth_hint} Details: {err[:300]}")
        if "not found" in lowered or "does not exist" in lowered or "does not appear to be a git repository" in lowered:
            raise GitError(f"Repository not found (or no access): {err[:300]}")
        if _TRANSIENT.search(err):
            host = urlsplit(clone_url).hostname or "the repository host"
            raise GitError(f"Download failed: the connection to {host} was cut repeatedly ({_TRIES} attempts, including "
                           "over HTTP/1.1). A proxy, VPN or firewall may be cutting the download: try again later, or set "
                           f"HTTPS_PROXY if your network needs a proxy. Details: {err[:300]}")
        raise GitError(f"Download failed: {err[:500]}")
    sha = repo.rev_parse(ref)
    if not sha:
        raise GitError(f"Branch '{branch}' was fetched but has no commit.")
    return repo, sha


# ---------------------------------------------------------------------------------------- local repositories


def local_git_dir(path: Path) -> Path:
    """The git directory of a working copy: <path>/.git, or the one a .git file points to (worktrees, submodules)."""
    dotgit = path / ".git"
    if dotgit.is_dir():
        return dotgit
    if dotgit.is_file():
        text = dotgit.read_text(encoding="utf-8", errors="replace").strip()
        if text.startswith("gitdir:"):
            target = Path(text[len("gitdir:"):].strip())
            if not target.is_absolute():
                target = (path / target).resolve()
            if target.is_dir():
                return target
    raise GitError(f"{path} is not a git repository.")


def open_local(path: Path, env: dict[str, str]) -> GitRepo:
    return GitRepo(local_git_dir(path), env)


# ---------------------------------------------------------------------------------------- folders


@dataclass
class FolderEntry:
    path: str  # relative, with forward slashes
    full: Path
    size: int


def walk_folder(root: Path, skip_dirs: Iterable[str]) -> tuple[list[FolderEntry], list[tuple[str, str]]]:
    """Files under `root`, without entering skipped folders or following links out of the folder.

    Returns the files and the skipped entries as (path, reason).
    """
    root = root.resolve()
    skip = {d.lower() for d in skip_dirs}
    files: list[FolderEntry] = []
    skipped: list[tuple[str, str]] = []
    seen: set[str] = set()

    def rel(p: Path) -> str:
        return p.relative_to(root).as_posix()

    def walk(folder: Path) -> None:
        try:
            real = str(folder.resolve())
        except OSError:
            return
        if real in seen:
            return
        seen.add(real)
        try:
            entries = sorted(os.scandir(folder), key=lambda e: e.name)
        except OSError as exc:
            skipped.append((rel(folder) + "/", f"folder could not be read ({exc.strerror or exc})"))
            return
        for entry in entries:
            full = Path(entry.path)
            try:
                if entry.is_symlink() or _is_junction(entry):
                    skipped.append((rel(full), "link (not followed)"))
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name.lower() in skip:
                        skipped.append((rel(full) + "/", "folder skipped (vendored, generated or tooling folder)"))
                        continue
                    walk(full)
                elif entry.is_file(follow_symlinks=False):
                    files.append(FolderEntry(path=rel(full), full=full, size=entry.stat(follow_symlinks=False).st_size))
            except OSError as exc:
                skipped.append((rel(full), f"could not be read ({exc.strerror or exc})"))

    walk(root)
    return files, skipped


def _is_junction(entry: os.DirEntry) -> bool:
    """Windows directory junctions are links too, but os.DirEntry.is_symlink() does not report them before 3.12."""
    if sys.platform != "win32":
        return False
    try:
        attrs = entry.stat(follow_symlinks=False).st_file_attributes  # type: ignore[attr-defined]
    except (OSError, AttributeError):
        return False
    return bool(attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def read_file(path: Path, limit: int) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(limit + 1)


def force_rmtree(path: Path) -> None:
    """Delete a work folder, including read-only pack files on Windows."""
    if not path.exists():
        return

    def retry(func, p, _exc):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=retry)
    else:
        shutil.rmtree(path, onerror=retry)
