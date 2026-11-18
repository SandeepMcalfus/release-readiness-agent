"""Git access: snapshots of a tree at a ref (or the working tree) and the change set between two.

Everything is read-only here. Change mode uses `GitRepo.run` for its write operations.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
import weakref
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .errors import GitError
from .util.paths import filter_paths, normalize
from .util.text import decode_bytes

WORKTREE = ":worktree"  # sentinel ref meaning "files on disk, including uncommitted changes"
DEFAULT_EXCLUDES = (
    ".git/**",
    "**/node_modules/**",
    "**/.venv/**",
    "**/venv/**",
    "**/target/**",
    "**/build/**",
    "**/dist/**",
    "**/.gradle/**",
    "**/__pycache__/**",
    ".release-agent/**",
)
MAX_FILE_BYTES = 5 * 1024 * 1024


# --------------------------------------------------------------------------- git runner


class GitRepo:
    """Thin wrapper that runs git commands in one repository and queries refs and state."""

    def __init__(self, root: str | os.PathLike[str]):
        """Bind to the repository at `root`; raises GitError if git is not on PATH."""
        self.root = Path(root).resolve()
        if shutil.which("git") is None:
            raise GitError("git executable not found on PATH")

    @staticmethod
    def _env(env: dict[str, str] | None = None) -> dict[str, str]:
        """Process environment for git: no terminal prompts, C locale, plus any overrides."""
        full_env = dict(os.environ)
        full_env.setdefault("GIT_TERMINAL_PROMPT", "0")
        full_env["LC_ALL"] = "C"
        if env:
            full_env.update(env)
        return full_env

    def run(
        self,
        *args: str,
        check: bool = True,
        input_bytes: bytes | None = None,
        env: dict[str, str] | None = None,
        timeout: float = 300,
    ) -> subprocess.CompletedProcess[bytes]:
        """Run `git <args>` in the repo root and return the completed process.

        Raises GitError on timeout, or on a non-zero exit when `check` is true.
        """
        full_env = self._env(env)
        try:
            proc = subprocess.run(
                ["git", "-c", "core.quotepath=off", *args],
                cwd=self.root,
                capture_output=True,
                input=input_bytes,
                env=full_env,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise GitError(f"git {' '.join(args)} timed out after {timeout}s") from exc
        if check and proc.returncode != 0:
            err = proc.stderr.decode("utf-8", "replace").strip()
            raise GitError(f"git {' '.join(args)} failed: {err or proc.returncode}")
        return proc

    def out(self, *args: str, check: bool = True) -> str:
        """Run a git command and return its stdout as stripped text."""
        return self.run(*args, check=check).stdout.decode("utf-8", "replace").strip()

    # -- queries -------------------------------------------------------------

    @staticmethod
    def is_repo(path: str | os.PathLike[str]) -> bool:
        """True if git is installed and `path` is inside a git work tree."""
        if shutil.which("git") is None:
            return False
        proc = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=path,
            capture_output=True,
            check=False,
        )
        return proc.returncode == 0 and proc.stdout.strip() == b"true"

    def toplevel(self) -> Path:
        """Top-level directory of the work tree containing the repo root."""
        return Path(self.out("rev-parse", "--show-toplevel"))

    def is_shallow(self) -> bool:
        """True if the repository is a shallow clone."""
        return self.out("rev-parse", "--is-shallow-repository", check=False) == "true"

    def has_commits(self) -> bool:
        """True if HEAD points at a commit (the repository is not empty)."""
        return self.run("rev-parse", "--verify", "-q", "HEAD", check=False).returncode == 0

    def resolve(self, ref: str) -> str:
        """Commit SHA for `ref`.

        Raises GitError if it cannot be resolved, hinting at shallow clones or a missing
        `origin/` prefix.
        """
        proc = self.run("rev-parse", "--verify", "-q", f"{ref}^{{commit}}", check=False)
        if proc.returncode != 0:
            hint = ""
            if self.is_shallow():
                hint = (
                    " The repository is a shallow clone; fetch full history "
                    "(e.g. actions/checkout with fetch-depth: 0, or `git fetch --unshallow`)."
                )
            elif not ref.startswith("origin/") and self.run(
                "rev-parse", "--verify", "-q", f"origin/{ref}^{{commit}}", check=False
            ).returncode == 0:
                hint = f" Did you mean origin/{ref}?"
            raise GitError(f"cannot resolve git ref {ref!r}.{hint}")
        return proc.stdout.decode().strip()

    def ref_exists(self, ref: str) -> bool:
        """True if `ref` resolves to a commit."""
        return self.run("rev-parse", "--verify", "-q", f"{ref}^{{commit}}", check=False).returncode == 0

    def merge_base(self, a: str, b: str) -> str | None:
        """Merge-base commit SHA of `a` and `b`, or None if they share no history."""
        proc = self.run("merge-base", a, b, check=False)
        if proc.returncode != 0:
            return None
        return proc.stdout.decode().strip() or None

    def previous_tag(self, ref: str) -> str | None:
        """Nearest tag reachable from the parent of `ref`, or None if there is none."""
        proc = self.run("describe", "--tags", "--abbrev=0", f"{ref}^", check=False)
        if proc.returncode != 0:
            return None
        return proc.stdout.decode().strip() or None

    def default_branch(self, remote: str = "origin") -> str | None:
        """Name of the default branch, from `<remote>/HEAD` or else a common branch name.

        Falls back to the first of main/master/develop/trunk that exists; None if none do.
        """
        proc = self.run("symbolic-ref", "-q", f"refs/remotes/{remote}/HEAD", check=False)
        if proc.returncode == 0:
            return proc.stdout.decode().strip().rsplit("/", 1)[-1]
        for cand in ("main", "master", "develop", "trunk"):
            if self.ref_exists(f"{remote}/{cand}") or self.ref_exists(cand):
                return cand
        return None

    def current_branch(self) -> str | None:
        """Checked-out branch name, or None when HEAD is detached."""
        b = self.out("rev-parse", "--abbrev-ref", "HEAD", check=False)
        return None if b in ("", "HEAD") else b

    def remote_url(self, remote: str = "origin") -> str | None:
        """URL configured for `remote`, or None if the remote does not exist."""
        proc = self.run("remote", "get-url", remote, check=False)
        return proc.stdout.decode().strip() if proc.returncode == 0 else None

    def is_dirty(self) -> bool:
        """True if tracked files have uncommitted changes (untracked files are ignored)."""
        return bool(self.out("status", "--porcelain", "--untracked-files=no"))


# --------------------------------------------------------------------------- snapshots


class Snapshot:
    """Read-only view of a source tree."""

    label: str = ""

    def list_files(self) -> list[str]:
        """All file paths in the tree, normalized and relative to its root."""
        raise NotImplementedError

    def read_bytes(self, path: str) -> bytes | None:
        """Raw content of `path`, or None if it is absent or unreadable."""
        raise NotImplementedError

    def read_text(self, path: str) -> str | None:
        """Decoded text content of `path`, or None if it cannot be read."""
        data = self.read_bytes(normalize(path))
        if data is None:
            return None
        return decode_bytes(data)

    def exists(self, path: str) -> bool:
        """True if `path` is a file in this snapshot."""
        return normalize(path) in self._fileset()

    def glob(self, include: Iterable[str], exclude: Iterable[str] = ()) -> list[str]:
        """Files matching any `include` pattern and no exclude pattern (DEFAULT_EXCLUDES added).

        Results are cached per pattern set; a fresh list is returned each call.
        """
        key = (tuple(include), tuple(exclude))
        cache = self.__dict__.setdefault("_glob_cache", {})
        if key not in cache:
            cache[key] = filter_paths(self.list_files(), key[0], [*DEFAULT_EXCLUDES, *key[1]])
        return list(cache[key])

    def _fileset(self) -> set[str]:
        """Cached set of all file paths, for fast membership tests."""
        cache = getattr(self, "_fs_cache", None)
        if cache is None:
            cache = set(self.list_files())
            self._fs_cache = cache
        return cache


class EmptySnapshot(Snapshot):
    """Snapshot with no files; the baseline when there is nothing to compare against."""

    label = "(empty)"

    def list_files(self) -> list[str]:
        """No files."""
        return []

    def read_bytes(self, path: str) -> bytes | None:
        """Always None: nothing exists in an empty snapshot."""
        return None


class DirectorySnapshot(Snapshot):
    """Files on disk. Inside a git repo, honours .gitignore (tracked + untracked-not-ignored)."""

    def __init__(self, root: str | os.PathLike[str], git: GitRepo | None = None):
        """Snapshot the directory `root`; pass `git` to list files the way git sees them."""
        self.root = Path(root).resolve()
        self.git = git
        self.label = "working tree"
        self._files: list[str] | None = None

    def list_files(self) -> list[str]:
        """Sorted files on disk, cached after the first call.

        With git: tracked plus untracked-not-ignored files that still exist. Without git: a
        directory walk that skips .git, node_modules, .venv, __pycache__ and symlinks.
        """
        if self._files is not None:
            return self._files
        files: list[str]
        if self.git is not None:
            out = self.git.run(
                "ls-files", "-z", "--cached", "--others", "--exclude-standard"
            ).stdout
            files = [normalize(p.decode("utf-8", "replace")) for p in out.split(b"\x00") if p]
            files = [f for f in files if (self.root / f).is_file()]  # drop deleted-unstaged
        else:
            files = []
            for dirpath, dirnames, filenames in os.walk(self.root):
                dirnames[:] = [
                    d for d in dirnames if d not in {".git", "node_modules", ".venv", "__pycache__"}
                ]
                for fn in filenames:
                    full = Path(dirpath) / fn
                    if full.is_symlink():
                        continue
                    files.append(normalize(str(full.relative_to(self.root))))
        self._files = sorted(set(files))
        return self._files

    def read_bytes(self, path: str) -> bytes | None:
        """File content from disk; None if missing, outside the root, or over MAX_FILE_BYTES."""
        p = (self.root / normalize(path)).resolve()
        # Never escape the root through symlinks or "..".
        if self.root not in p.parents and p != self.root:
            return None
        if not p.is_file():
            return None
        if p.stat().st_size > MAX_FILE_BYTES:
            return None
        return p.read_bytes()


class _BlobReader:
    """One long-running `git cat-file --batch` process shared by all reads of a repository.

    Starting a git process per file dominates the run time on large diffs; the batch protocol
    serves any number of blobs over one pipe. Thread-safe (checks run in parallel).
    """

    def __init__(self, git: GitRepo):
        """Prepare a reader for `git`; the process is started lazily on the first read."""
        self.git = git
        self.lock = threading.Lock()
        self.proc: subprocess.Popen[bytes] | None = None
        self.broken = False

    def _start(self) -> subprocess.Popen[bytes]:
        """Spawn `git cat-file --batch` and register it to be stopped when the reader dies."""
        proc = subprocess.Popen(
            ["git", "-c", "core.quotepath=off", "cat-file", "--batch"],
            cwd=self.git.root,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=self.git._env(),
        )
        weakref.finalize(self, _BlobReader._stop, proc)
        return proc

    @staticmethod
    def _stop(proc: subprocess.Popen[bytes]) -> None:
        """Close the process's stdin and wait for it to exit, killing it if that fails."""
        try:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            proc.kill()

    def read(self, object_id: str) -> bytes | None:
        """Blob content, or None if it does not exist. Raises OSError/ValueError on a broken pipe."""
        with self.lock:
            if self.proc is None or self.proc.poll() is not None:
                self.proc = self._start()
            assert self.proc.stdin and self.proc.stdout
            self.proc.stdin.write(object_id.encode() + b"\n")
            self.proc.stdin.flush()
            header = self.proc.stdout.readline()
            if not header:
                raise OSError("git cat-file --batch exited")
            parts = header.split()
            if len(parts) == 2 and parts[1] in (b"missing", b"ambiguous"):
                return None
            if len(parts) != 3:
                raise ValueError(f"unexpected cat-file header {header!r}")
            size = int(parts[2])
            data = self.proc.stdout.read(size)
            self.proc.stdout.read(1)  # trailing newline
            if len(data) != size:
                raise OSError("short read from git cat-file --batch")
            return data if parts[1] == b"blob" else None


def _blob_reader(git: GitRepo) -> _BlobReader:
    """The `_BlobReader` attached to `git`, creating and caching one on first use."""
    reader = getattr(git, "_blob_reader", None)
    if reader is None:
        reader = _BlobReader(git)
        git._blob_reader = reader  # type: ignore[attr-defined]
    return reader


class GitRefSnapshot(Snapshot):
    """Tree of a committed git ref, read straight from the object store."""

    def __init__(self, git: GitRepo, ref: str):
        """Resolve `ref` to a commit SHA (raises GitError if it cannot be resolved)."""
        self.git = git
        self.ref = ref
        self.sha = git.resolve(ref)
        self.label = ref
        self._files: list[str] | None = None
        self._blobs: dict[str, tuple[str, int]] = {}  # path -> (object id, size)
        self._cache: dict[str, bytes | None] = {}

    def list_files(self) -> list[str]:
        """Sorted paths in the commit's tree via `git ls-tree`, cached after the first call.

        Also records each blob's object id and size so reads need no per-file lookup.
        """
        if self._files is None:
            # -l adds object id and size, so reads need no extra git call per file
            out = self.git.run("ls-tree", "-r", "-z", "-l", self.sha).stdout
            files: list[str] = []
            for entry in out.split(b"\x00"):
                if not entry or b"\t" not in entry:
                    continue
                meta, raw_path = entry.split(b"\t", 1)
                path = normalize(raw_path.decode("utf-8", "replace"))
                files.append(path)
                fields = meta.split()
                if len(fields) == 4 and fields[1] == b"blob" and fields[3].isdigit():
                    self._blobs[path] = (fields[2].decode(), int(fields[3]))
            self._files = sorted(files)
        return self._files

    def read_bytes(self, path: str) -> bytes | None:
        """Blob content at this ref, cached; None if absent, a submodule, or too large.

        Uses the shared batch reader, falling back to one `git cat-file` per file if it fails.
        """
        path = normalize(path)
        if path in self._cache:
            return self._cache[path]
        self.list_files()
        blob = self._blobs.get(path)
        if blob is None or blob[1] > MAX_FILE_BYTES:  # absent, submodule, or too large
            self._cache[path] = None
            return None
        data: bytes | None
        reader = _blob_reader(self.git)
        try:
            if reader.broken:
                raise OSError("batch reader disabled")
            data = reader.read(blob[0])
        except (OSError, ValueError):
            reader.broken = True  # fall back to one git call per file from now on
            proc = self.git.run("cat-file", "blob", blob[0], check=False)
            data = proc.stdout if proc.returncode == 0 else None
        self._cache[path] = data
        return data


# --------------------------------------------------------------------------- change set


@dataclass(frozen=True)
class FileChange:
    """One changed file: its path, git status letter and, for renames/copies, the old path."""

    path: str
    status: str  # A, M, D, R, C, T
    old_path: str | None = None

    @property
    def is_added(self) -> bool:
        """True if the file was added."""
        return self.status == "A"

    @property
    def is_deleted(self) -> bool:
        """True if the file was deleted."""
        return self.status == "D"


@dataclass
class ChangeSet:
    """Files changed between base and head."""

    files: list[FileChange] = field(default_factory=list)
    full_scan: bool = False  # no baseline: every file is treated as added

    def paths(self) -> list[str]:
        """Current paths of all changed files."""
        return [c.path for c in self.files]

    def touched(self, include: Iterable[str], exclude: Iterable[str] = ()) -> list[FileChange]:
        """Changes whose new or old path matches the include/exclude glob patterns."""
        inc, exc = list(include), list(exclude)
        out = []
        for c in self.files:
            names = [c.path] + ([c.old_path] if c.old_path else [])
            if any(filter_paths([n], inc, exc) for n in names):
                out.append(c)
        return out

    def by_path(self) -> dict[str, FileChange]:
        """Changes keyed by their current path."""
        return {c.path: c for c in self.files}

    def __len__(self) -> int:
        """Number of changed files."""
        return len(self.files)


def _parse_name_status(raw: bytes) -> list[FileChange]:
    """Parse `git diff -z --name-status` output into FileChange records.

    Renames and copies (R/C) carry both old and new paths; truncated trailing entries are dropped.
    """
    parts = [p.decode("utf-8", "replace") for p in raw.split(b"\x00")]
    out: list[FileChange] = []
    i = 0
    while i < len(parts):
        status = parts[i]
        if not status:
            i += 1
            continue
        code = status[0]
        if code in ("R", "C"):
            if i + 2 >= len(parts):
                break
            old, new = parts[i + 1], parts[i + 2]
            out.append(FileChange(normalize(new), code, normalize(old)))
            i += 3
        else:
            if i + 1 >= len(parts):
                break
            out.append(FileChange(normalize(parts[i + 1]), code))
            i += 2
    return out


def diff_snapshots(base: Snapshot, head: Snapshot) -> ChangeSet:
    """Content diff for snapshots without git (or mixed sources)."""
    bfiles, hfiles = set(base.list_files()), set(head.list_files())
    changes: list[FileChange] = []
    for p in sorted(hfiles - bfiles):
        changes.append(FileChange(p, "A"))
    for p in sorted(bfiles - hfiles):
        changes.append(FileChange(p, "D"))
    for p in sorted(bfiles & hfiles):
        if base.read_bytes(p) != head.read_bytes(p):
            changes.append(FileChange(p, "M"))
    return ChangeSet(changes)


@dataclass
class Workspace:
    """Everything a check needs to know about the code being released."""

    root: Path
    base: Snapshot
    head: Snapshot
    changes: ChangeSet
    base_label: str | None
    head_label: str | None
    git: GitRepo | None = None
    notes: list[str] = field(default_factory=list)


def open_workspace(
    root: str | os.PathLike[str],
    *,
    base: str | None = None,
    head: str | None = None,
    release: str | None = None,
    base_dir: str | os.PathLike[str] | None = None,
    auto_base: bool = True,
) -> Workspace:
    """Build a Workspace.

    - head: a git ref, or None / ":worktree" for files on disk (uncommitted changes included).
    - base: a git ref. If None and auto_base, use merge-base with the default branch
      (PR semantics) or, if `release` is given, the previous tag (release semantics).
    - release: a tag/ref being released; implies head=release, base=previous tag.
    - base_dir: compare against another directory instead of a git ref (no git needed).
    """
    root_path = Path(root).resolve()
    if not root_path.is_dir():
        raise GitError(f"repository path does not exist or is not a directory: {root_path}")
    notes: list[str] = []

    if base_dir is not None:
        base_snap: Snapshot = DirectorySnapshot(base_dir)
        head_snap: Snapshot = DirectorySnapshot(root_path)
        return Workspace(
            root_path, base_snap, head_snap, diff_snapshots(base_snap, head_snap),
            str(base_dir), "working tree", None, notes,
        )

    if not GitRepo.is_repo(root_path):
        if base or release or (head and head != WORKTREE):
            raise GitError(f"{root_path} is not a git repository; cannot use refs")
        head_snap = DirectorySnapshot(root_path)
        notes.append("Not a git repository: no baseline, every file treated as new (full scan).")
        changes = ChangeSet([FileChange(p, "A") for p in head_snap.list_files()], full_scan=True)
        return Workspace(root_path, EmptySnapshot(), head_snap, changes, None, "working tree", None, notes)

    git = GitRepo(root_path)
    top = git.toplevel()
    if top.resolve() != root_path:
        notes.append(f"Using repository root {top} (given {root_path}).")
        root_path = top.resolve()
        git = GitRepo(root_path)

    if not git.has_commits():
        head_snap = DirectorySnapshot(root_path, git)
        notes.append("Repository has no commits yet: full scan, every file treated as new.")
        changes = ChangeSet([FileChange(p, "A") for p in head_snap.list_files()], full_scan=True)
        return Workspace(root_path, EmptySnapshot(), head_snap, changes, None, "working tree", git, notes)

    if release:
        head = head or release
        if base is None:
            base = git.previous_tag(release)
            if base is None:
                notes.append(f"No tag before {release}: comparing against the first commit's parent (full history).")
            else:
                notes.append(f"Release {release}: comparing against previous tag {base}.")

    worktree_head = head in (None, "", WORKTREE)

    if base is None and auto_base and not release:
        head_ref = "HEAD" if worktree_head else head
        head_sha = git.resolve(head_ref)  # type: ignore[arg-type]
        default = git.default_branch()
        for cand in [f"origin/{default}", default] if default else []:
            if not git.ref_exists(cand):
                continue
            mb = git.merge_base(cand, head_ref)  # type: ignore[arg-type]
            if mb and (mb != head_sha or worktree_head):
                base = mb
                notes.append(f"Base: merge-base with {cand} ({mb[:12]}).")
            break
        if base is None:
            if worktree_head:
                base = "HEAD"
                notes.append("Base: HEAD (checking uncommitted changes only).")
            elif git.ref_exists(f"{head}~1"):
                base = f"{head}~1"
                notes.append(f"Base: {base} (head is the tip of the default branch).")

    head_label = "working tree" if worktree_head else head
    if worktree_head:
        head_snap = DirectorySnapshot(root_path, git)
    else:
        head_snap = GitRefSnapshot(git, head)  # type: ignore[arg-type]

    if base is None:
        base_snap = EmptySnapshot()
        changes = ChangeSet([FileChange(p, "A") for p in head_snap.list_files()], full_scan=True)
        notes.append("No baseline found: full scan, every file treated as new.")
        return Workspace(root_path, base_snap, head_snap, changes, None, head_label, git, notes)

    base_sha = git.resolve(base)
    base_snap = GitRefSnapshot(git, base)

    if worktree_head:
        raw = git.run("diff", "-z", "--name-status", "-M", "--no-ext-diff", base_sha).stdout
        changes = ChangeSet(_parse_name_status(raw))
        untracked = git.run("ls-files", "-z", "--others", "--exclude-standard").stdout
        known = {c.path for c in changes.files}
        for p in untracked.split(b"\x00"):
            if p:
                np = normalize(p.decode("utf-8", "replace"))
                if np not in known:
                    changes.files.append(FileChange(np, "A"))
    else:
        head_sha = git.resolve(head)  # type: ignore[arg-type]
        raw = git.run("diff", "-z", "--name-status", "-M", "--no-ext-diff", base_sha, head_sha).stdout
        changes = ChangeSet(_parse_name_status(raw))

    # Type changes (T) are treated as modifications.
    changes.files = [
        FileChange(c.path, "M", c.old_path) if c.status == "T" else c for c in changes.files
    ]
    return Workspace(root_path, base_snap, head_snap, changes, base, head_label, git, notes)
