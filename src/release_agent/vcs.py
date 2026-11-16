"""Git access: snapshots of a tree at a ref (or the working tree) and the change set between two.

Everything is read-only here. Change mode uses `GitRepo.run` for its write operations.
"""

from __future__ import annotations

import os
import shutil
import subprocess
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
    def __init__(self, root: str | os.PathLike[str]):
        self.root = Path(root).resolve()
        if shutil.which("git") is None:
            raise GitError("git executable not found on PATH")

    def run(
        self,
        *args: str,
        check: bool = True,
        input_bytes: bytes | None = None,
        env: dict[str, str] | None = None,
        timeout: float = 300,
    ) -> subprocess.CompletedProcess[bytes]:
        full_env = dict(os.environ)
        full_env.setdefault("GIT_TERMINAL_PROMPT", "0")
        full_env["LC_ALL"] = "C"
        if env:
            full_env.update(env)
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
        return self.run(*args, check=check).stdout.decode("utf-8", "replace").strip()

    # -- queries -------------------------------------------------------------

    @staticmethod
    def is_repo(path: str | os.PathLike[str]) -> bool:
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
        return Path(self.out("rev-parse", "--show-toplevel"))

    def is_shallow(self) -> bool:
        return self.out("rev-parse", "--is-shallow-repository", check=False) == "true"

    def has_commits(self) -> bool:
        return self.run("rev-parse", "--verify", "-q", "HEAD", check=False).returncode == 0

    def resolve(self, ref: str) -> str:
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
        return self.run("rev-parse", "--verify", "-q", f"{ref}^{{commit}}", check=False).returncode == 0

    def merge_base(self, a: str, b: str) -> str | None:
        proc = self.run("merge-base", a, b, check=False)
        if proc.returncode != 0:
            return None
        return proc.stdout.decode().strip() or None

    def previous_tag(self, ref: str) -> str | None:
        proc = self.run("describe", "--tags", "--abbrev=0", f"{ref}^", check=False)
        if proc.returncode != 0:
            return None
        return proc.stdout.decode().strip() or None

    def default_branch(self, remote: str = "origin") -> str | None:
        proc = self.run("symbolic-ref", "-q", f"refs/remotes/{remote}/HEAD", check=False)
        if proc.returncode == 0:
            return proc.stdout.decode().strip().rsplit("/", 1)[-1]
        for cand in ("main", "master", "develop", "trunk"):
            if self.ref_exists(f"{remote}/{cand}") or self.ref_exists(cand):
                return cand
        return None

    def current_branch(self) -> str | None:
        b = self.out("rev-parse", "--abbrev-ref", "HEAD", check=False)
        return None if b in ("", "HEAD") else b

    def remote_url(self, remote: str = "origin") -> str | None:
        proc = self.run("remote", "get-url", remote, check=False)
        return proc.stdout.decode().strip() if proc.returncode == 0 else None

    def is_dirty(self) -> bool:
        return bool(self.out("status", "--porcelain", "--untracked-files=no"))


# --------------------------------------------------------------------------- snapshots


class Snapshot:
    """Read-only view of a source tree."""

    label: str = ""

    def list_files(self) -> list[str]:
        raise NotImplementedError

    def read_bytes(self, path: str) -> bytes | None:
        raise NotImplementedError

    def read_text(self, path: str) -> str | None:
        data = self.read_bytes(normalize(path))
        if data is None:
            return None
        return decode_bytes(data)

    def exists(self, path: str) -> bool:
        return normalize(path) in self._fileset()

    def glob(self, include: Iterable[str], exclude: Iterable[str] = ()) -> list[str]:
        return filter_paths(self.list_files(), include, [*DEFAULT_EXCLUDES, *exclude])

    def _fileset(self) -> set[str]:
        cache = getattr(self, "_fs_cache", None)
        if cache is None:
            cache = set(self.list_files())
            self._fs_cache = cache
        return cache


class EmptySnapshot(Snapshot):
    label = "(empty)"

    def list_files(self) -> list[str]:
        return []

    def read_bytes(self, path: str) -> bytes | None:
        return None


class DirectorySnapshot(Snapshot):
    """Files on disk. Inside a git repo, honours .gitignore (tracked + untracked-not-ignored)."""

    def __init__(self, root: str | os.PathLike[str], git: GitRepo | None = None):
        self.root = Path(root).resolve()
        self.git = git
        self.label = "working tree"
        self._files: list[str] | None = None

    def list_files(self) -> list[str]:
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
        p = (self.root / normalize(path)).resolve()
        # Never escape the root through symlinks or "..".
        if self.root not in p.parents and p != self.root:
            return None
        if not p.is_file():
            return None
        if p.stat().st_size > MAX_FILE_BYTES:
            return None
        return p.read_bytes()


class GitRefSnapshot(Snapshot):
    def __init__(self, git: GitRepo, ref: str):
        self.git = git
        self.ref = ref
        self.sha = git.resolve(ref)
        self.label = ref
        self._files: list[str] | None = None
        self._cache: dict[str, bytes | None] = {}

    def list_files(self) -> list[str]:
        if self._files is None:
            out = self.git.run("ls-tree", "-r", "-z", "--name-only", self.sha).stdout
            self._files = sorted(
                normalize(p.decode("utf-8", "replace")) for p in out.split(b"\x00") if p
            )
        return self._files

    def read_bytes(self, path: str) -> bytes | None:
        path = normalize(path)
        if path in self._cache:
            return self._cache[path]
        if not self.exists(path):
            self._cache[path] = None
            return None
        proc = self.git.run("cat-file", "-s", f"{self.sha}:{path}", check=False)
        if proc.returncode != 0 or int(proc.stdout.strip() or 0) > MAX_FILE_BYTES:
            self._cache[path] = None
            return None
        proc = self.git.run("cat-file", "blob", f"{self.sha}:{path}", check=False)
        data = proc.stdout if proc.returncode == 0 else None
        self._cache[path] = data
        return data


# --------------------------------------------------------------------------- change set


@dataclass(frozen=True)
class FileChange:
    path: str
    status: str  # A, M, D, R, C, T
    old_path: str | None = None

    @property
    def is_added(self) -> bool:
        return self.status == "A"

    @property
    def is_deleted(self) -> bool:
        return self.status == "D"


@dataclass
class ChangeSet:
    files: list[FileChange] = field(default_factory=list)
    full_scan: bool = False  # no baseline: every file is treated as added

    def paths(self) -> list[str]:
        return [c.path for c in self.files]

    def touched(self, include: Iterable[str], exclude: Iterable[str] = ()) -> list[FileChange]:
        inc, exc = list(include), list(exclude)
        out = []
        for c in self.files:
            names = [c.path] + ([c.old_path] if c.old_path else [])
            if any(filter_paths([n], inc, exc) for n in names):
                out.append(c)
        return out

    def by_path(self) -> dict[str, FileChange]:
        return {c.path: c for c in self.files}

    def __len__(self) -> int:
        return len(self.files)


def _parse_name_status(raw: bytes) -> list[FileChange]:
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
