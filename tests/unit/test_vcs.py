"""vcs.py: git runner queries, snapshots, the cat-file batch reader, change parsing and
the base-selection fallbacks of open_workspace."""

from __future__ import annotations

import io
import os
import subprocess

import pytest

from src.release_agent import vcs
from src.release_agent.errors import GitError
from src.release_agent.vcs import (
    ChangeSet,
    DirectorySnapshot,
    EmptySnapshot,
    FileChange,
    GitRefSnapshot,
    GitRepo,
    Snapshot,
    _BlobReader,
    _parse_name_status,
    diff_snapshots,
    open_workspace,
)
from tests.conftest import RepoBuilder, git

# --------------------------------------------------------------------------- GitRepo


class TestGitRepo:
    def test_git_missing_from_path(self, tmp_path, monkeypatch):
        monkeypatch.setattr(vcs.shutil, "which", lambda _: None)
        with pytest.raises(GitError, match="not found on PATH"):
            GitRepo(tmp_path)
        assert GitRepo.is_repo(tmp_path) is False

    def test_env_overrides_and_defaults(self, monkeypatch):
        monkeypatch.delenv("GIT_TERMINAL_PROMPT", raising=False)
        env = GitRepo._env({"FOO": "bar", "LC_ALL": "en_US.UTF-8"})
        assert env["FOO"] == "bar" and env["LC_ALL"] == "en_US.UTF-8"
        assert env["GIT_TERMINAL_PROMPT"] == "0"
        monkeypatch.setenv("GIT_TERMINAL_PROMPT", "1")
        assert GitRepo._env()["GIT_TERMINAL_PROMPT"] == "1"  # caller's choice is kept
        assert GitRepo._env()["LC_ALL"] == "C"

    def test_run_timeout(self, repo, monkeypatch):
        def boom(*a, **kw):
            raise subprocess.TimeoutExpired(cmd="git", timeout=1)

        monkeypatch.setattr(vcs.subprocess, "run", boom)
        with pytest.raises(GitError, match="timed out after 1s"):
            GitRepo(repo.root).run("status", timeout=1)

    def test_run_failure_and_check_false(self, repo):
        g = GitRepo(repo.root)
        with pytest.raises(GitError, match="git no-such-command failed"):
            g.run("no-such-command")
        assert g.run("no-such-command", check=False).returncode != 0

    def test_queries_on_simple_repo(self, repo):
        first = repo.commit({"a.txt": "1"}, "one")
        g = GitRepo(repo.root)
        assert g.has_commits()
        assert g.current_branch() == "main"
        assert g.remote_url() is None
        assert g.is_dirty() is False
        repo.write({"a.txt": "2"})
        assert g.is_dirty() is True
        repo.write({"untracked.txt": "u"})
        git(repo.root, "checkout", "-q", "--", "a.txt")
        assert g.is_dirty() is False  # untracked files do not count
        assert g.previous_tag(first) is None  # no parent at all
        assert g.is_shallow() is False

    def test_detached_head_has_no_current_branch(self, repo):
        sha = repo.commit({"a": "1"})
        git(repo.root, "checkout", "-q", "--detach", sha)
        assert GitRepo(repo.root).current_branch() is None

    def test_remote_url(self, repo):
        repo.commit({"a": "1"})
        git(repo.root, "remote", "add", "origin", "git@github.com:acme/x.git")
        assert GitRepo(repo.root).remote_url() == "git@github.com:acme/x.git"

    def test_merge_base_unrelated_histories(self, repo):
        repo.commit({"a": "1"})
        git(repo.root, "checkout", "-q", "--orphan", "other")
        repo.commit({"b": "1"})
        assert GitRepo(repo.root).merge_base("main", "other") is None

    def test_resolve_hints_origin_prefix(self, repo):
        sha = repo.commit({"a": "1"})
        git(repo.root, "update-ref", "refs/remotes/origin/release", sha)
        with pytest.raises(GitError, match="Did you mean origin/release"):
            GitRepo(repo.root).resolve("release")
        with pytest.raises(GitError) as e:
            GitRepo(repo.root).resolve("nope")
        assert "Did you mean" not in str(e.value)

    def test_resolve_hints_shallow_clone(self, tmp_path):
        src = RepoBuilder(tmp_path / "src")
        src.commit({"a": "1"}, "one")
        src.commit({"a": "2"}, "two")
        clone = tmp_path / "clone"
        git(tmp_path, "clone", "-q", "--depth", "1", f"file://{src.root}", str(clone))
        g = GitRepo(clone)
        assert g.is_shallow()
        with pytest.raises(GitError, match="shallow clone"):
            g.resolve("HEAD~1")

    def test_default_branch_candidates(self, repo):
        repo.commit({"a": "1"})
        g = GitRepo(repo.root)
        assert g.default_branch() == "main"
        git(repo.root, "branch", "-m", "main", "feature")
        assert g.default_branch() is None
        git(repo.root, "branch", "develop")
        assert g.default_branch() == "develop"

    def test_default_branch_from_origin_head(self, repo):
        sha = repo.commit({"a": "1"})
        git(repo.root, "update-ref", "refs/remotes/origin/trunk", sha)
        git(repo.root, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/trunk")
        assert GitRepo(repo.root).default_branch() == "trunk"

    @pytest.mark.xfail(
        strict=True,
        reason="default_branch() keeps only the text after the last '/', so an origin/HEAD "
        "pointing at a branch with a slash (release/2026) yields '2026'",
    )
    def test_default_branch_with_slash(self, repo):
        sha = repo.commit({"a": "1"})
        git(repo.root, "update-ref", "refs/remotes/origin/release/2026", sha)
        git(
            repo.root,
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/release/2026",
        )
        assert GitRepo(repo.root).default_branch() == "release/2026"


# --------------------------------------------------------------------------- snapshots


class TestSnapshots:
    def test_base_snapshot_is_abstract(self):
        with pytest.raises(NotImplementedError):
            Snapshot().list_files()
        with pytest.raises(NotImplementedError):
            Snapshot().read_bytes("x")

    def test_empty_snapshot(self):
        s = EmptySnapshot()
        assert s.list_files() == [] and s.read_text("a") is None and not s.exists("a")
        assert s.glob(["**"]) == []

    def test_directory_snapshot_without_git(self, tmp_path):
        root = tmp_path / "d"
        for rel in (
            "a.txt",
            "sub/b.txt",
            ".git/config",
            "node_modules/x.js",
            ".venv/y.py",
            "__pycache__/z.pyc",
        ):
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text("x")
        (root / "outside.txt").write_text("o")
        os.symlink(root / "outside.txt", root / "link.txt")
        s = DirectorySnapshot(root)
        assert s.list_files() == ["a.txt", "outside.txt", "sub/b.txt"]
        assert s.list_files() is s.list_files()  # cached
        assert s.exists("./sub/b.txt")
        assert s.read_text("sub/b.txt") == "x"

    def test_directory_snapshot_read_guards(self, tmp_path, monkeypatch):
        root = tmp_path / "d"
        (root / "sub").mkdir(parents=True)
        (root / "big.bin").write_bytes(b"x" * 100)
        (tmp_path / "secret.txt").write_text("s")
        s = DirectorySnapshot(root)
        assert s.read_bytes("sub") is None  # directory
        assert s.read_bytes("missing") is None
        assert s.read_bytes("../secret.txt") is None  # escape via ..
        monkeypatch.setattr(vcs, "MAX_FILE_BYTES", 10)
        assert s.read_bytes("big.bin") is None

    def test_directory_snapshot_with_git_honours_gitignore_and_deletes(self, repo):
        repo.commit({".gitignore": "*.log\n", "kept.txt": "k", "gone.txt": "g"})
        repo.write({"app.log": "l", "new.txt": "n", "gone.txt": None})
        s = DirectorySnapshot(repo.root, GitRepo(repo.root))
        assert s.list_files() == [".gitignore", "kept.txt", "new.txt"]

    def test_glob_cache_returns_fresh_lists(self, tmp_path):
        (tmp_path / "a.sql").write_text("x")
        s = DirectorySnapshot(tmp_path)
        first = s.glob(["*.sql"])
        first.append("mutated")
        assert s.glob(["*.sql"]) == ["a.sql"]

    def test_git_ref_snapshot_skips_submodule_entries(self, repo):
        sub = RepoBuilder(repo.root.parent / "sub")
        sub_sha = sub.commit({"s": "1"})
        repo.commit({"a.txt": "A"})
        git(repo.root, "update-index", "--add", "--cacheinfo", f"160000,{sub_sha},vendor/sub")
        git(repo.root, "commit", "-qm", "add gitlink")
        snap = GitRefSnapshot(GitRepo(repo.root), "HEAD")
        assert "vendor/sub" in snap.list_files()
        assert snap.read_bytes("vendor/sub") is None
        assert snap.read_bytes("vendor/sub") is None  # cached path

    def test_git_ref_snapshot_bad_ref(self, repo):
        repo.commit({"a": "1"})
        with pytest.raises(GitError, match="cannot resolve"):
            GitRefSnapshot(GitRepo(repo.root), "does-not-exist")

    def test_git_ref_snapshot_reuses_one_reader_per_repo(self, repo):
        repo.commit({"a": "1", "b": "2"})
        g = GitRepo(repo.root)
        GitRefSnapshot(g, "HEAD").read_bytes("a")
        reader = g._blob_reader
        GitRefSnapshot(g, "HEAD").read_bytes("b")
        assert g._blob_reader is reader

    def test_broken_reader_stays_disabled(self, repo, monkeypatch):
        repo.commit({"a": "A", "b": "B"})
        g = GitRepo(repo.root)
        calls = []
        orig = _BlobReader.read

        def flaky(self, oid):
            calls.append(oid)
            raise ValueError("bad header")

        monkeypatch.setattr(_BlobReader, "read", flaky)
        snap = GitRefSnapshot(g, "HEAD")
        assert snap.read_bytes("a") == b"A"
        monkeypatch.setattr(_BlobReader, "read", orig)
        assert snap.read_bytes("b") == b"B"
        assert len(calls) == 1 and g._blob_reader.broken


# --------------------------------------------------------------------------- batch reader


class _FakeProc:
    """Stand-in for the cat-file process: replies with canned stdout bytes."""

    def __init__(self, stdout: bytes):
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(stdout)

    def poll(self):
        return None


class TestBlobReader:
    def _reader(self, repo, stdout: bytes) -> _BlobReader:
        repo.commit({"a": "1"})
        r = _BlobReader(GitRepo(repo.root))
        r.proc = _FakeProc(stdout)  # type: ignore[assignment]
        return r

    def test_missing_and_ambiguous(self, repo):
        r = self._reader(repo, b"abc missing\nabd ambiguous\n")
        assert r.read("abc") is None
        assert r.read("abd") is None

    def test_exited_process(self, repo):
        with pytest.raises(OSError, match="exited"):
            self._reader(repo, b"").read("abc")

    def test_unexpected_header(self, repo):
        with pytest.raises(ValueError, match="unexpected cat-file header"):
            self._reader(repo, b"garbage\n").read("abc")

    def test_short_read(self, repo):
        with pytest.raises(OSError, match="short read"):
            self._reader(repo, b"abc blob 10\nshort").read("abc")

    def test_non_blob_object_is_none(self, repo):
        assert self._reader(repo, b"abc tree 3\nxyz\n").read("abc") is None

    def test_blob_and_request_written(self, repo):
        r = self._reader(repo, b"abc blob 3\nxyz\n")
        assert r.read("abc") == b"xyz"
        assert r.proc.stdin.getvalue() == b"abc\n"

    def test_real_process_missing_object(self, repo):
        repo.commit({"a": "1"})
        r = _BlobReader(GitRepo(repo.root))
        assert r.read("0" * 40) is None
        r._stop(r.proc)
        assert r.proc.poll() is not None

    def test_restarts_dead_process(self, repo):
        repo.commit({"a": "hello"})
        g = GitRepo(repo.root)
        oid = git(repo.root, "rev-parse", "HEAD:a")
        r = _BlobReader(g)
        assert r.read(oid) == b"hello"
        first = r.proc
        _BlobReader._stop(first)
        assert r.read(oid) == b"hello"
        assert r.proc is not first

    def test_stop_kills_on_failure(self):
        class Stubborn:
            stdin = None
            killed = False

            def wait(self, timeout=None):
                raise subprocess.TimeoutExpired("git", timeout)

            def kill(self):
                Stubborn.killed = True

        _BlobReader._stop(Stubborn())  # type: ignore[arg-type]
        assert Stubborn.killed


# --------------------------------------------------------------------------- change set


class TestChangeSet:
    def test_parse_name_status(self):
        raw = b"M\x00a.txt\x00R100\x00old.txt\x00new.txt\x00C75\x00x\x00y\x00D\x00./gone\x00"
        out = _parse_name_status(raw)
        assert out == [
            FileChange("a.txt", "M"),
            FileChange("new.txt", "R", "old.txt"),
            FileChange("y", "C", "x"),
            FileChange("gone", "D"),
        ]

    @pytest.mark.parametrize("raw", [b"M", b"R100\x00old", b"C90"])
    def test_parse_truncated_entries_are_dropped(self, raw):
        assert _parse_name_status(raw) == []

    def test_parse_empty(self):
        assert _parse_name_status(b"") == []

    def test_changeset_helpers(self):
        cs = ChangeSet(
            [
                FileChange("db/new.sql", "R", "db/old.sql"),
                FileChange("a.txt", "A"),
                FileChange("b.txt", "D"),
            ]
        )
        assert len(cs) == 3
        assert cs.paths() == ["db/new.sql", "a.txt", "b.txt"]
        assert set(cs.by_path()) == {"db/new.sql", "a.txt", "b.txt"}
        assert cs.by_path()["a.txt"].is_added and cs.by_path()["b.txt"].is_deleted
        # a rename matches on its old path too
        assert [c.path for c in cs.touched(["db/old.sql"])] == ["db/new.sql"]
        assert cs.touched(["*.txt"], ["b.txt"]) == [FileChange("a.txt", "A")]

    def test_diff_snapshots(self, tmp_path):
        base, head = tmp_path / "b", tmp_path / "h"
        base.mkdir()
        head.mkdir()
        (base / "same").write_text("s")
        (head / "same").write_text("s")
        (base / "mod").write_text("1")
        (head / "mod").write_text("2")
        (base / "gone").write_text("g")
        (head / "new").write_text("n")
        cs = diff_snapshots(DirectorySnapshot(base), DirectorySnapshot(head))
        assert cs.files == [FileChange("new", "A"), FileChange("gone", "D"), FileChange("mod", "M")]


# --------------------------------------------------------------------------- open_workspace


class TestOpenWorkspace:
    def test_missing_root(self, tmp_path):
        with pytest.raises(GitError, match="does not exist"):
            open_workspace(tmp_path / "nope")

    def test_non_git_dir_full_scan_and_ref_errors(self, tmp_path):
        d = tmp_path / "plain"
        d.mkdir()
        (d / "a.txt").write_text("x")
        ws = open_workspace(d)
        assert ws.changes.full_scan and ws.changes.paths() == ["a.txt"]
        assert ws.git is None and "Not a git repository" in ws.notes[0]
        assert open_workspace(d, head=vcs.WORKTREE).changes.full_scan
        for kw in ({"base": "main"}, {"release": "v1"}, {"head": "main"}):
            with pytest.raises(GitError, match="not a git repository"):
                open_workspace(d, **kw)

    def test_release_without_previous_tag_is_full_scan(self, repo):
        repo.commit({"a.txt": "1"}, "one")
        repo.commit({"b.txt": "2"}, "two")
        repo.tag("v1")
        ws = open_workspace(repo.root, release="v1")
        assert ws.changes.full_scan
        assert sorted(ws.changes.paths()) == ["a.txt", "b.txt"]
        assert any("No tag before v1" in n for n in ws.notes)
        assert ws.head_label == "v1"

    def test_worktree_on_default_branch_tip_uses_merge_base(self, repo):
        sha = repo.commit({"a.txt": "1"})
        repo.write({"a.txt": "2"})
        ws = open_workspace(repo.root)
        assert ws.base_label == sha
        assert any("merge-base with main" in n for n in ws.notes)
        assert ws.changes.paths() == ["a.txt"]

    def test_worktree_without_default_branch_compares_with_head(self, repo):
        repo.commit({"a.txt": "1"})
        git(repo.root, "branch", "-m", "main", "feature")
        repo.write({"a.txt": "2", "u.txt": "u"})
        ws = open_workspace(repo.root)
        assert ws.base_label == "HEAD"
        assert any("uncommitted changes only" in n for n in ws.notes)
        assert {c.path: c.status for c in ws.changes.files} == {"a.txt": "M", "u.txt": "A"}

    def test_head_ref_on_default_branch_tip_uses_parent(self, repo):
        repo.commit({"a.txt": "1"})
        repo.commit({"b.txt": "1"})
        ws = open_workspace(repo.root, head="main")
        assert ws.base_label == "main~1"
        assert any("tip of the default branch" in n for n in ws.notes)
        assert ws.changes.paths() == ["b.txt"]

    def test_single_commit_head_ref_has_no_baseline(self, repo):
        repo.commit({"a.txt": "1"})
        ws = open_workspace(repo.root, head="main")
        assert ws.changes.full_scan and ws.base_label is None
        assert any("No baseline found" in n for n in ws.notes)
        assert isinstance(ws.base, EmptySnapshot)

    def test_no_default_branch_and_auto_base_off(self, repo):
        repo.commit({"a.txt": "1"})
        repo.commit({"b.txt": "2"})
        ws = open_workspace(repo.root, head="HEAD", auto_base=False)
        assert ws.changes.full_scan

    def test_untracked_file_already_in_diff_is_not_duplicated(self, repo):
        base = repo.commit({"a.txt": "1"})
        git(repo.root, "rm", "-q", "--cached", "a.txt")  # tracked -> untracked, still on disk
        ws = open_workspace(repo.root, base=base)
        paths = [c.path for c in ws.changes.files]
        assert paths.count("a.txt") == 1

    def test_type_change_becomes_modification(self, repo):
        base = repo.commit({"target.txt": "t", "link": "plain"})
        (repo.root / "link").unlink()
        os.symlink("target.txt", repo.root / "link")
        git(repo.root, "add", "-A")
        git(repo.root, "commit", "-qm", "symlink")
        ws = open_workspace(repo.root, base=base, head="HEAD")
        assert ws.changes.by_path()["link"].status == "M"
