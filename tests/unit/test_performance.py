"""Efficiency paths: batched git reads, combined glob matching, Liquibase fast skip.

These must be invisible: same results as the slow paths, including the edge cases.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from src.release_agent import vcs
from src.release_agent.util.paths import filter_paths, glob_match, match_any
from src.release_agent.vcs import GitRefSnapshot, GitRepo
from tests.conftest import git, make_workspace, rules_of, run_check
from tests.unit.test_migrations import LB, MASTER_XML, master, xml_changelog

# --------------------------------------------------------------------------- batched git reads


def _repo(tmp_path, files: dict[str, bytes]):
    root = tmp_path / "r"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    for name, data in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    git(root, "add", "-A")
    git(root, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "c")
    return GitRepo(root)


class TestBatchedReads:
    def test_reads_match_files(self, tmp_path):
        files = {f"d/f{i}.txt": f"content {i}\n".encode() * (i + 1) for i in range(50)}
        files["empty.txt"] = b""
        files["bin.dat"] = bytes(range(256)) + b"\n\n"
        repo = _repo(tmp_path, files)
        snap = GitRefSnapshot(repo, "HEAD")
        for name, data in files.items():
            assert snap.read_bytes(name) == data
        assert snap.read_bytes("missing.txt") is None
        assert snap.read_bytes("d") is None  # a directory is not a file

    def test_one_process_for_many_reads(self, tmp_path, monkeypatch):
        files = {f"f{i}.txt": b"x" for i in range(30)}
        repo = _repo(tmp_path, files)
        calls = []
        real_run = GitRepo.run

        def counting_run(self, *args, **kw):
            calls.append(args[0])
            return real_run(self, *args, **kw)

        monkeypatch.setattr(GitRepo, "run", counting_run)
        snap = GitRefSnapshot(repo, "HEAD")
        calls.clear()
        for name in files:
            snap.read_bytes(name)
        assert calls == ["ls-tree"]  # no per-file git invocations

    def test_too_large_is_skipped_without_reading(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path, {"big.sql": b"x" * 2000, "small.sql": b"y"})
        monkeypatch.setattr(vcs, "MAX_FILE_BYTES", 1000)
        snap = GitRefSnapshot(repo, "HEAD")
        assert snap.read_bytes("big.sql") is None
        assert snap.read_bytes("small.sql") == b"y"

    def test_falls_back_when_batch_process_breaks(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path, {"a.txt": b"A", "b.txt": b"B"})

        def broken(self, object_id):
            raise OSError("pipe closed")

        monkeypatch.setattr(vcs._BlobReader, "read", broken)
        snap = GitRefSnapshot(repo, "HEAD")
        assert snap.read_bytes("a.txt") == b"A"
        assert snap.read_bytes("b.txt") == b"B"

    def test_parallel_reads_are_consistent(self, tmp_path):
        files = {f"f{i}.txt": (f"{i}-" * 500).encode() for i in range(80)}
        repo = _repo(tmp_path, files)
        base, head = GitRefSnapshot(repo, "HEAD"), GitRefSnapshot(repo, "HEAD")
        with ThreadPoolExecutor(8) as pool:
            got = list(pool.map(lambda n: (n, base.read_bytes(n), head.read_bytes(n)), files))
        for name, a, b in got:
            assert a == b == files[name]

    def test_unicode_and_space_paths(self, tmp_path):
        files = {"dir with space/é-ü.yaml": b"k: v\n", "tab\there.txt": b"t"}
        repo = _repo(tmp_path, files)
        snap = GitRefSnapshot(repo, "HEAD")
        assert snap.read_bytes("dir with space/é-ü.yaml") == b"k: v\n"
        assert snap.read_bytes("tab\there.txt") == b"t"


# --------------------------------------------------------------------------- glob matching


class TestCombinedGlobs:
    PATTERNS = ["**/db/changelog/**", "*.{yaml,yml}", "src/**/kafka*.{y{a,}ml,json}", "a?c"]
    PATHS = [
        "db/changelog/x.xml",
        "svc/db/changelog/sub/y.sql",
        "values.yaml",
        "deep/dir/values.yml",
        "src/main/kafka-topics.yaml",
        "src/main/kafka.yml",
        "src/main/kafka.json",
        "src/main/kafka.txt",
        "abc",
        "x/abc",
        "abcd",
        "./db/changelog/z.xml",
    ]

    def test_match_any_equals_individual_matches(self):
        for p in self.PATHS:
            assert match_any(self.PATTERNS, p) == any(glob_match(g, p) for g in self.PATTERNS), p

    def test_filter_paths_include_exclude(self):
        got = filter_paths(self.PATHS, self.PATTERNS, ["**/sub/**", "*.json"])
        assert "svc/db/changelog/sub/y.sql" not in got
        assert "src/main/kafka.json" not in got
        assert "db/changelog/z.xml" in got  # normalised
        assert filter_paths(["a", "b"], [], []) == ["a", "b"]
        assert match_any([], "anything") is False

    def test_snapshot_glob_cache_returns_copies(self, tmp_path):
        ws = make_workspace(tmp_path, {"a.yaml": "x: 1\n"}, {"b.yaml": "y: 2\n"})
        first = ws.head.glob(["*.yaml"])
        first.append("mutated")
        assert ws.head.glob(["*.yaml"]) == ["a.yaml", "b.yaml"]


# --------------------------------------------------------------------------- Liquibase fast path


BASE = {
    MASTER_XML: master("changes/001.xml"),
    f"{LB}/changes/001.xml": xml_changelog(
        '  <changeSet id="001" author="a">\n'
        '    <sqlFile path="../../../sql/seed.sql" relativeToChangelogFile="true"/>\n'
        '    <loadData tableName="t" file="data/seed.csv" relativeToChangelogFile="true"/>\n'
        "  </changeSet>"
    ),
    "src/main/resources/sql/seed.sql": "INSERT INTO t VALUES (1);",
    f"{LB}/changes/data/seed.csv": "id\n1\n",
    "src/main/java/App.java": "class App {}",
}


class TestLiquibaseFastPath:
    def test_code_only_change_skips(self, tmp_path):
        ws = make_workspace(tmp_path, BASE, {"src/main/java/App.java": "class App { int x; }"})
        findings, ctx = run_check(ws, "migrations", "liquibase")
        assert findings == [] and ctx.skipped and ctx.summary == "No migration changes"

    def test_referenced_sql_outside_changelog_dir_is_still_checked(self, tmp_path):
        ws = make_workspace(tmp_path, BASE, {"src/main/resources/sql/seed.sql": "DROP TABLE t;"})
        findings, ctx = run_check(ws, "migrations", "liquibase")
        assert not ctx.skipped
        assert "migrations.modified-changeset" in rules_of(findings)

    def test_referenced_csv_is_still_checked(self, tmp_path):
        """Editing a released loadData CSV changes the checksum: Liquibase fails validation."""
        ws = make_workspace(tmp_path, BASE, {f"{LB}/changes/data/seed.csv": "id\n2\n"})
        findings, ctx = run_check(ws, "migrations", "liquibase")
        assert not ctx.skipped
        assert "migrations.modified-changeset" in rules_of(findings)

    def test_deleted_csv_of_released_changeset(self, tmp_path):
        ws = make_workspace(tmp_path, BASE, {f"{LB}/changes/data/seed.csv": None})
        findings, _ = run_check(ws, "migrations", "liquibase")
        assert "migrations.modified-changeset" in rules_of(findings)

    def test_new_changeset_with_missing_csv(self, tmp_path):
        head = {
            MASTER_XML: master("changes/001.xml", "changes/002.xml"),
            f"{LB}/changes/002.xml": xml_changelog(
                '  <changeSet id="002" author="a">\n'
                '    <loadData tableName="t" file="data/nope.csv" relativeToChangelogFile="true"/>\n'
                "  </changeSet>"
            ),
        }
        findings, _ = run_check(make_workspace(tmp_path, BASE, head), "migrations", "liquibase")
        missing = [f for f in findings if "nope.csv not found" in f.title]
        assert missing and missing[0].severity.name == "MEDIUM"

    def test_deleted_changelog_is_still_checked(self, tmp_path):
        base = {**BASE, MASTER_XML: master("changes/001.xml", "changes/002.xml"),
                f"{LB}/changes/002.xml": xml_changelog('  <changeSet id="2" author="a"><sql>SELECT 1</sql></changeSet>')}
        ws = make_workspace(tmp_path, base, {f"{LB}/changes/002.xml": None})
        findings, ctx = run_check(ws, "migrations", "liquibase")
        assert not ctx.skipped
        assert "migrations.deleted-changeset" in rules_of(findings)

    def test_custom_path_option_counts(self, tmp_path, monkeypatch):
        """A file matched only by a custom `paths` glob (unusual extension) is not fast-skipped."""
        from src.release_agent.checks.migrations import liquibase

        built = []
        real_build = liquibase._Collector.build
        monkeypatch.setattr(
            liquibase._Collector, "build", lambda self, *a, **k: built.append(1) or real_build(self, *a, **k)
        )
        base = {"dbscripts/master.changelog": "--liquibase formatted sql\n", "x.java": ""}
        head = {"dbscripts/master.changelog": "--liquibase formatted sql\n-- changeset a:1\nSELECT 1;\n"}
        ws = make_workspace(tmp_path, base, head)
        run_check(ws, "migrations", {"adapter": "liquibase", "paths": ["dbscripts/**"]})
        assert built  # models were parsed

    def test_fast_skip_does_not_parse(self, tmp_path, monkeypatch):
        from src.release_agent.checks.migrations import liquibase

        monkeypatch.setattr(liquibase._Collector, "build", lambda *a, **k: (_ for _ in ()).throw(AssertionError))
        ws = make_workspace(tmp_path, BASE, {"README.md": "docs", "src/main/java/App.java": "class B {}"})
        _, ctx = run_check(ws, "migrations", "liquibase")
        assert ctx.skipped
