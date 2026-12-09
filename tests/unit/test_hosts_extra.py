"""Git host adapters: the paths test_hosts.py does not reach.

Covers env/credential selection, pagination limits, partial-failure notes, update_pr payloads,
truncation, URL building for each host, and remote-URL parsing edge cases. HTTP is faked.
"""

from __future__ import annotations

import base64

import pytest

from src.release_agent.errors import BackendError
from src.release_agent.hosts import (
    HOSTS,
    AzureDevOpsHost,
    BitbucketHost,
    GitHubHost,
    GitLabHost,
    NoneHost,
    PullRequest,
    host_for_remote,
    parse_remote,
    redact,
    redact_url,
)
from src.release_agent.hosts import bitbucket as bb_mod
from src.release_agent.hosts import gitlab as gl_mod
from src.release_agent.hosts.base import (
    TRUNCATION_NOTE,
    GitHost,
    ensure_marker,
    first_env,
    truncate_body,
)
from tests.unit.test_hosts import TOKENS, FakeHttp


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for t in TOKENS:
        monkeypatch.delenv(t, raising=False)


# ----------------------------------------------------------------------------- base helpers


class TestBaseHelpers:
    def test_truncate_body_under_and_at_limit_is_unchanged(self):
        assert truncate_body("abc", 3) == "abc"
        assert truncate_body("", 0) == ""

    def test_truncate_body_respects_limit_and_appends_note(self):
        out = truncate_body("x" * 500, 200)
        assert len(out) == 200
        assert out.endswith(TRUNCATION_NOTE)

    def test_truncate_body_limit_smaller_than_note(self):
        # No body left at all, only the note; must not raise on a negative slice.
        assert truncate_body("x" * 10, 5) == TRUNCATION_NOTE

    def test_ensure_marker(self):
        assert ensure_marker("body", "<!-- m -->") == "<!-- m -->\nbody"
        assert ensure_marker("pre <!-- m --> post", "<!-- m -->") == "pre <!-- m --> post"

    def test_first_env_skips_unset_and_empty(self, monkeypatch):
        monkeypatch.setenv("RA_A", "")
        monkeypatch.setenv("RA_B", "b")
        monkeypatch.delenv("RA_C", raising=False)
        assert first_env("RA_C", "RA_A", "RA_B") == ("RA_B", "b")
        assert first_env("RA_C", "RA_A") == (None, None)

    def test_pull_request_to_dict_copies_notes(self):
        pr = PullRequest(id=1, url="u", title="t", notes=["n"])
        d = pr.to_dict()
        assert d == {
            "id": 1,
            "url": "u",
            "title": "t",
            "draft": False,
            "source_branch": "",
            "target_branch": "",
            "state": "open",
            "notes": ["n"],
        }
        d["notes"].append("x")
        assert pr.notes == ["n"]

    def test_describe(self):
        assert host_for_remote("git@github.com:acme/orders.git").describe() == "github:acme/orders"

    def test_abstract_api_methods_raise(self):
        h = GitHost(parse_remote("git@github.com:a/b.git"), api_url="https://x")
        with pytest.raises(NotImplementedError):
            h.find_open_pr("b")
        with pytest.raises(NotImplementedError):
            h.create_pr("b", "main", "t", "body")
        with pytest.raises(NotImplementedError):
            h.update_pr(1, title="t")
        with pytest.raises(NotImplementedError):
            h.upsert_comment(1, "m", "b")
        with pytest.raises(NotImplementedError):
            h.add_labels(1, ["x"])

    def test_none_host_update_and_labels_are_noops(self):
        h = host_for_remote("/tmp/x")
        pr = h.update_pr(5, title="T")
        assert pr.id == 5 and pr.title == "T" and pr.url is None and pr.notes
        assert h.update_pr(5).title == ""
        assert h.add_labels(5, ["x"]) is None

    def test_none_host_default_reason_mentions_remote(self):
        h = NoneHost(parse_remote(""))
        assert "(none)" in h.reason and "host.kind" in h.reason


class TestReqErrors:
    def test_404_hint_names_repository(self, monkeypatch):
        monkeypatch.setenv("GITHUB_TOKEN", "tok")
        FakeHttp(monkeypatch).on("GET", "/pulls", "Not Found", 404)
        with pytest.raises(BackendError) as e:
            host_for_remote("git@github.com:acme/orders").find_open_pr("x")
        assert "acme/orders not found" in str(e.value)
        assert e.value.status == 404

    def test_other_status_has_no_hint_and_keeps_status(self, monkeypatch):
        monkeypatch.setenv("GITHUB_TOKEN", "tok")
        FakeHttp(monkeypatch).on("GET", "/pulls", "boom", 500)
        with pytest.raises(BackendError) as e:
            host_for_remote("git@github.com:acme/orders").find_open_pr("x")
        assert e.value.status == 500
        assert "token" not in str(e.value) and "not found" not in str(e.value)

    def test_error_message_redacts_token(self, monkeypatch):
        monkeypatch.setenv("GITHUB_TOKEN", "ghp_leakyleaky")
        FakeHttp(monkeypatch).on("GET", "/pulls", "echo ghp_leakyleaky", 400)
        with pytest.raises(BackendError) as e:
            host_for_remote("git@github.com:acme/orders").find_open_pr("x")
        assert "ghp_leakyleaky" not in str(e.value)

    def test_absolute_url_is_used_verbatim_with_auth(self, monkeypatch):
        monkeypatch.setenv("GITHUB_TOKEN", "tok")
        fake = FakeHttp(monkeypatch).on("GET", "https://elsewhere.example/x", {})
        h = host_for_remote("git@github.com:acme/orders")
        h._req("GET", "https://elsewhere.example/x", headers={"X-Extra": "1"})
        call = fake.calls[-1]
        assert call["url"] == "https://elsewhere.example/x"
        assert call["headers"]["Authorization"] == "Bearer tok"
        assert call["headers"]["X-Extra"] == "1"


# ----------------------------------------------------------------------------- host selection


class TestHostForRemote:
    @pytest.mark.parametrize(
        "alias,cls",
        [
            ("azure-devops", AzureDevOpsHost),
            ("AzureDevOps", AzureDevOpsHost),
            ("ado", AzureDevOpsHost),
            ("ghe", GitHubHost),
            ("github-enterprise", GitHubHost),
            ("bitbucket-cloud", BitbucketHost),
            ("  GitLab ", GitLabHost),
        ],
    )
    def test_kind_aliases(self, alias, cls):
        url = (
            "https://dev.azure.com/o/p/_git/r"
            if cls is AzureDevOpsHost
            else "https://git.internal/team/svc.git"
        )
        assert isinstance(host_for_remote(url, kind=alias), cls)

    def test_blank_kind_falls_back_to_detection(self):
        assert isinstance(host_for_remote("git@github.com:a/b.git", kind="  "), GitHubHost)

    def test_none_remote_url(self):
        assert isinstance(host_for_remote(None), NoneHost)

    def test_missing_owner_gives_none_host(self):
        h = host_for_remote("https://github.com/onlyrepo", kind="github")
        assert isinstance(h, NoneHost) and "owner/repository" in h.reason

    def test_azure_kind_on_non_azure_url(self):
        h = host_for_remote("https://git.internal/team/svc.git", kind="azure")
        assert isinstance(h, NoneHost) and "not an Azure DevOps" in h.reason

    def test_kind_none_reason(self):
        h = host_for_remote("git@github.com:a/b.git", kind="none")
        assert "host.kind is 'none'" in h.create_pr("f", "main", "t", "b").notes[0]

    def test_explicit_token_beats_env(self, monkeypatch):
        monkeypatch.setenv("GITHUB_TOKEN", "from-env")
        h = host_for_remote("git@github.com:a/b", token="explicit")
        assert h.auth_headers() == {
            "Authorization": "Bearer explicit",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def test_github_token_preferred_over_gh_token(self, monkeypatch):
        monkeypatch.setenv("GH_TOKEN", "gh")
        monkeypatch.setenv("GITHUB_TOKEN", "github")
        assert (
            host_for_remote("git@github.com:a/b").auth_headers()["Authorization"] == "Bearer github"
        )

    def test_registry(self):
        assert set(HOSTS) == {"github", "gitlab", "bitbucket", "azure"}


# ----------------------------------------------------------------------------- GitHub


class TestGitHub:
    def _host(self, monkeypatch):
        monkeypatch.setenv("GITHUB_TOKEN", "tok")
        return FakeHttp(monkeypatch), host_for_remote("git@github.com:acme/orders.git")

    def test_create_error_not_about_draft_is_raised(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on("POST", "/repos/acme/orders/pulls", "Validation Failed: no commits", 422)
        with pytest.raises(BackendError):
            h.create_pr("f", "main", "t", "b", draft=True)

    def test_draft_error_on_non_draft_request_is_raised(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on("POST", "/repos/acme/orders/pulls", "Draft pull requests are not supported", 422)
        with pytest.raises(BackendError):
            h.create_pr("f", "main", "t", "b", draft=False)

    def test_reviewer_failure_becomes_note(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on(
            "POST",
            "/repos/acme/orders/pulls",
            {"number": 3, "html_url": "u", "head": {"ref": "f"}, "base": {"ref": "main"}},
            201,
        )
        fake.on("POST", "/pulls/3/requested_reviewers", "Reviews may only be requested", 422)
        pr = h.create_pr("f", "main", "t", "b", reviewers=["", "bob"])
        assert pr.id == 3
        assert any("could not request reviewers" in n for n in pr.notes)

    def test_no_labels_or_reviewers_means_no_extra_calls(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on(
            "POST",
            "/repos/acme/orders/pulls",
            {"number": 3, "html_url": "u", "head": {"ref": "f"}, "base": {"ref": "main"}},
            201,
        )
        h.create_pr("f", "main", "t", "b", labels=["", ""], reviewers=[""])
        assert len(fake.calls) == 1

    def test_create_payload_and_truncation(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on(
            "POST",
            "/repos/acme/orders/pulls",
            {"number": 3, "html_url": "u", "head": {"ref": "f"}, "base": {"ref": "main"}},
            201,
        )
        h.create_pr("f", "main", "T", "y" * (h.max_body + 10))
        sent = fake.calls[0]["json"]
        assert sent["head"] == "f" and sent["base"] == "main" and sent["draft"] is False
        assert len(sent["body"]) == h.max_body and sent["body"].endswith(TRUNCATION_NOTE)

    def test_update_pr_only_sends_given_fields(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on("PATCH", "/pulls/7", {"number": 7, "title": "x"})
        h.update_pr(7, body="b")
        assert fake.calls[-1]["json"] == {"body": "b"}
        h.update_pr(7)
        assert fake.calls[-1]["json"] == {}

    def test_add_labels_skips_empty(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        h.add_labels(7, ["", ""])
        assert fake.calls == []
        fake.on("POST", "/issues/7/labels", [])
        h.add_labels(7, ["a", "", "b"])
        assert fake.calls[-1]["json"] == {"labels": ["a", "b"]}

    def test_upsert_adds_marker_on_create(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on("GET", "/issues/7/comments", [])
        fake.on("POST", "/issues/7/comments", {"id": 9, "html_url": "u9"}, 201)
        res = h.upsert_comment(7, "<!-- ra -->", "report")
        assert res.url == "u9"
        assert fake.calls[-1]["json"]["body"] == "<!-- ra -->\nreport"

    def test_enterprise_api_url(self):
        h = host_for_remote("https://github.acme.corp/team/svc.git")
        assert h.api_url == "https://github.acme.corp/api/v3"


# ----------------------------------------------------------------------------- GitLab


class TestGitLab:
    PROJ = "/projects/group%2Fsvc"
    MR = {"iid": 4, "web_url": "w", "title": "T", "source_branch": "feat", "target_branch": "main"}

    def _host(self, monkeypatch, url="git@gitlab.com:group/svc.git"):
        monkeypatch.setenv("GITLAB_TOKEN", "pat")
        return FakeHttp(monkeypatch), host_for_remote(url)

    def test_default_api_url(self):
        assert host_for_remote("git@gitlab.com:g/s.git").api_url == "https://gitlab.com/api/v4"

    def test_explicit_token_beats_env(self, monkeypatch):
        monkeypatch.setenv("CI_JOB_TOKEN", "job")
        h = host_for_remote("git@gitlab.com:g/s.git", token="mine")
        assert h.auth_headers() == {"PRIVATE-TOKEN": "mine"}

    def test_find_with_target_and_source_mismatch(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on("GET", f"{self.PROJ}/merge_requests", [{**self.MR, "source_branch": "other"}])
        assert h.find_open_pr("feat", "main") is None
        assert fake.calls[0]["params"]["target_branch"] == "main"
        assert fake.calls[0]["params"]["state"] == "opened"

    def test_pagination_follows_full_pages(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        full = [{**self.MR, "source_branch": f"x{i}"} for i in range(gl_mod.PER_PAGE)]
        fake.on(
            "GET", f"{self.PROJ}/merge_requests", lambda p, _: full if p["page"] == 1 else [self.MR]
        )
        pr = h.find_open_pr("feat")
        assert pr is not None and pr.id == 4
        assert [c["params"]["page"] for c in fake.calls] == [1, 2]

    def test_pagination_stops_on_empty_next_page_header(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        full = [{**self.MR, "source_branch": f"x{i}"} for i in range(gl_mod.PER_PAGE)]
        fake.on("GET", f"{self.PROJ}/merge_requests", full, headers={"X-Next-Page": ""})
        assert h.find_open_pr("feat") is None
        assert len(fake.calls) == 1

    def test_pagination_capped(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        monkeypatch.setattr(gl_mod, "MAX_PAGES", 3)
        full = [{**self.MR, "source_branch": "x"} for _ in range(gl_mod.PER_PAGE)]
        fake.on("GET", f"{self.PROJ}/merge_requests", full)
        assert h.find_open_pr("feat") is None
        assert len(fake.calls) == 3

    def test_draft_prefix_not_doubled(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on("POST", f"{self.PROJ}/merge_requests", self.MR, 201)
        h.create_pr("feat", "main", "[Draft] T", "b", draft=True)
        assert fake.calls[-1]["json"]["title"] == "[Draft] T"
        h.create_pr("feat", "main", "draft: T", "b", draft=True)
        assert fake.calls[-1]["json"]["title"] == "draft: T"
        h.create_pr("feat", "main", "T", "b")
        sent = fake.calls[-1]["json"]
        assert (
            sent["title"] == "T" and "labels" not in sent and sent["remove_source_branch"] is True
        )

    def test_unknown_and_failed_user_lookups_become_notes(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on("POST", f"{self.PROJ}/merge_requests", self.MR, 201)
        fake.on("GET", "/users", lambda p, _: [{"id": 1}] if p["username"] == "alice" else [])
        fake.on("PUT", f"{self.PROJ}/merge_requests/4", "forbidden", 403)
        pr = h.create_pr("feat", "main", "T", "b", reviewers=["alice", "ghost"])
        assert any("could not set reviewers" in n for n in pr.notes)
        assert any("unknown GitLab users: ghost" in n for n in pr.notes)

    def test_user_lookup_error_treated_as_unknown(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on("POST", f"{self.PROJ}/merge_requests", self.MR, 201)
        fake.on("GET", "/users", "boom", 500)
        pr = h.create_pr("feat", "main", "T", "b", reviewers=["bob"])
        assert pr.notes == ["unknown GitLab users: bob"]
        assert not [c for c in fake.calls if c["method"] == "PUT"]

    def test_update_pr_payload(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on("PUT", f"{self.PROJ}/merge_requests/4", {**self.MR, "title": "N"})
        pr = h.update_pr(4, title="N", body="B")
        assert pr.title == "N"
        assert fake.calls[-1]["json"] == {"title": "N", "description": "B"}
        h.update_pr(4)
        assert fake.calls[-1]["json"] == {}

    def test_upsert_creates_when_only_system_note_matches(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on(
            "GET",
            f"{self.PROJ}/merge_requests/4/notes",
            [{"id": 1, "body": "<!-- m -->", "system": True}],
        )
        fake.on("POST", f"{self.PROJ}/merge_requests/4/notes", {"id": 77}, 201)
        res = h.upsert_comment(4, "<!-- m -->", "b")
        assert (res.action, res.id) == ("created", 77)
        assert fake.calls[0]["params"]["sort"] == "asc"
        assert fake.calls[-1]["json"]["body"].startswith("<!-- m -->\n")

    def test_add_labels(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        h.add_labels(4, [""])
        assert fake.calls == []
        fake.on("PUT", f"{self.PROJ}/merge_requests/4", self.MR)
        h.add_labels(4, ["a", "b"])
        assert fake.calls[-1]["json"] == {"add_labels": "a,b"}

    def test_mr_mapping_wip_and_defaults(self):
        pr = GitLabHost._pr({"iid": 1, "work_in_progress": True})
        assert pr.draft and pr.state == "opened" and pr.title == "" and pr.source_branch == ""


# ----------------------------------------------------------------------------- Bitbucket


class TestBitbucket:
    PR = {
        "id": 5,
        "title": "T",
        "links": {"html": {"href": "h5"}},
        "source": {"branch": {"name": "feat"}},
        "destination": {"branch": {"name": "main"}},
        "state": "OPEN",
    }

    def _host(self, monkeypatch):
        monkeypatch.setenv("BITBUCKET_TOKEN", "t")
        return FakeHttp(monkeypatch), host_for_remote("git@bitbucket.org:ws/repo.git")

    def test_auth_variants(self, monkeypatch):
        h = host_for_remote("git@bitbucket.org:ws/repo.git")
        with pytest.raises(BackendError) as e:
            h.auth_headers()
        assert "BITBUCKET_USERNAME+BITBUCKET_APP_PASSWORD" in str(e.value)
        monkeypatch.setenv("BITBUCKET_USERNAME", "u")  # username alone is not enough
        with pytest.raises(BackendError):
            h.auth_headers()
        monkeypatch.setenv("BITBUCKET_APP_PASSWORD", "p")
        cred = h.auth_headers()["Authorization"].split(" ", 1)[1]
        assert base64.b64decode(cred) == b"u:p"
        monkeypatch.setenv("BITBUCKET_TOKEN", "tok")  # token wins
        assert h.auth_headers() == {"Authorization": "Bearer tok"}
        assert host_for_remote("git@bitbucket.org:ws/repo.git", token="x").auth_headers() == {
            "Authorization": "Bearer x"
        }

    def test_find_with_target_and_none_found(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on("GET", "/repositories/ws/repo/pullrequests", {"values": []})
        assert h.find_open_pr("feat", "main") is None
        q = fake.calls[0]["params"]["q"]
        assert 'destination.branch.name="main"' in q and 'state="OPEN"' in q
        assert fake.calls[0]["params"]["pagelen"] == 50

    def test_find_skips_mismatched_source(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        other = {**self.PR, "source": {"branch": {"name": "feat-2"}}}
        fake.on("GET", "/repositories/ws/repo/pullrequests", {"values": [other]})
        assert h.find_open_pr("feat") is None

    @pytest.mark.xfail(
        strict=True,
        reason="BitbucketHost._pages fetches the next page after the last allowed page and "
        "discards it: MAX_PAGES pages cost MAX_PAGES + 1 requests",
    )
    def test_pagination_request_count_is_capped(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        monkeypatch.setattr(bb_mod, "MAX_PAGES", 3)
        fake.on(
            "GET",
            "pullrequests",
            {"values": [], "next": "https://api.bitbucket.org/2.0/x/pullrequests"},
        )
        assert h.find_open_pr("feat") is None
        assert len(fake.calls) <= 3

    def test_pagination_terminates(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        monkeypatch.setattr(bb_mod, "MAX_PAGES", 3)
        fake.on(
            "GET",
            "pullrequests",
            {"values": [], "next": "https://api.bitbucket.org/2.0/x/pullrequests"},
        )
        assert h.find_open_pr("feat") is None
        assert len(fake.calls) <= 4

    def test_create_payload_reviewers_and_draft(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on("POST", "/repositories/ws/repo/pullrequests", {**self.PR, "draft": True}, 201)
        pr = h.create_pr(
            "feat", "main", "T", "b", draft=True, reviewers=["{abc-uuid}", "acc123", ""]
        )
        sent = fake.calls[-1]["json"]
        assert sent["reviewers"] == [{"uuid": "{abc-uuid}"}, {"account_id": "acc123"}]
        assert sent["close_source_branch"] is True and sent["draft"] is True
        assert pr.draft and pr.notes == [] and pr.state == "open"

    def test_update_pr_payload(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on("PUT", "/repositories/ws/repo/pullrequests/5", {**self.PR, "title": "N"})
        assert h.update_pr(5, title="N", body="B").title == "N"
        assert fake.calls[-1]["json"] == {"title": "N", "description": "B"}

    def test_upsert_skips_deleted_and_creates(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on(
            "GET",
            "/pullrequests/5/comments",
            {
                "values": [
                    {"id": 1, "deleted": True, "content": {"raw": "<!-- m -->"}},
                    {"id": 2, "content": None},
                ]
            },
        )
        fake.on(
            "POST", "/pullrequests/5/comments", {"id": 3, "links": {"html": {"href": "c3"}}}, 201
        )
        res = h.upsert_comment(5, "<!-- m -->", "b")
        assert (res.action, res.id, res.url) == ("created", 3, "c3")
        assert fake.calls[-1]["json"] == {"content": {"raw": "<!-- m -->\nb"}}

    def test_add_labels_is_noop(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        assert h.add_labels(5, ["x"]) is None
        assert fake.calls == []
        assert h.supports_labels is False

    def test_pr_mapping_defaults(self):
        pr = BitbucketHost._pr({"id": 1})
        assert (pr.url, pr.source_branch, pr.target_branch, pr.state) == (None, "", "", "open")


# ----------------------------------------------------------------------------- Azure


class TestAzure:
    PR = {
        "pullRequestId": 11,
        "title": "T",
        "sourceRefName": "refs/heads/feat",
        "targetRefName": "refs/heads/main",
        "status": "active",
    }

    def _host(self, monkeypatch, url="https://dev.azure.com/contoso/My%20Proj/_git/api"):
        monkeypatch.setenv("AZURE_DEVOPS_TOKEN", "pat")
        return FakeHttp(monkeypatch), host_for_remote(url)

    def test_api_and_web_urls(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        assert h.api_url == "https://dev.azure.com/contoso"
        assert h._repo == "/My%20Proj/_apis/git/repositories/api"
        assert h._web(3) == "https://dev.azure.com/contoso/My%20Proj/_git/api/pullrequest/3"

    def test_pat_uses_basic_auth_and_beats_system_token(self, monkeypatch):
        monkeypatch.setenv("SYSTEM_ACCESSTOKEN", "sys")
        _, h = self._host(monkeypatch)
        auth = h.auth_headers()["Authorization"]
        assert auth.startswith("Basic ") and base64.b64decode(auth[6:]) == b":pat"

    def test_find_pages_by_skip(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        noise = [{**self.PR, "sourceRefName": "refs/heads/other"}] * 100
        fake.on(
            "GET",
            "/pullrequests",
            lambda p, _: {"value": noise} if p["$skip"] == 0 else {"value": [self.PR]},
        )
        pr = h.find_open_pr("feat")
        assert pr.id == 11 and pr.target_branch == "main" and not pr.draft
        assert [c["params"]["$skip"] for c in fake.calls] == [0, 100]
        assert "searchCriteria.targetRefName" not in fake.calls[0]["params"]
        assert fake.calls[0]["params"]["api-version"] == "7.0"

    def test_find_stops_after_cap(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        noise = [{**self.PR, "sourceRefName": "refs/heads/other"}] * 100
        fake.on("GET", "/pullrequests", {"value": noise})
        assert h.find_open_pr("feat") is None
        assert 50 <= len(fake.calls) <= 52

    def test_find_handles_empty_response(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on("GET", "/pullrequests", None)
        assert h.find_open_pr("feat") is None

    def test_create_with_reviewers_and_labels(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on("POST", "/pullrequests", self.PR, 201)
        fake.on("POST", "/pullRequests/11/labels", {})
        pr = h.create_pr(
            "feat", "main", "T", "b", draft=True, labels=["a", "", "b"], reviewers=["guid-1", ""]
        )
        create = fake.calls[0]["json"]
        assert create["reviewers"] == [{"id": "guid-1"}] and create["isDraft"] is True
        assert create["sourceRefName"] == "refs/heads/feat"
        labels = [c["json"]["name"] for c in fake.calls if c["url"].endswith("/labels")]
        assert labels == ["a", "b"]
        assert pr.notes == []

    def test_label_failure_becomes_note(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on("POST", "/pullrequests", self.PR, 201)
        fake.on("POST", "/pullRequests/11/labels", "denied", 403)
        pr = h.create_pr("feat", "main", "T", "b", labels=["a"])
        assert pr.id == 11 and any("could not add labels" in n for n in pr.notes)

    def test_update_pr_truncates(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on("PATCH", "/pullrequests/11", {**self.PR, "title": "N"})
        pr = h.update_pr(11, title="N", body="z" * 9000)
        sent = fake.calls[-1]["json"]
        assert sent["title"] == "N" and len(sent["description"]) == 4000
        assert pr.title == "N"

    def test_upsert_ignores_deleted_comment(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on(
            "GET",
            "/pullRequests/11/threads",
            {
                "value": [
                    {"id": 3, "comments": [{"id": 1, "content": "<!-- m -->", "isDeleted": True}]},
                    {"id": 4, "comments": None},
                ]
            },
        )
        fake.on("POST", "/pullRequests/11/threads", {"id": 9}, 201)
        res = h.upsert_comment(11, "<!-- m -->", "b")
        assert (res.action, res.id) == ("created", 9)
        sent = fake.calls[-1]["json"]
        assert sent["comments"][0]["content"] == "<!-- m -->\nb" and sent["status"] == 1

    def test_upsert_updated_id_is_thread_and_comment(self, monkeypatch):
        fake, h = self._host(monkeypatch)
        fake.on(
            "GET",
            "/pullRequests/11/threads",
            {"value": [{"id": 3, "comments": [{"id": 2, "content": "<!-- m --> old"}]}]},
        )
        fake.on("PATCH", "/threads/3/comments/2", {})
        assert h.upsert_comment(11, "<!-- m -->", "b").id == "3/2"

    def test_pr_mapping_defaults(self, monkeypatch):
        _, h = self._host(monkeypatch)
        pr = h._pr({"pullRequestId": 1, "sourceRefName": "feature/x"})
        assert pr.source_branch == "feature/x" and pr.target_branch == "" and pr.state == "active"


# ----------------------------------------------------------------------------- remote parsing


class TestRemoteParsing:
    @pytest.mark.parametrize(
        "url,scheme",
        [
            ("git+ssh://git@github.com/acme/orders.git", "ssh"),
            ("git://github.com/acme/orders.git", "ssh"),
            ("http://github.com/acme/orders", "http"),
        ],
    )
    def test_scheme_normalization(self, url, scheme):
        info = parse_remote(url)
        assert (info.kind, info.scheme, info.full_name) == ("github", scheme, "acme/orders")

    def test_invalid_port_is_ignored(self):
        info = parse_remote("ssh://git@gitlab.example.com:notaport/g/s.git")
        assert info.port is None and info.kind == "gitlab"

    def test_port_kept(self):
        assert parse_remote("ssh://git@gitlab.example.com:2222/g/s.git").port == 2222

    def test_altssh_bitbucket_host_normalized(self):
        info = parse_remote("ssh://git@altssh.bitbucket.org:443/ws/repo.git")
        assert (info.kind, info.host, info.full_name) == ("bitbucket", "bitbucket.org", "ws/repo")

    def test_single_segment_is_unknown(self):
        info = parse_remote("https://github.com/onlyrepo.git")
        assert (info.kind, info.owner, info.repo) == ("unknown", "", "onlyrepo")
        assert info.full_name == "onlyrepo"
        assert parse_remote("https://github.com/").repo == ""

    @pytest.mark.parametrize(
        "url",
        [
            "https://dev.azure.com/contoso/Payments",
            "https://dev.azure.com/contoso/_git",
            "git@ssh.dev.azure.com:v3/contoso/Payments",
            "https://contoso.visualstudio.com/_git/api",
        ],
    )
    def test_malformed_azure_is_unknown(self, url):
        info = parse_remote(url)
        assert info.kind == "unknown"
        assert info.organization is None

    def test_web_url(self):
        assert parse_remote("git@gitlab.com:g/sub/s.git").web_url == "https://gitlab.com/g/sub/s"
        assert parse_remote("/tmp/x").web_url == "/tmp/x"

    def test_home_relative_path_is_local(self):
        assert parse_remote("~/repos/x").kind == "local"

    def test_redact_empty_and_none(self):
        assert redact_url(None) == "" and redact_url("") == ""
        assert redact(None) == "" and redact("") == ""

    def test_redact_ignores_short_env_values(self, monkeypatch):
        monkeypatch.setenv("GITHUB_TOKEN", "abc")  # too short: would mangle ordinary text
        assert redact("abc def") == "abc def"

    def test_redact_all_token_envs(self, monkeypatch):
        monkeypatch.setenv("BITBUCKET_APP_PASSWORD", "bbpass123")
        monkeypatch.setenv("SYSTEM_ACCESSTOKEN", "systok456")
        out = redact("x bbpass123 y systok456 z")
        assert "bbpass123" not in out and "systok456" not in out
