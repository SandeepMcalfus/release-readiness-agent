from __future__ import annotations

import json

import pytest

from src.release_agent.errors import BackendError
from src.release_agent.hosts import (
    AzureDevOpsHost,
    BitbucketHost,
    GitHubHost,
    GitLabHost,
    NoneHost,
    host_for_remote,
    parse_remote,
    redact,
    redact_url,
)
from src.release_agent.util import http
from src.release_agent.util.http import HttpResponse

TOKENS = ("GITHUB_TOKEN", "GH_TOKEN", "GITLAB_TOKEN", "CI_JOB_TOKEN", "BITBUCKET_TOKEN",
          "BITBUCKET_USERNAME", "BITBUCKET_APP_PASSWORD", "AZURE_DEVOPS_TOKEN", "SYSTEM_ACCESSTOKEN")


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for t in TOKENS:
        monkeypatch.delenv(t, raising=False)


class FakeHttp:
    """Route (method, url-substring) -> response body; records calls."""

    def __init__(self, monkeypatch):
        self.routes: list[tuple[str, str, object, int, dict]] = []
        self.calls: list[dict] = []
        monkeypatch.setattr(http, "request", self)

    def on(self, method, contains, body, status=200, headers=None):
        self.routes.append((method, contains, body, status, headers or {}))
        return self

    def __call__(self, method, url, *, headers=None, params=None, json_body=None, **kw):
        self.calls.append({"method": method, "url": url, "headers": headers or {},
                           "params": params or {}, "json": json_body})
        for m, c, body, status, hdrs in reversed(self.routes):
            if m == method and c in url:
                if callable(body):
                    body = body(params or {}, json_body)
                if status >= 400:
                    raise BackendError(f"{method} {url} -> HTTP {status}: {body}", status=status)
                return HttpResponse(status, hdrs, json.dumps(body).encode())
        raise AssertionError(f"unexpected request {method} {url}")


# ----------------------------------------------------------------------------- parsing

@pytest.mark.parametrize("url,kind,owner,repo,host", [
    ("https://github.com/acme/orders.git", "github", "acme", "orders", "github.com"),
    ("https://github.com/acme/orders", "github", "acme", "orders", "github.com"),
    ("git@github.com:acme/orders.git", "github", "acme", "orders", "github.com"),
    ("ssh://git@ssh.github.com:443/acme/orders.git", "github", "acme", "orders", "github.com"),
    ("https://x-access-token:SECRET@github.com/acme/orders.git", "github", "acme", "orders", "github.com"),
    ("https://github.acme.corp/team/svc.git", "github", "team", "svc", "github.acme.corp"),
    ("git@gitlab.com:group/sub/deeper/svc.git", "gitlab", "group/sub/deeper", "svc", "gitlab.com"),
    ("ssh://git@gitlab.example.com:2222/group/svc.git", "gitlab", "group", "svc", "gitlab.example.com"),
    ("https://gitlab.example.com/a/b/c.git", "gitlab", "a/b", "c", "gitlab.example.com"),
    ("https://bitbucket.org/ws/repo.git", "bitbucket", "ws", "repo", "bitbucket.org"),
    ("git@bitbucket.org:ws/repo.git", "bitbucket", "ws", "repo", "bitbucket.org"),
    ("https://git.internal/x/y.git", "unknown", "x", "y", "git.internal"),
])
def test_parse_remote(url, kind, owner, repo, host):
    info = parse_remote(url)
    assert (info.kind, info.owner, info.repo, info.host) == (kind, owner, repo, host)
    assert "SECRET" not in info.url


@pytest.mark.parametrize("url,org,project,repo", [
    ("https://dev.azure.com/contoso/Payments/_git/api", "contoso", "Payments", "api"),
    ("https://contoso@dev.azure.com/contoso/My%20Project/_git/api", "contoso", "My Project", "api"),
    ("git@ssh.dev.azure.com:v3/contoso/Payments/api", "contoso", "Payments", "api"),
    ("contoso@vs-ssh.visualstudio.com:v3/contoso/Payments/api", "contoso", "Payments", "api"),
    ("https://contoso.visualstudio.com/Payments/_git/api", "contoso", "Payments", "api"),
    ("https://contoso.visualstudio.com/DefaultCollection/Payments/_git/api", "contoso", "Payments", "api"),
])
def test_parse_azure(url, org, project, repo):
    info = parse_remote(url)
    assert info.kind == "azure"
    assert (info.organization, info.project, info.repo) == (org, project, repo)
    assert info.web_url.startswith(f"https://dev.azure.com/{org}/")


@pytest.mark.parametrize("url", ["", "/tmp/repo", "./repo", "../x", "file:///tmp/repo.git", "C:\\repos\\x"])
def test_parse_local(url):
    assert parse_remote(url).kind == "local"


def test_redaction(monkeypatch):
    assert redact_url("https://user:pw@github.com/a/b") == "https://***@github.com/a/b"
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_supersecret")
    assert "ghp_supersecret" not in redact("failed with token ghp_supersecret at https://u:p@h/x")


def test_host_for_remote_selection():
    assert isinstance(host_for_remote("git@github.com:a/b.git"), GitHubHost)
    assert isinstance(host_for_remote("git@gitlab.com:a/b.git"), GitLabHost)
    assert isinstance(host_for_remote("https://bitbucket.org/a/b"), BitbucketHost)
    assert isinstance(host_for_remote("https://dev.azure.com/o/p/_git/r"), AzureDevOpsHost)
    assert isinstance(host_for_remote("/local/path"), NoneHost)
    assert isinstance(host_for_remote("https://git.internal/x/y.git"), NoneHost)
    # kind override for a custom-domain GitHub Enterprise
    h = host_for_remote("https://git.internal/x/y.git", kind="github")
    assert isinstance(h, GitHubHost) and h.api_url == "https://git.internal/api/v3"
    h = host_for_remote("https://git.internal/x/y.git", kind="gitlab", api_url="https://gl/api/v4/")
    assert h.api_url == "https://gl/api/v4"
    assert isinstance(host_for_remote("git@github.com:a/b.git", kind="none"), NoneHost)
    with pytest.raises(BackendError):
        host_for_remote("git@github.com:a/b.git", kind="sourcehut")
    assert host_for_remote("git@github.com:a/b.git").api_url == "https://api.github.com"


def test_none_host_is_noop():
    h = host_for_remote("/tmp/x")
    assert h.find_open_pr("b") is None
    pr = h.create_pr("b", "main", "t", "body")
    assert pr.url is None and pr.notes
    assert h.upsert_comment(1, "<!-- m -->", "x").action == "skipped"


# ----------------------------------------------------------------------------- tokens

@pytest.mark.parametrize("url,env", [
    ("git@github.com:a/b.git", "GITHUB_TOKEN"),
    ("git@gitlab.com:a/b.git", "GITLAB_TOKEN"),
    ("https://bitbucket.org/a/b", "BITBUCKET_TOKEN"),
    ("https://dev.azure.com/o/p/_git/r", "AZURE_DEVOPS_TOKEN"),
])
def test_missing_token(url, env, monkeypatch):
    FakeHttp(monkeypatch)
    with pytest.raises(BackendError) as e:
        host_for_remote(url).find_open_pr("feature")
    assert env in str(e.value)


def test_token_headers(monkeypatch):
    monkeypatch.setenv("GH_TOKEN", "t1")
    assert host_for_remote("git@github.com:a/b").auth_headers()["Authorization"] == "Bearer t1"
    monkeypatch.setenv("CI_JOB_TOKEN", "job")
    assert host_for_remote("git@gitlab.com:a/b").auth_headers() == {"JOB-TOKEN": "job"}
    monkeypatch.setenv("GITLAB_TOKEN", "pat")
    assert host_for_remote("git@gitlab.com:a/b").auth_headers() == {"PRIVATE-TOKEN": "pat"}
    monkeypatch.setenv("BITBUCKET_USERNAME", "u")
    monkeypatch.setenv("BITBUCKET_APP_PASSWORD", "p")
    assert host_for_remote("git@bitbucket.org:a/b").auth_headers()["Authorization"].startswith("Basic ")
    monkeypatch.setenv("SYSTEM_ACCESSTOKEN", "sys")
    assert host_for_remote("https://dev.azure.com/o/p/_git/r").auth_headers()["Authorization"] == "Bearer sys"


# ----------------------------------------------------------------------------- GitHub

def test_github_create_find_update_and_comment(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "tok")
    fake = FakeHttp(monkeypatch)
    h = host_for_remote("git@github.com:acme/orders.git")
    fake.on("GET", "/repos/acme/orders/pulls", [])
    assert h.find_open_pr("feat", "main") is None
    assert fake.calls[-1]["params"]["head"] == "acme:feat"

    pr_json = {"number": 7, "html_url": "https://github.com/acme/orders/pull/7", "title": "T",
               "draft": True, "head": {"ref": "feat"}, "base": {"ref": "main"}, "state": "open"}
    fake.on("POST", "/repos/acme/orders/pulls", pr_json, 201)
    fake.on("POST", "/issues/7/labels", [])
    fake.on("POST", "/pulls/7/requested_reviewers", {})
    pr = h.create_pr("feat", "main", "T", "body", draft=True, labels=["a"], reviewers=["bob", "acme/team"])
    assert pr.id == 7 and pr.url.endswith("/pull/7") and pr.draft
    rr = [c for c in fake.calls if "requested_reviewers" in c["url"]][0]["json"]
    assert rr == {"reviewers": ["bob"], "team_reviewers": ["team"]}

    fake.on("GET", "/repos/acme/orders/pulls", [pr_json])
    assert h.find_open_pr("feat").id == 7
    fake.on("PATCH", "/pulls/7", {**pr_json, "title": "T2"})
    assert h.update_pr(7, title="T2", body="b").title == "T2"

    # upsert comment: paginated listing, marker on page 2
    page1 = [{"id": i, "body": "other"} for i in range(100)]
    page2 = [{"id": 555, "body": "<!-- ra -->\nold"}]
    fake.on("GET", "/issues/7/comments", lambda params, _: page1 if params["page"] == 1 else page2)
    fake.on("PATCH", "/issues/comments/555", {"html_url": "u"})
    res = h.upsert_comment(7, "<!-- ra -->", "new report")
    assert res.action == "updated" and res.id == 555
    patched = [c for c in fake.calls if "/issues/comments/555" in c["url"]][-1]["json"]["body"]
    assert patched.startswith("<!-- ra -->")

    fake.on("GET", "/issues/7/comments", [])
    fake.on("POST", "/issues/7/comments", {"id": 9, "html_url": "u9"}, 201)
    assert h.upsert_comment(7, "<!-- ra -->", "x").action == "created"


def test_github_draft_fallback_and_label_failure(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "tok")
    fake = FakeHttp(monkeypatch)
    h = host_for_remote("https://github.com/acme/orders")
    calls = {"n": 0}

    def create(params, body):
        calls["n"] += 1
        if body["draft"]:
            raise BackendError("HTTP 422: Draft pull requests are not supported", status=422)
        return {"number": 1, "html_url": "u", "head": {"ref": "f"}, "base": {"ref": "main"}}

    fake.routes.append(("POST", "/repos/acme/orders/pulls", None, 200, {}))
    # custom handler raising inside the callable
    fake.routes[-1] = ("POST", "/repos/acme/orders/pulls", create, 201, {})
    fake.on("POST", "/issues/1/labels", "forbidden", 403)
    pr = h.create_pr("f", "main", "t", "b", draft=True, labels=["x"])
    assert pr.id == 1 and calls["n"] == 2
    assert any("draft" in n for n in pr.notes) and any("labels" in n for n in pr.notes)


def test_body_truncation(monkeypatch):
    monkeypatch.setenv("AZURE_DEVOPS_TOKEN", "pat")
    fake = FakeHttp(monkeypatch)
    h = host_for_remote("https://dev.azure.com/o/p/_git/r")
    fake.on("POST", "/pullrequests", {"pullRequestId": 3, "sourceRefName": "refs/heads/f",
                                      "targetRefName": "refs/heads/main", "isDraft": False})
    pr = h.create_pr("f", "main", "t", "x" * 10000)
    sent = fake.calls[-1]["json"]["description"]
    assert len(sent) <= 4000 and "Truncated" in sent
    assert pr.url == "https://dev.azure.com/o/p/_git/r/pullrequest/3"


def test_http_error_hint(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "tok")
    fake = FakeHttp(monkeypatch)
    fake.on("GET", "/pulls", "Bad credentials", 401)
    with pytest.raises(BackendError) as e:
        host_for_remote("git@github.com:a/b").find_open_pr("x")
    assert "token" in str(e.value)


# ----------------------------------------------------------------------------- GitLab

def test_gitlab_flow(monkeypatch):
    monkeypatch.setenv("GITLAB_TOKEN", "pat")
    fake = FakeHttp(monkeypatch)
    h = host_for_remote("git@gitlab.example.com:group/sub/svc.git")
    assert h.api_url == "https://gitlab.example.com/api/v4"
    proj = "/projects/group%2Fsub%2Fsvc"
    fake.on("GET", f"{proj}/merge_requests", [])
    assert h.find_open_pr("feat") is None
    mr = {"iid": 4, "web_url": "w", "title": "Draft: T", "draft": True, "source_branch": "feat",
          "target_branch": "main"}
    fake.on("POST", f"{proj}/merge_requests", mr, 201)
    fake.on("GET", "/users", [{"id": 42}])
    fake.on("PUT", f"{proj}/merge_requests/4", mr)
    pr = h.create_pr("feat", "main", "T", "b", draft=True, labels=["a", "b"], reviewers=["alice"])
    create = [c for c in fake.calls if c["method"] == "POST"][0]["json"]
    assert create["title"] == "Draft: T" and create["labels"] == "a,b"
    assert pr.id == 4
    assert [c for c in fake.calls if c["method"] == "PUT"][0]["json"] == {"reviewer_ids": [42]}

    fake.on("GET", f"{proj}/merge_requests/4/notes", [{"id": 1, "body": "x", "system": True},
                                                         {"id": 2, "body": "<!-- m --> old"}])
    fake.on("PUT", f"{proj}/merge_requests/4/notes/2", {})
    assert h.upsert_comment(4, "<!-- m -->", "new").action == "updated"


# ----------------------------------------------------------------------------- Bitbucket

def test_bitbucket_flow(monkeypatch):
    monkeypatch.setenv("BITBUCKET_TOKEN", "t")
    fake = FakeHttp(monkeypatch)
    h = host_for_remote("git@bitbucket.org:ws/repo.git")
    pr = {"id": 5, "title": "T", "links": {"html": {"href": "https://bitbucket.org/ws/repo/pull-requests/5"}},
          "source": {"branch": {"name": "feat"}}, "destination": {"branch": {"name": "main"}}, "state": "OPEN"}
    # pagination via `next`
    fake.on("GET", "/repositories/ws/repo/pullrequests",
            {"values": [], "next": "https://api.bitbucket.org/2.0/repositories/ws/repo/pullrequests?page=2"})
    fake.on("GET", "/pullrequests?page=2", {"values": [pr]})  # later routes win
    found = h.find_open_pr("feat")
    assert found and found.id == 5 and found.url.endswith("/5")
    assert 'source.branch.name="feat"' in fake.calls[0]["params"]["q"]
    fake.on("POST", "/repositories/ws/repo/pullrequests", pr, 201)
    created = h.create_pr("feat", "main", "T", "b", labels=["x"])
    assert any("labels" in n for n in created.notes)
    fake.on("GET", "/pullrequests/5/comments", {"values": [{"id": 8, "content": {"raw": "<!-- m -->"}}]})
    fake.on("PUT", "/pullrequests/5/comments/8", {})
    assert h.upsert_comment(5, "<!-- m -->", "b").action == "updated"


# ----------------------------------------------------------------------------- Azure

def test_azure_flow(monkeypatch):
    monkeypatch.setenv("AZURE_DEVOPS_TOKEN", "pat")
    fake = FakeHttp(monkeypatch)
    h = host_for_remote("https://dev.azure.com/contoso/Pay/_git/api")
    pr = {"pullRequestId": 11, "title": "T", "sourceRefName": "refs/heads/feat",
          "targetRefName": "refs/heads/main", "isDraft": True, "status": "active"}
    fake.on("GET", "/Pay/_apis/git/repositories/api/pullrequests", {"value": [pr]})
    found = h.find_open_pr("feat", "main")
    assert found.id == 11 and found.source_branch == "feat" and found.draft
    params = fake.calls[-1]["params"]
    assert params["searchCriteria.sourceRefName"] == "refs/heads/feat"
    fake.on("GET", "/pullRequests/11/threads", {"value": [{"id": 3, "comments": [{"id": 1, "content": "nope"}]}]})
    fake.on("POST", "/pullRequests/11/threads", {"id": 4}, 201)
    assert h.upsert_comment(11, "<!-- m -->", "b").action == "created"
    fake.on("GET", "/pullRequests/11/threads",
            {"value": [{"id": 3, "comments": [{"id": 1, "content": "<!-- m --> x"}]}]})
    fake.on("PATCH", "/pullRequests/11/threads/3/comments/1", {})
    assert h.upsert_comment(11, "<!-- m -->", "b").action == "updated"
