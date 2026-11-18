"""Parse git remote URLs (https, ssh://, scp-style) for GitHub, GitLab, Bitbucket and Azure DevOps."""

from __future__ import annotations

import os
import re
import urllib.parse
from dataclasses import dataclass

_SCHEME = re.compile(r"^[A-Za-z][\w.+-]*://")
_SCP = re.compile(r"^(?:(?P<user>[^@/\s]+)@)?(?P<host>[^:/\s]+):(?P<path>[^\s].*)$")
_TOKEN_ENV = (
    "GITHUB_TOKEN", "GH_TOKEN", "GITLAB_TOKEN", "CI_JOB_TOKEN", "BITBUCKET_TOKEN",
    "BITBUCKET_APP_PASSWORD", "AZURE_DEVOPS_TOKEN", "SYSTEM_ACCESSTOKEN",
)


@dataclass(frozen=True)
class RemoteInfo:
    """Parsed git remote: host kind, scheme, host and the repository's namespace and name."""

    url: str                 # credential-free form of the original URL
    kind: str                # github | gitlab | bitbucket | azure | unknown | local
    scheme: str              # https | http | ssh | file | local
    host: str = ""           # web host (lowercase, no port, no credentials)
    port: int | None = None
    owner: str = ""          # namespace: "org", "group/subgroup", "workspace", azure "org/project"
    repo: str = ""
    organization: str | None = None  # azure only
    project: str | None = None       # azure only

    @property
    def full_name(self) -> str:
        """`owner/repo`, or just the repo name when there is no owner."""
        return f"{self.owner}/{self.repo}" if self.owner else self.repo

    @property
    def web_url(self) -> str:
        """Browser URL of the repository (the clean remote URL when there is no host)."""
        if self.kind == "azure":
            return (f"https://dev.azure.com/{self.organization}/"
                    f"{urllib.parse.quote(self.project or '')}/_git/{urllib.parse.quote(self.repo)}")
        if not self.host:
            return self.url
        return f"https://{self.host}/{self.full_name}"


def redact_url(url: str | None) -> str:
    """Strip credentials from URLs (https://user:token@host -> https://***@host)."""
    if not url:
        return url or ""
    out = re.sub(r"(?P<s>[A-Za-z][\w.+-]*://)[^/@\s]+@", r"\g<s>***@", url)
    return out


def redact(text: str | None) -> str:
    """Redact credentials in URLs and the values of well-known token env vars."""
    if not text:
        return text or ""
    out = re.sub(r"([A-Za-z][\w.+-]*://)[^/@\s]+@", r"\1***@", text)
    for name in _TOKEN_ENV:
        val = os.environ.get(name)
        if val and len(val) >= 4:
            out = out.replace(val, "***")
    return out


def _strip(path: str) -> list[str]:
    """Non-empty segments of a URL path, unquoted and without a trailing `.git`."""
    path = urllib.parse.unquote(path).strip().strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    return [p for p in path.split("/") if p]


def _guess_kind(host: str) -> str:
    """Host kind (azure, bitbucket, github, gitlab or unknown) inferred from the hostname."""
    h = host.lower()
    if h in ("dev.azure.com", "ssh.dev.azure.com", "vs-ssh.visualstudio.com") or h.endswith(".visualstudio.com"):
        return "azure"
    if h == "bitbucket.org" or h.endswith(".bitbucket.org"):
        return "bitbucket"
    if "github" in h:
        return "github"
    if "gitlab" in h:
        return "gitlab"
    return "unknown"


def parse_remote(url: str) -> RemoteInfo:
    """Parse a git remote URL. Never raises for odd input: unknown shapes become kind 'unknown'."""
    raw = (url or "").strip()
    if not raw:
        return RemoteInfo(url="", kind="local", scheme="local")

    host = ""
    port: int | None = None
    if _SCHEME.match(raw):
        parts = urllib.parse.urlsplit(raw)
        scheme = parts.scheme.lower()
        if scheme == "file":
            return RemoteInfo(url=raw, kind="local", scheme="file")
        if scheme.startswith("git+"):
            scheme = scheme[4:]
        if scheme == "git":
            scheme = "ssh"
        host = (parts.hostname or "").lower()
        try:
            port = parts.port
        except ValueError:
            port = None
        segments = _strip(parts.path)
    else:
        m = _SCP.match(raw)
        # "C:\repo" or "./x:y" are local paths, not scp remotes.
        if not m or len(m.group("host")) == 1 or raw.startswith((".", "/", "~")):
            return RemoteInfo(url=raw, kind="local", scheme="local")
        scheme = "ssh"
        host = m.group("host").lower()
        segments = _strip(m.group("path"))

    clean = redact_url(raw)
    kind = _guess_kind(host)
    if kind == "azure":
        org = project = repo = None
        if host == "dev.azure.com":
            # org/project/_git/repo
            if "_git" in segments:
                i = segments.index("_git")
                if i >= 2 and i + 1 < len(segments):
                    org, project, repo = segments[0], segments[i - 1], segments[i + 1]
        elif host in ("ssh.dev.azure.com", "vs-ssh.visualstudio.com"):
            # v3/org/project/repo
            seg = segments[1:] if segments and segments[0].lower() == "v3" else segments
            if len(seg) >= 3:
                org, project, repo = seg[0], seg[1], seg[2]
        elif host.endswith(".visualstudio.com"):
            org = host.split(".")[0]
            if "_git" in segments:
                i = segments.index("_git")
                if i >= 1 and i + 1 < len(segments):
                    project, repo = segments[i - 1], segments[i + 1]
        if org and project and repo:
            return RemoteInfo(url=clean, kind="azure", scheme=scheme, host="dev.azure.com",
                              port=port, owner=f"{org}/{project}", repo=repo,
                              organization=org, project=project)
        return RemoteInfo(url=clean, kind="unknown", scheme=scheme, host=host, port=port,
                          owner="/".join(segments[:-1]), repo=segments[-1] if segments else "")

    if host == "ssh.github.com":
        host = "github.com"
    if host.startswith("altssh.") and kind == "bitbucket":
        host = "bitbucket.org"
    if len(segments) < 2:
        return RemoteInfo(url=clean, kind="unknown", scheme=scheme, host=host, port=port,
                          repo=segments[-1] if segments else "")
    return RemoteInfo(url=clean, kind=kind, scheme=scheme, host=host, port=port,
                      owner="/".join(segments[:-1]), repo=segments[-1])
