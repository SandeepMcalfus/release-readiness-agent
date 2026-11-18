"""Exception hierarchy. CLI maps these to exit codes."""

from __future__ import annotations


class ReleaseAgentError(Exception):
    """Base error. exit_code is what the CLI returns."""

    exit_code = 3


class ConfigError(ReleaseAgentError):
    """release-agent.yaml (or a change template) is missing or invalid."""

    exit_code = 2


class GitError(ReleaseAgentError):
    """A git command failed or a ref could not be resolved."""

    exit_code = 3


class BackendError(ReleaseAgentError):
    """An external system (secret store, git host API) could not be reached or refused us."""

    exit_code = 3

    def __init__(self, message: str, *, retryable: bool = False, status: int | None = None):
        """Record whether the failure is worth retrying and the HTTP status, if any."""
        super().__init__(message)
        self.retryable = retryable
        self.status = status


class TemplateError(ReleaseAgentError):
    """A change template could not be rendered or applied."""

    exit_code = 2
