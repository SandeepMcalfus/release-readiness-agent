"""Aetherion project package: the Release Readiness Agent.

`src.release_agent` is the framework-independent core (CLI + library).
`src.agent` / `src.tools` expose it to the Aetherion runtime.
"""

try:  # The Aetherion SDK is only needed when running on the Aetherion platform.
    from .agent.agent import release_readiness_agent

    __all__ = ["release_readiness_agent"]
except ImportError:  # pragma: no cover - SDK not installed (CLI / CI usage)
    __all__ = []
