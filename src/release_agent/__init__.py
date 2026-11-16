"""Release Readiness Agent.

Check mode: is this release safe to deploy?  (read-only, one risk report)
Change mode: roll one change template out to many repos, one risk-checked PR per repo.
"""

__version__ = "1.0.0"

__all__ = ["__version__"]
