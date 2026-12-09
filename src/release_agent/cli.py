"""Command line interface.

    release-agent check   [--base REF] [--head REF | --release TAG] [--env prod] [--format markdown]
    release-agent prod-check [--base REF] [--head REF]   # deploy repo: check every bumped service
    release-agent change  plan|apply TEMPLATE [--push] [--open-pr]
    release-agent init    [--repo DIR] [--force]
    release-agent validate [--config FILE]
    release-agent list-checks

Exit codes: 0 = ready (or warn mode), 1 = gate blocked / change run had failures,
2 = configuration or usage error, 3 = runtime error (git, network, ...).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from . import __version__
from .errors import ConfigError, ReleaseAgentError
from .models import Severity

log = logging.getLogger("release_agent")


# --------------------------------------------------------------------------- parser


def build_parser() -> argparse.ArgumentParser:
    """Build the argparse parser for the check, change, init, validate and list-checks commands."""
    p = argparse.ArgumentParser(
        prog="release-agent",
        description="Release Readiness Agent: check releases for deploy risks; roll changes out across repos.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("-v", "--verbose", action="count", default=0, help="more logging (-vv for debug)")
    sub = p.add_subparsers(dest="command", metavar="COMMAND")

    # check ----------------------------------------------------------------
    c = sub.add_parser("check", help="CHECK mode: is this release safe to deploy? (read-only)")
    c.add_argument("--repo", default=".", help="repository directory (default: .)")
    c.add_argument("--config", help="path to release-agent.yaml (default: search in repo)")
    c.add_argument("--base", help="baseline git ref (default: merge-base with default branch)")
    c.add_argument("--head", help="git ref to check (default: working tree incl. uncommitted changes)")
    c.add_argument("--release", help="release tag/ref; compares against the previous tag")
    c.add_argument("--base-dir", help="compare against another directory instead of a git ref")
    c.add_argument("--env", action="append", default=[], dest="environments",
                   help="target environment (repeatable; default: config target_environments)")
    c.add_argument("--only", action="append", default=[], help="run only these checks (repeatable, comma ok)")
    c.add_argument("--skip", action="append", default=[], help="skip these checks (repeatable, comma ok)")
    c.add_argument("--format", default="text", choices=["text", "markdown", "json", "html", "sarif"])
    c.add_argument("--output", "-o", help="write the report here instead of stdout")
    c.add_argument("--write", action="append", default=[], metavar="FORMAT=PATH",
                   help="additionally write FORMAT to PATH (repeatable), e.g. --write sarif=out.sarif")
    c.add_argument("--mode", choices=["warn", "block"], help="override gating.mode")
    c.add_argument("--fail-on", choices=["high", "medium", "low", "info"], help="override gating.fail_on")
    c.add_argument("--offline", action="store_true", help="never contact external systems (secret stores)")
    c.add_argument("--parallel", type=int, default=4, help="checks to run concurrently (default 4)")
    c.add_argument("--post-comment", action="store_true",
                   help="post/update the markdown report as a PR/MR comment (CI)")
    c.add_argument("--pr", help="PR/MR number for --post-comment (default: detect from CI env)")
    c.add_argument("--host", choices=["github", "gitlab", "bitbucket", "azure"], help="git host override")
    c.add_argument("--api-url", help="git host API base URL (enterprise / self-hosted)")
    c.add_argument("--details", action="store_true", help="include INFO rows and finding details")
    c.add_argument("--no-color", action="store_true")

    # prod-check -----------------------------------------------------------
    pc = sub.add_parser("prod-check",
                        help="PROD DEPLOY: check every service whose commit hash moved in the deploy repo")
    pc.add_argument("--repo", default=".", help="deploy (prod) repository directory (default: .)")
    pc.add_argument("--base", help="deploy repo ref holding the previous release (default: merge-base)")
    pc.add_argument("--head", help="deploy repo ref holding the new release (default: working tree)")
    pc.add_argument("--bundle-config", help="release-bundle.yaml (default: search in the deploy repo)")
    pc.add_argument("--service-config", help="fallback release-agent.yaml for service repos that have none")
    pc.add_argument("--cache-dir", help="where service repos are cloned (default: <repo>/.release-agent/services)")
    pc.add_argument("--env", action="append", default=[], dest="environments",
                    help="target environment for the service checks (repeatable)")
    pc.add_argument("--format", default="text", choices=["text", "markdown", "json"])
    pc.add_argument("--output", "-o", help="write the report here instead of stdout")
    pc.add_argument("--write", action="append", default=[], metavar="FORMAT=PATH",
                    help="additionally write FORMAT to PATH (repeatable)")
    pc.add_argument("--mode", choices=["warn", "block"], help="override the bundle gating mode")
    pc.add_argument("--fail-on", choices=["high", "medium", "low", "info"], help="override bundle fail_on")
    pc.add_argument("--offline", action="store_true", help="never contact secret stores")
    pc.add_argument("--parallel", type=int, default=4, help="checks to run concurrently per service")
    pc.add_argument("--post-comment", action="store_true", help="post/update the report on the deploy PR")
    pc.add_argument("--pr", help="PR/MR number for --post-comment (default: detect from CI env)")
    pc.add_argument("--host", choices=["github", "gitlab", "bitbucket", "azure"], help="git host override")
    pc.add_argument("--api-url", help="git host API base URL (enterprise / self-hosted)")
    pc.add_argument("--details", action="store_true", help="include INFO rows")
    pc.add_argument("--no-color", action="store_true")

    # change ---------------------------------------------------------------
    ch = sub.add_parser("change", help="CHANGE mode: roll one change template out to many repos")
    chsub = ch.add_subparsers(dest="change_command", metavar="ACTION")
    for name, helptext in (("plan", "show the per-repo diff without committing (dry run)"),
                           ("apply", "branch, apply, commit, risk-check (and optionally push + open PRs)")):
        a = chsub.add_parser(name, help=helptext)
        a.add_argument("template", help="change template YAML")
        a.add_argument("--target", action="append", default=[], dest="only_targets",
                       help="only these targets (name or repo/path; repeatable)")
        a.add_argument("--var", action="append", default=[], metavar="KEY=VALUE", help="template variable")
        a.add_argument("--workspace", default=".release-agent/workspace", help="where clones/worktrees go")
        a.add_argument("--config", help="fallback release-agent.yaml for repos that have none")
        a.add_argument("--parallel", type=int, default=1)
        a.add_argument("--allow-dirty", action="store_true", help="allow local targets with uncommitted changes")
        a.add_argument("--reuse-branch", action="store_true", help="re-apply onto an existing branch")
        a.add_argument("--keep-worktrees", action="store_true")
        a.add_argument("--no-check", action="store_true", help="skip the per-repo risk check")
        a.add_argument("--offline-checks", action="store_true")
        a.add_argument("--format", default="text", choices=["text", "markdown", "json"])
        a.add_argument("--output", "-o")
        if name == "apply":
            a.add_argument("--push", action="store_true", help="push branches to origin")
            a.add_argument("--open-pr", action="store_true", help="open (or update) a PR per repo; implies --push")

    # init -----------------------------------------------------------------
    i = sub.add_parser("init", help="detect the stack and write release-agent.yaml")
    i.add_argument("--repo", default=".")
    i.add_argument("--output", "-o", help="file to write (default: <repo>/release-agent.yaml)")
    i.add_argument("--force", action="store_true", help="overwrite an existing file")
    i.add_argument("--stdout", action="store_true", help="print instead of writing")

    # validate -------------------------------------------------------------
    v = sub.add_parser("validate", help="validate release-agent.yaml (and optionally a change template)")
    v.add_argument("--repo", default=".")
    v.add_argument("--config")
    v.add_argument("--template", help="also validate a change template")

    # list-checks ----------------------------------------------------------
    lc = sub.add_parser("list-checks", help="list available checks, adapters and options")
    lc.add_argument("--json", action="store_true")
    return p


# --------------------------------------------------------------------------- commands


def _split(values: list[str]) -> list[str]:
    """Flatten repeatable, comma-separated CLI values into a list of non-empty stripped items."""
    out: list[str] = []
    for v in values:
        out.extend(x.strip() for x in v.split(",") if x.strip())
    return out


def cmd_check(args: argparse.Namespace) -> int:
    """Run the `check` command: diff the repo, run checks and write the report(s).

    Also appends to the GitHub step summary and posts a PR comment when asked.
    Returns 1 if the gate blocks the release, otherwise 0.
    """
    from .config import load_config
    from .engine import RunOptions, run_checks
    from .report import render
    from .vcs import open_workspace

    repo = Path(args.repo).resolve()
    workspace = open_workspace(repo, base=args.base, head=args.head, release=args.release,
                               base_dir=args.base_dir)
    cfg = load_config(args.config, repo_root=workspace.root if not args.config else None)
    opts = RunOptions(
        only=_split(args.only),
        skip=_split(args.skip),
        environments=_split(args.environments),
        offline=args.offline,
        mode=args.mode,
        fail_on=Severity.parse(args.fail_on) if args.fail_on else None,
        parallel=max(1, args.parallel),
    )
    report = run_checks(cfg, workspace, opts)

    color = (args.format == "text" and not args.output and not args.no_color
             and sys.stdout.isatty() and not os.environ.get("NO_COLOR"))
    kw = {}
    if args.format == "text":
        kw = {"color": color, "verbose": args.details}
    elif args.format == "markdown":
        kw = {"include_info": args.details}
    _emit(render(report, args.format, **kw), args.output)

    for spec in args.write:
        if "=" not in spec:
            raise ConfigError(f"--write expects FORMAT=PATH, got {spec!r}")
        fmt, path = spec.split("=", 1)
        _emit(render(report, fmt.strip()), path.strip())

    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        try:
            with open(summary_file, "a", encoding="utf-8") as fh:
                fh.write(render(report, "markdown", marker=False))
        except OSError as exc:
            log.warning("could not write GitHub step summary: %s", exc)

    if args.post_comment:
        _post_comment(report, workspace, args)

    return 1 if report.gate.blocked else 0


def cmd_prod_check(args: argparse.Namespace) -> int:
    """Run `prod-check`: find service hash bumps in the deploy repo and check each service old -> new.

    Returns 1 if any service blocks the release, otherwise 0.
    """
    from .bundle import run_bundle
    from .engine import RunOptions
    from .report.bundle import BUNDLE_COMMENT_MARKER, render_bundle

    opts = RunOptions(
        environments=_split(args.environments),
        offline=args.offline,
        parallel=max(1, args.parallel),
    )
    report = run_bundle(
        Path(args.repo).resolve(), base=args.base, head=args.head,
        bundle_config=args.bundle_config, fallback_config=args.service_config,
        cache_dir=args.cache_dir, opts=opts, mode=args.mode,
        fail_on=Severity.parse(args.fail_on) if args.fail_on else None,
    )
    color = (args.format == "text" and not args.output and not args.no_color
             and sys.stdout.isatty() and not os.environ.get("NO_COLOR"))
    kw: dict = {"color": color, "verbose": args.details} if args.format == "text" else (
        {"include_info": args.details} if args.format == "markdown" else {})
    _emit(render_bundle(report, args.format, **kw), args.output)
    for spec in args.write:
        if "=" not in spec:
            raise ConfigError(f"--write expects FORMAT=PATH, got {spec!r}")
        fmt, path = spec.split("=", 1)
        _emit(render_bundle(report, fmt.strip()), path.strip())

    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        try:
            with open(summary_file, "a", encoding="utf-8") as fh:
                fh.write(render_bundle(report, "markdown", marker=False))
        except OSError as exc:
            log.warning("could not write GitHub step summary: %s", exc)

    if args.post_comment:
        from .hosts import host_for_remote
        from .vcs import GitRepo

        remote = GitRepo(Path(args.repo).resolve()).remote_url() or _ci_remote()
        if not remote:
            raise ConfigError("--post-comment: cannot determine the git remote (no 'origin' and no CI env)")
        pr = args.pr or _ci_pr_number()
        if not pr:
            log.warning("--post-comment: no PR/MR number given or detected; skipping comment")
        else:
            host = host_for_remote(remote, kind=args.host, api_url=args.api_url)
            url = host.upsert_comment(str(pr), BUNDLE_COMMENT_MARKER, render_bundle(report, "markdown"))
            log.info("posted bundle comment: %s", url or "(ok)")

    return 1 if report.gate.blocked else 0


def _post_comment(report, workspace, args) -> None:  # noqa: ANN001
    """Create or update the markdown report as a PR/MR comment on the detected git host.

    Skips with a warning when no PR number is given or found in the CI environment.
    """
    from .hosts import host_for_remote
    from .report import COMMENT_MARKER, render

    remote = workspace.git.remote_url() if workspace.git else None
    remote = remote or _ci_remote()
    if not remote:
        raise ConfigError("--post-comment: cannot determine the git remote (no 'origin' and no CI env)")
    pr = args.pr or _ci_pr_number()
    if not pr:
        log.warning("--post-comment: no PR/MR number given or detected; skipping comment")
        return
    host = host_for_remote(remote, kind=args.host, api_url=args.api_url)
    url = host.upsert_comment(str(pr), COMMENT_MARKER, render(report, "markdown"))
    log.info("posted report comment: %s", url or "(ok)")


def _ci_pr_number() -> str | None:
    """Detect the PR/MR number from CI environment variables or the GitHub event file."""
    env = os.environ
    for key in ("CI_MERGE_REQUEST_IID", "BITBUCKET_PR_ID", "SYSTEM_PULLREQUEST_PULLREQUESTID",
                "SYSTEM_PULLREQUEST_PULLREQUESTNUMBER", "PR_NUMBER", "CHANGE_ID"):
        if env.get(key):
            return env[key]
    event = env.get("GITHUB_EVENT_PATH")
    if event and Path(event).is_file():
        try:
            data = json.loads(Path(event).read_text(encoding="utf-8"))
            num = (data.get("pull_request") or {}).get("number") or data.get("number")
            if num:
                return str(num)
        except (OSError, ValueError):
            pass
    ref = env.get("GITHUB_REF", "")
    if ref.startswith("refs/pull/"):
        return ref.split("/")[2]
    return None


def _ci_remote() -> str | None:
    """Derive the repository's remote URL from GitHub, GitLab, Bitbucket or Azure CI variables."""
    env = os.environ
    if env.get("GITHUB_REPOSITORY"):
        server = env.get("GITHUB_SERVER_URL", "https://github.com")
        return f"{server}/{env['GITHUB_REPOSITORY']}.git"
    if env.get("CI_PROJECT_URL"):
        return env["CI_PROJECT_URL"] + ".git"
    if env.get("BITBUCKET_GIT_HTTP_ORIGIN"):
        return env["BITBUCKET_GIT_HTTP_ORIGIN"]
    if env.get("BUILD_REPOSITORY_URI"):
        return env["BUILD_REPOSITORY_URI"]
    return None


def cmd_change(args: argparse.Namespace) -> int:
    """Run `change plan|apply`: roll a change template out across target repos.

    Prints the run summary as text, markdown or JSON and returns its exit code.
    """
    from .change import ChangeRunner, ChangeSettings, load_template

    if not args.change_command:
        raise ConfigError("usage: release-agent change plan|apply TEMPLATE")
    variables = {}
    for spec in args.var:
        if "=" not in spec:
            raise ConfigError(f"--var expects KEY=VALUE, got {spec!r}")
        k, v = spec.split("=", 1)
        variables[k.strip()] = v
    apply = args.change_command == "apply"
    open_pr = bool(getattr(args, "open_pr", False))
    settings = ChangeSettings(
        mode="apply" if apply else "plan",
        push=bool(getattr(args, "push", False)) or open_pr,
        open_pr=open_pr,
        workspace_dir=args.workspace,
        parallel=max(1, args.parallel),
        allow_dirty=args.allow_dirty,
        reuse_branch=args.reuse_branch,
        only_targets=_split(args.only_targets),
        vars=variables,
        config_path=args.config,
        offline_checks=args.offline_checks,
        check=not args.no_check,
        keep_worktrees=args.keep_worktrees,
    )
    template = load_template(args.template)
    summary = ChangeRunner(template, settings).run()
    if args.format == "json":
        text = json.dumps(summary.to_dict(), indent=2, default=str) + "\n"
    elif args.format == "markdown":
        text = summary.to_markdown()
    else:
        text = summary.to_text() if hasattr(summary, "to_text") else summary.to_markdown()
    _emit(text, args.output)
    return summary.exit_code


def cmd_init(args: argparse.Namespace) -> int:
    """Run `init`: detect the repo's stack and write (or print) a starter release-agent.yaml.

    Refuses to overwrite an existing file without --force and validates what it wrote.
    """
    from .detect import detect

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        raise ConfigError(f"not a directory: {repo}")
    text = detect(repo).to_yaml()
    if args.stdout:
        sys.stdout.write(text)
        return 0
    out = Path(args.output) if args.output else repo / "release-agent.yaml"
    if out.exists() and not args.force:
        raise ConfigError(f"{out} already exists (use --force to overwrite, or --stdout to preview)")
    out.write_text(text, encoding="utf-8")
    # Validate what we wrote so users get immediate feedback.
    from .config import load_config

    load_config(out)
    print(f"wrote {out}")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    """Run `validate`: load the config (and optional change template) and print a summary."""
    from .config import load_config

    cfg = load_config(args.config, repo_root=None if args.config else args.repo)
    enabled = [f"{n} ({s.adapter})" for n, s in cfg.checks.items() if s.enabled]
    print(f"OK: {cfg.source or 'config'}: project {cfg.project!r}; checks: {', '.join(enabled) or 'none'}; "
          f"environments: {', '.join(e.name for e in cfg.environments) or 'none'}; "
          f"gating: {cfg.gating.mode}/{cfg.gating.fail_on.name}")
    if args.template:
        from .change import load_template

        t = load_template(args.template)
        print(f"OK: template {args.template}: {getattr(t, 'id', '?')}")
    return 0


def cmd_list_checks(args: argparse.Namespace) -> int:
    """Run `list-checks`: print every registered check, its adapters and their options."""
    from .checks.base import _MISSING, registry

    data = {}
    for name, cls in sorted(registry().items()):
        adapters = {}
        for aname in sorted(cls.adapters()):
            opts = {}
            for oname, opt in cls.option_schema(aname).items():
                types = opt.type if isinstance(opt.type, tuple) else (opt.type,)
                opts[oname] = {
                    "type": "/".join(t.__name__ for t in types),
                    "default": None if opt.default is _MISSING else opt.default,
                    "required": opt.default is _MISSING,
                    "help": opt.help,
                }
            adapters[aname] = opts
        data[name] = {"title": cls.title, "default_adapter": cls.default_adapter,
                      "description": cls.description, "adapters": adapters}
    if args.json:
        print(json.dumps(data, indent=2, default=str))
        return 0
    for name, d in data.items():
        print(f"{name}: {d['title']} (default adapter: {d['default_adapter']})")
        for aname, opts in d["adapters"].items():
            print(f"  - {aname}")
            for oname, o in opts.items():
                req = " (required)" if o["required"] else f" = {o['default']!r}"
                print(f"      {oname}: {o['type']}{req}{'  # ' + o['help'] if o['help'] else ''}")
    return 0


def _emit(text: str, path: str | None) -> None:
    """Write text to path (creating parent directories), or to stdout when path is None."""
    if path:
        p = Path(path)
        if p.parent and not p.parent.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
        sys.stdout.flush()


# --------------------------------------------------------------------------- main


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: parse args, set up logging and dispatch to the command handler.

    Returns the process exit code; ReleaseAgentError is printed and mapped to its exit_code.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    level = logging.WARNING - 10 * min(args.verbose, 2)
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    handlers = {
        "check": cmd_check,
        "prod-check": cmd_prod_check,
        "change": cmd_change,
        "init": cmd_init,
        "validate": cmd_validate,
        "list-checks": cmd_list_checks,
    }
    if args.command not in handlers:
        parser.print_help(sys.stderr)
        return 2
    try:
        return handlers[args.command](args)
    except ReleaseAgentError as exc:
        print(f"release-agent: error: {exc}", file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:  # pragma: no cover
        print("release-agent: interrupted", file=sys.stderr)
        return 130
    except BrokenPipeError:  # pragma: no cover - e.g. `| head`
        return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
