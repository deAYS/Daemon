"""Command line entry point."""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .daemons import DAEMONS, FILE_RULES, SEVERITIES, TOKEN_RULES
from .report import render_json, render_text, verdict
from .scan import BreachError, git, run_scan

HOOK_MARKER = "# installed by breach"


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="breach",
        description="Check a repo and its whole git history for leaks before you make it public.",
    )
    parser.add_argument("path", nargs="?", default=".", help="folder to scan (default: current folder)")
    parser.add_argument("--json", action="store_true", help="print JSON instead of the report")
    parser.add_argument("--fail-on", choices=[*SEVERITIES, "never"], default="high",
                        help="exit with 1 if anything this severe or worse is found (default: high)")
    parser.add_argument("--no-history", action="store_true", help="only check the files on disk")
    parser.add_argument("--show-secrets", action="store_true", help="print found secrets in full")
    parser.add_argument("--quiet", action="store_true", help="print one line unless something blocks")
    parser.add_argument("--list", action="store_true", help="list the daemons and what they look for")
    parser.add_argument("--install-hook", action="store_true", help="run breach before every git push")
    parser.add_argument("--force", action="store_true", help="with --install-hook: replace an existing hook")
    parser.add_argument("--version", action="version", version=f"breach {__version__}")
    args = parser.parse_args(argv)

    color = not args.json and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    _setup_console(color)

    try:
        if args.list:
            print(list_daemons())
            return 0
        if args.install_hook:
            print(f"installed {install_hook(args.path, args.force)}")
            return 0
        show_progress = sys.stderr.isatty() and not args.json and not args.quiet
        progress = (lambda message: print(f"breach: {message}...", file=sys.stderr)) if show_progress \
            else (lambda message: None)
        result = run_scan(args.path, history=not args.no_history, progress=progress)
    except BreachError as error:
        print(f"breach: {error}", file=sys.stderr)
        return 2

    if args.json:
        print(render_json(result, args.fail_on, args.show_secrets))
    else:
        print(render_text(result, args.fail_on, args.show_secrets, color, args.quiet))
    return 1 if verdict(result.findings, args.fail_on)[1] else 0


def list_daemons():
    lines = []
    for daemon, about in DAEMONS.items():
        lines.append(f"{daemon:<20} {about}")
    lines.append("")
    lines.append("ICEPICK knows: " + ", ".join(sorted({r.title for r in TOKEN_RULES})))
    lines.append("  plus passwords in URLs, Supabase service_role keys, hardcoded password/secret/token values")
    lines.append("MASS VULNERABILITY flags: .env, " + ", ".join(p for p, _, _ in FILE_RULES))
    return "\n".join(lines)


def install_hook(path, force=False):
    root = git(os.path.abspath(path), "rev-parse", "--show-toplevel").decode().strip()
    hooks = git(root, "rev-parse", "--git-path", "hooks").decode().strip()
    hooks = hooks if os.path.isabs(hooks) else os.path.join(root, hooks)
    os.makedirs(hooks, exist_ok=True)
    target = os.path.normpath(os.path.join(hooks, "pre-push"))
    if os.path.exists(target) and not force:
        with open(target, encoding="utf-8", errors="replace") as fh:
            if HOOK_MARKER not in fh.read():
                raise BreachError(f"{target} already exists. Use --force to replace it.")
    python = sys.executable.replace("\\", "/")
    with open(target, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(
            f"#!/bin/sh\n{HOOK_MARKER}\n"
            f'if [ ! -x "{python}" ]; then\n'
            f'  echo "breach: {python} no longer exists. Run breach --install-hook again." >&2\n'
            f"  exit 1\n"
            f"fi\n"
            f'"{python}" -m breach --quiet .\n'
        )
    os.chmod(target, 0o755)
    return target


def _setup_console(color):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    if color and os.name == "nt":
        os.system("")  # makes the Windows console understand color codes
