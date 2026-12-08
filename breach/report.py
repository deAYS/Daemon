"""Turn a scan result into a terminal report or JSON."""
from __future__ import annotations

import json
import os

from .daemons import DAEMONS, SEVERITIES

STYLES = {
    "critical": "\033[1;31m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "ok": "\033[1;32m",
    "bold": "\033[1m",
    "dim": "\033[2m",
}
RESET = "\033[0m"

FIXES = {
    "ICEPICK": "Revoke or rotate it at the provider now. Deleting the line does not undo a leak.",
    "DATAMINE": "Replace it with something generic, like a relative path or a placeholder.",
    "OPTICS": "Strip the metadata (exiftool -all= <file>) or export the image again without it.",
    "MASS VULNERABILITY": "Remove the file, add it to .gitignore, and rotate anything that was inside it.",
    "PING": "Usually harmless. Check that it does not map out a network you care about.",
}
EMAIL_FIX = ("Use the noreply address from GitHub > Settings > Emails: "
             "git config --global user.email <that address>. Old commits keep the old email.")


def verdict(findings, fail_on):
    """Return (label, blocked)."""
    if fail_on != "never":
        limit = SEVERITIES.index(fail_on)
        if any(SEVERITIES.index(f.severity) <= limit for f in findings):
            return "DO NOT PUBLISH", True
    if findings:
        return "OK TO PUBLISH", False
    return "CLEAN", False


def render_text(result, fail_on="high", show_secrets=False, color=False, quiet=False):
    def paint(style, text):
        return f"{STYLES[style]}{text}{RESET}" if color else text

    label, blocked = verdict(result.findings, fail_on)
    counts = {s: sum(1 for f in result.findings if f.severity == s) for s in SEVERITIES}
    summary = ", ".join(f"{n} {s}" for s, n in counts.items() if n)
    verdict_style = "critical" if blocked else "ok"
    verdict_line = paint(verdict_style, f"VERDICT: {label}") + (f"  {summary}" if summary else "")

    if quiet and not blocked:
        return "breach: " + verdict_line

    out = [paint("bold", f"BREACH PROTOCOL // {os.path.basename(result.root)}")]
    scanned = f"scanned {result.files} files"
    if result.in_git:
        scanned += f", {result.blobs} older file versions, {result.commits} commits"
    out.append(paint("dim", scanned))
    if not result.in_git:
        out.append(paint("medium", "not a git repo: only the files on disk were checked, no history"))
    elif result.commits == 0 and result.blobs == 0:
        out.append(paint("dim", "history was skipped or the repo has no commits yet"))
    if result.shallow:
        out.append(paint("medium", "shallow clone: old commits are missing, run git fetch --unshallow first"))
    if result.skipped:
        names = ", ".join(sorted(set(result.skipped))[:5])
        out.append(paint("dim", f"{len(result.skipped)} files over 10 MB were only checked by name: {names}"))
    out.append("")

    for daemon in DAEMONS:
        n = sum(1 for f in result.findings if f.daemon == daemon)
        out.append(f"  {daemon:<20} {n if n else paint('dim', '0')}")
    out.append("")
    out.append(verdict_line)

    for finding in result.findings:
        out.append("")
        out.extend(_finding_lines(finding, show_secrets, paint))

    if result.in_git and any(SEVERITIES.index(f.severity) <= 2 for f in result.findings):
        out.append("")
        out.extend(_history_help(result.branch or "main", paint))

    out.append("")
    out.append(paint("dim", "Ignore a finding: put its id or a path pattern on its own line in .breachignore."))
    out.append(paint("dim", "Not a guarantee: encoded, encrypted or split secrets, archives and files over 10 MB "
                            "are not read."))
    return "\n".join(out)


def _finding_lines(finding, show_secrets, paint):
    value = finding.value if show_secrets else finding.shown
    head = f"[{finding.severity.upper()}] {finding.daemon}  {finding.title}"
    lines = [paint(finding.severity, head) + paint("dim", f"   id {finding.id}"), f"  value  {value}"]

    ordered = sorted(finding.locations, key=lambda loc: loc.where != "current")
    for i, loc in enumerate(ordered[:3]):
        label = "  where  " if i == 0 else "         "
        lines.append(label + _where(loc))
    if len(ordered) > 3:
        lines.append(f"         + {len(ordered) - 3} more")

    fix = EMAIL_FIX if finding.rule == "commit-email" else FIXES[finding.daemon]
    lines.append("  fix    " + fix)
    return lines


def _where(loc):
    place = f"{loc.path}:{loc.line}" if loc.line else loc.path
    if loc.where == "current":
        return place
    if loc.where == "commit":
        return f"{place}  (commit {loc.commit})"
    return f"{place}  (old version only{', added in ' + loc.commit if loc.commit else ''})"


def _history_help(branch, paint):
    return [
        paint("bold", "IF IT WAS EVER COMMITTED"),
        "  Deleting a file today leaves it in every old commit. Anyone who clones can read those.",
        "  1. Rotate every leaked key first. That is the only fix if the repo was ever public.",
        "  2. Copy the whole folder somewhere as a backup.",
        "  3. Repo never public? Fix the files, then start a fresh history:",
        "       git checkout --orphan fresh",
        "       git add -A",
        '       git commit -m "Initial commit"',
        f"       git branch -D {branch}",
        f"       git branch -m {branch}",
        f"       git push --force origin {branch}",
        "     Also delete other branches and tags that still hold the old commits.",
        "  4. Repo already public or shared? Rewrite history with git filter-repo",
        "     (separate install: https://github.com/newren/git-filter-repo), then force-push.",
    ]


def render_json(result, fail_on="high", show_secrets=False):
    label, blocked = verdict(result.findings, fail_on)
    return json.dumps({
        "verdict": label,
        "blocked": blocked,
        "repo": os.path.basename(result.root),
        "git": result.in_git,
        "shallow": result.shallow,
        "scanned": {"files": result.files, "older_versions": result.blobs, "commits": result.commits},
        "not_read": sorted(set(result.skipped)),
        "findings": [
            {
                "id": f.id,
                "daemon": f.daemon,
                "severity": f.severity,
                "rule": f.rule,
                "title": f.title,
                "value": f.value if show_secrets else f.shown,
                "locations": [
                    {"path": loc.path, "line": loc.line, "where": loc.where, "commit": loc.commit}
                    for loc in f.locations
                ],
            }
            for f in result.findings
        ],
    }, indent=2)
