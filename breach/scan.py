"""Collect current files, old blobs and commits, run the daemons on them and merge the results."""
from __future__ import annotations

import fnmatch
import getpass
import hashlib
import os
import posixpath
import re
import shutil
import socket
import subprocess
import threading
from dataclasses import dataclass, field

from .daemons import SEVERITIES, Hit, Identity, is_noreply, scan_file, scan_text

MAX_SIZE = 10 * 1024 * 1024
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox"}
MAX_COMMIT_LOOKUPS = 20
# Refs a push can publish. Stashes, notes and tool snapshots under other refs/ never leave the machine.
PUBLIC_REFS = ("--branches", "--tags", "--remotes")


class BreachError(Exception):
    pass


@dataclass
class Location:
    path: str
    line: int
    where: str  # "current", "history" or "commit"
    commit: str = ""
    blob: str = ""


@dataclass
class Finding:
    rule: str
    daemon: str
    severity: str
    title: str
    value: str
    shown: str
    locations: list = field(default_factory=list)

    @property
    def id(self):
        # Kept short on purpose: a long hash of a weak password could be cracked from a public CI log.
        return hashlib.sha256(f"{self.rule}:{self.value}".encode()).hexdigest()[:8]

    @property
    def current(self):
        return any(loc.where == "current" for loc in self.locations)


@dataclass
class Result:
    root: str
    in_git: bool
    findings: list = field(default_factory=list)
    branch: str = ""
    files: int = 0
    blobs: int = 0
    commits: int = 0
    skipped: list = field(default_factory=list)
    shallow: bool = False


def git(root, *args, data=None, timeout=None):
    try:
        proc = subprocess.run(["git", "-C", root, *args], input=data, capture_output=True, timeout=timeout)
    except FileNotFoundError:
        raise BreachError("git is not installed or not on PATH") from None
    except subprocess.TimeoutExpired:
        raise BreachError(f"git {args[0]} took too long") from None
    if proc.returncode != 0:
        message = proc.stderr.decode("utf-8", "replace").strip()
        raise BreachError(message or f"git {args[0]} failed")
    return proc.stdout


def load_identity(root):
    try:
        username = getpass.getuser()
    except Exception:
        username = ""
    hostname = socket.gethostname().split(".")[0]
    try:
        email = git(root, "config", "user.email").decode("utf-8", "replace").strip()
    except BreachError:
        email = ""
    return Identity(username, hostname, email)


def run_scan(path, history=True, identity=None, progress=lambda message: None):
    path = os.path.abspath(path)
    if not os.path.isdir(path):
        raise BreachError(f"not a folder: {path}")
    root, in_git = find_root(path)
    identity = identity or load_identity(root)
    result = Result(root=root, in_git=in_git)
    findings = {}

    def record(hits, where, blob="", commit="", path=None):
        for hit in hits:
            finding = findings.get((hit.rule, hit.value))
            if finding is None:
                finding = Finding(hit.rule, hit.daemon, hit.severity, hit.title, hit.value, hit.shown)
                findings[(hit.rule, hit.value)] = finding
            finding.locations.append(Location(path, hit.line, where, commit, blob))

    progress("reading current files")
    seen = set()
    for rel in current_files(root, in_git):
        full = os.path.join(root, rel)
        try:
            if os.path.getsize(full) > MAX_SIZE:
                result.skipped.append(rel)
                record(scan_file(rel, None, identity), "current", path=rel)
                continue
            with open(full, "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        blob = blob_id(data)
        seen.add(blob)
        result.files += 1
        record(scan_file(rel, data, identity), "current", blob, path=rel)

    if in_git and history:
        result.shallow = git(root, "rev-parse", "--is-shallow-repository").strip() == b"true"
        progress("reading history")
        small = []
        for sha, rel, size in history_blobs(root, seen):
            if size > MAX_SIZE:
                result.skipped.append(rel)
                record(scan_file(rel, None, identity), "history", sha, path=rel)
            else:
                small.append((sha, rel))
        for sha, rel, data in read_blobs(root, small):
            result.blobs += 1
            record(scan_file(rel, data, identity), "history", sha, path=rel)

        progress("reading commits")
        for sha, emails, message in commits(root):
            result.commits += 1
            short = sha[:7]
            for email in emails:
                if email and not is_noreply(email):
                    hit = Hit("commit-email", "DATAMINE", "low", "Email in commit metadata", email.lower(), email)
                    record([hit], "commit", commit=short, path="(commit author)")
            record(scan_text(message, identity), "commit", commit=short, path="(commit message)")
        find_first_commits(root, findings.values())

    if in_git:
        try:
            result.branch = git(root, "rev-parse", "--abbrev-ref", "HEAD").decode().strip()
        except BreachError:
            result.branch = ""

    kept = apply_ignore(findings.values(), read_ignore(root))
    kept.sort(key=lambda f: (SEVERITIES.index(f.severity), f.daemon, f.title, f.value))
    result.findings = kept
    return result


def find_root(path):
    try:
        top = git(path, "rev-parse", "--show-toplevel").decode("utf-8", "replace").strip()
        return os.path.normpath(top), True
    except BreachError:
        if os.path.exists(os.path.join(path, ".git")):
            if shutil.which("git") is None:
                raise BreachError("this is a git repo, but git is not installed or not on PATH") from None
            raise
        return path, False


def current_files(root, in_git):
    if in_git:
        out = git(root, "ls-files", "-co", "--exclude-standard", "-z")
        return sorted({p for p in out.decode("utf-8", "replace").split("\0") if p})
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            files.append(os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, "/"))
    return sorted(files)


def blob_id(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def history_blobs(root, skip):
    """Every blob reachable from any ref, minus the ones already read from disk."""
    candidates = {}
    for line in git(root, "rev-list", "--objects", *PUBLIC_REFS).decode("utf-8", "replace").splitlines():
        sha, _, rel = line.partition(" ")
        if rel and sha not in skip and sha not in candidates:
            candidates[sha] = rel
    if not candidates:
        return []
    out = git(root, "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)",
              data=("\n".join(candidates) + "\n").encode())
    blobs = []
    for line in out.decode().splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] == "blob":
            blobs.append((parts[0], candidates[parts[0]], int(parts[2])))
    return blobs


def read_blobs(root, items):
    """Stream blob contents through one git process instead of one process per blob."""
    if not items:
        return
    proc = subprocess.Popen(["git", "-C", root, "cat-file", "--batch"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def feed():
        try:
            for sha, _ in items:
                proc.stdin.write(sha.encode() + b"\n")
            proc.stdin.close()
        except OSError:
            pass

    threading.Thread(target=feed, daemon=True).start()
    try:
        for sha, rel in items:
            header = proc.stdout.readline().split()
            if len(header) < 3:
                continue
            data = proc.stdout.read(int(header[2]))
            proc.stdout.read(1)
            yield sha, rel, data
    finally:
        proc.stdout.close()
        if proc.poll() is None:
            proc.kill()
        proc.wait()


def commits(root):
    try:
        out = git(root, "log", *PUBLIC_REFS, "--format=%H%x1f%ae%x1f%ce%x1f%B%x1e")
    except BreachError:
        return []
    found = []
    for entry in out.decode("utf-8", "replace").split("\x1e"):
        entry = entry.strip("\n")
        if entry:
            sha, author, committer, message = entry.split("\x1f", 3)
            found.append((sha, {author, committer}, message))
    return found


def find_first_commits(root, findings):
    """For leaks that only live in old commits, find the commit that added them."""
    lookups = 0
    for finding in findings:
        if finding.current or lookups >= MAX_COMMIT_LOOKUPS:
            continue
        for loc in finding.locations:
            if loc.where == "history" and loc.blob:
                lookups += 1
                try:
                    out = git(root, "log", *PUBLIC_REFS, "--reverse", "--format=%h",
                              "--find-object=" + loc.blob, timeout=20)
                except BreachError:
                    break
                first = out.decode().split()
                if first:
                    for other in finding.locations:
                        if other.blob == loc.blob:
                            other.commit = first[0]
                break


def read_ignore(root):
    try:
        with open(os.path.join(root, ".breachignore"), encoding="utf-8") as fh:
            lines = [line.strip() for line in fh]
    except OSError:
        return []
    return [line for line in lines if line and not line.startswith("#")]


def apply_ignore(findings, rules):
    ids = {rule for rule in rules if re.fullmatch(r"[0-9a-f]{8}", rule)}
    globs = [rule for rule in rules if rule not in ids]
    kept = []
    for finding in findings:
        if finding.id in ids:
            continue
        finding.locations = [loc for loc in finding.locations if not _ignored(loc.path, globs)]
        if finding.locations:
            kept.append(finding)
    return kept


def _ignored(path, globs):
    for pattern in globs:
        if pattern.endswith("/"):
            if path.startswith(pattern) or ("/" + pattern) in ("/" + path):
                return True
        elif fnmatch.fnmatchcase(path, pattern) or fnmatch.fnmatchcase(posixpath.basename(path), pattern):
            return True
    return False
