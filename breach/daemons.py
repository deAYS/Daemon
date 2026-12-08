"""The five daemons. Each one looks for a different kind of leak."""
from __future__ import annotations

import base64
import binascii
import fnmatch
import json
import math
import posixpath
import re
from bisect import bisect_right
from dataclasses import dataclass, field

from . import exif

SEVERITIES = ("critical", "high", "medium", "low")

DAEMONS = {
    "ICEPICK": "secrets: API keys, tokens, private keys, passwords",
    "DATAMINE": "you: username, computer name, email, home folder paths",
    "OPTICS": "photo metadata: GPS location, camera serial number",
    "MASS VULNERABILITY": "files that should never be public",
    "PING": "private network addresses",
}


@dataclass
class Hit:
    rule: str
    daemon: str
    severity: str
    title: str
    value: str
    shown: str
    line: int = 0


@dataclass
class TokenRule:
    id: str
    severity: str
    title: str
    pattern: re.Pattern


def _token(rule_id, severity, title, pattern):
    return TokenRule(rule_id, severity, title, re.compile(pattern))


TOKEN_RULES = [
    _token("aws-key", "critical", "AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    _token("github-token", "critical", "GitHub token",
           r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{82}\b"),
    _token("gitlab-token", "critical", "GitLab token", r"\bglpat-[A-Za-z0-9_-]{20,}"),
    _token("slack-token", "critical", "Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    _token("slack-webhook", "high", "Slack webhook URL",
           r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}"),
    _token("stripe-key", "critical", "Stripe live key", r"\b[rs]k_live_[A-Za-z0-9]{20,}"),
    _token("google-api-key", "high", "Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    _token("sk-key", "critical", "Secret API key (sk-...)", r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{32,}"),
    _token("discord-token", "critical", "Discord bot token",
           r"\b[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}\b"),
    _token("discord-webhook", "high", "Discord webhook URL",
           r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{50,}"),
    _token("telegram-token", "critical", "Telegram bot token", r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b"),
    _token("npm-token", "critical", "npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    _token("pypi-token", "critical", "PyPI token", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}"),
    _token("sendgrid-key", "critical", "SendGrid key", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
    _token("supabase-secret", "critical", "Supabase secret key", r"\bsb_secret_[A-Za-z0-9_-]{20,}"),
    _token("roblox-cookie", "critical", "Roblox login cookie", r"_\|WARNING:-DO-NOT-SHARE-THIS\.[^\s\"']{20,}"),
    # Needs the key body after the header, so a lone header in docs or tests does not count.
    _token("private-key", "critical", "Private key",
           r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----(?:\s|\\[rn])+"
           r"(?:[\w-]+: [^\n\\]*(?:\s|\\[rn])+)*[A-Za-z0-9+/=]{40,}"),
]

# Tokens copied from provider docs. They show up in tutorials and tests, never as real keys.
KNOWN_EXAMPLES = ("16C7e42F292c6912E7710c838347Ae178B4a",)

URL_CREDENTIALS = re.compile(r"\b[a-z][a-z0-9+.-]*://([^\s:/@\"'<>]+):([^\s@/\"'<>]+)@[^\s/\"'<>]+")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
ASSIGNMENT = re.compile(
    r"(?i)(?:password|passwd|pwd|secret(?:_?key)?|api_?key|access_?token|auth_?token|bot_?token"
    r"|client_?secret|token)[\"']?\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']"
)
PRIVATE_IP = re.compile(
    r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3})\.\d{1,3}\.\d{1,3}\b"
)
HOME_PATHS = [
    re.compile(r"\b[A-Za-z]:[\\/]+Users[\\/]+([^\\/\s\"'<>:*?|%$]+)", re.I),
    re.compile(r"(?<![\w.])/home/([A-Za-z0-9._-]+)"),
    re.compile(r"(?<![\w.])/Users/([A-Za-z0-9._-]+)"),
]

TEST_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__|specs?|fixtures?|testdata)/|[._-](?:test|spec)\.\w+$|(?:^|/)test_[^/]+$", re.I
)

FAKE_WORDS = ("example", "changeme", "change_me", "your", "xxx", "***", "placeholder", "dummy",
              "sample", "redacted", "password", "secret", "token", "fake", "test")

GENERIC_NAMES = {
    "root", "admin", "administrator", "user", "users", "runner", "runneradmin", "ubuntu", "pi",
    "vagrant", "docker", "test", "guest", "public", "default", "default user", "all users", "home",
    "you", "me", "name", "username", "yourname", "your-name", "your_name", "dev", "developer",
    "app", "node", "shared", "localhost", "codespace", "vscode", "jenkins", "github", "linuxbrew",
}

LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "cargo.lock",
             "composer.lock", "gemfile.lock", "go.sum", "uv.lock", "pipfile.lock"}

FILE_RULES = [
    ("id_rsa", "critical", "SSH private key"),
    ("id_dsa", "critical", "SSH private key"),
    ("id_ecdsa", "critical", "SSH private key"),
    ("id_ed25519", "critical", "SSH private key"),
    (".git-credentials", "critical", "Saved git passwords"),
    ("*.pem", "high", "Key or certificate file"),
    ("*.key", "high", "Key file"),
    ("*.p12", "high", "Certificate bundle with private key"),
    ("*.pfx", "high", "Certificate bundle with private key"),
    ("*.jks", "high", "Java keystore"),
    ("*.keystore", "high", "Keystore"),
    ("*.kdbx", "high", "Password manager database"),
    (".pypirc", "high", "PyPI credentials file"),
    (".netrc", "high", "Login credentials file"),
    ("_netrc", "high", "Login credentials file"),
    ("credentials.json", "high", "Credentials file"),
    ("*service-account*.json", "high", "Cloud service account key"),
    ("*.tfstate", "high", "Terraform state (often holds secrets)"),
    ("*.tfstate.backup", "high", "Terraform state (often holds secrets)"),
    ("*.ovpn", "high", "VPN profile"),
    ("*.har", "high", "Browser network capture (holds cookies)"),
    (".bash_history", "high", "Shell history"),
    (".zsh_history", "high", "Shell history"),
    (".python_history", "high", "Shell history"),
    (".psql_history", "high", "Shell history"),
    (".mysql_history", "high", "Shell history"),
    ("consolehost_history.txt", "high", "PowerShell history"),
    ("*.sqlite", "medium", "Database file"),
    ("*.sqlite3", "medium", "Database file"),
    ("*.db", "medium", "Database file"),
    ("settings.local.json", "medium", "Local tool settings"),
    (".ds_store", "low", "macOS folder metadata (lists file names)"),
    ("thumbs.db", "low", "Windows thumbnail cache"),
]

ENV_TEMPLATES = {"example", "sample", "template", "dist", "defaults", "tpl"}


@dataclass
class Identity:
    """Things that point at the person running the scan."""

    username: str = ""
    hostname: str = ""
    email: str = ""
    patterns: list = field(default_factory=list, init=False)

    def __post_init__(self):
        for rule_id, title, word in (
            ("os-username", "Your computer username", self.username),
            ("hostname", "Your computer name", self.hostname),
            ("git-email", "Your git email", self.email),
        ):
            if len(word) < 3 or word.lower() in GENERIC_NAMES or is_noreply(word):
                continue
            pattern = re.compile(r"(?<![\w.-])" + re.escape(word) + r"(?![\w-])", re.I)
            self.patterns.append((rule_id, title, pattern))


def is_noreply(email):
    low = email.lower()
    return "noreply" in low or low == "action@github.com"


def mask(value):
    if len(value) >= 16:
        return f"{value[:4]}...({len(value)} chars)"
    return f"****({len(value)} chars)"


def scan_file(path, data, identity):
    """Run every daemon on one file. Pass data=None to check only the name."""
    hits = check_filename(path)
    if data is None:
        return hits
    name = posixpath.basename(path).lower()
    if name.endswith((".jpg", ".jpeg", ".png")):
        hits += check_photo(data)
    if b"\0" in data[:8192] or name in LOCKFILES or name.endswith((".min.js", ".min.css", ".map")):
        return hits
    text_hits = scan_text(data.decode("utf-8", "replace"), identity)
    if TEST_PATH.search(path):
        # Guessed secrets in tests are nearly always fixtures. Exact token formats keep their severity.
        for hit in text_hits:
            if hit.rule in ("url-password", "hardcoded-secret"):
                hit.severity = "low"
    return _unique(hits + text_hits)


def scan_text(text, identity):
    hits = []
    lines = _Lines(text)

    def add(rule, daemon, severity, title, value, shown, pos):
        hits.append(Hit(rule, daemon, severity, title, value, shown, lines.number(pos)))

    tokens = set()
    for rule in TOKEN_RULES:
        for m in rule.pattern.finditer(text):
            value = m.group(0)
            if _example_token(value):
                continue
            tokens.add(value)
            shown = value[:value.index("-----", 5) + 5] if rule.id == "private-key" else mask(value)
            add(rule.id, "ICEPICK", rule.severity, rule.title, value, shown, m.start())

    for m in URL_CREDENTIALS.finditer(text):
        if _looks_fake(m.group(2)):
            continue
        a, b = m.span(2)
        shown = text[m.start():a] + "****" + text[b:m.end()]
        add("url-password", "ICEPICK", "high", "Password inside a URL", m.group(0), shown, m.start())

    for m in JWT.finditer(text):
        role = _jwt_role(m.group(0))
        if role == "anon":
            continue
        if role == "service_role":
            add("supabase-service-role", "ICEPICK", "critical", "Supabase service_role key",
                m.group(0), mask(m.group(0)), m.start())
        else:
            add("jwt", "ICEPICK", "low", "JSON Web Token", m.group(0), mask(m.group(0)), m.start())

    for m in ASSIGNMENT.finditer(text):
        value = m.group(1)
        if value in tokens:
            continue
        if not _looks_fake(value) and _entropy(value) >= 3.0:
            add("hardcoded-secret", "ICEPICK", "medium", "Hardcoded password or secret",
                value, mask(value), m.start(1))

    taken = []
    for pattern in HOME_PATHS:
        for m in pattern.finditer(text):
            name = m.group(1)
            if len(name) < 2 or name.lower() in GENERIC_NAMES:
                continue
            taken.append(m.span())
            if name.lower() == identity.username.lower():
                add("home-path", "DATAMINE", "medium", "Home folder path with your username",
                    name.lower(), m.group(0), m.start())
            else:
                add("home-path-other", "DATAMINE", "low", "Home folder path with a username",
                    name.lower(), m.group(0), m.start())

    for rule_id, title, pattern in identity.patterns:
        for m in pattern.finditer(text):
            if any(a <= m.start() < b for a, b in taken):
                continue
            add(rule_id, "DATAMINE", "medium", title, m.group(0).lower(), m.group(0), m.start())

    for m in PRIVATE_IP.finditer(text):
        add("private-ip", "PING", "low", "Private network address", m.group(0), m.group(0), m.start())

    return _unique(hits)


def check_filename(path):
    name = posixpath.basename(path).lower()
    if name == ".env" or name.endswith(".env") or name.startswith(".env."):
        if name.rsplit(".", 1)[-1] in ENV_TEMPLATES:
            return []
        return [Hit("env-file", "MASS VULNERABILITY", "high", "Environment file (.env)", path, path)]
    for pattern, severity, title in FILE_RULES:
        if fnmatch.fnmatchcase(name, pattern):
            return [Hit("file:" + pattern, "MASS VULNERABILITY", severity, title, path, path)]
    return []


def check_photo(data):
    meta = exif.read_photo_metadata(data)
    hits = []
    if "gps" in meta:
        lat, lon = meta["gps"]
        # Two decimals is about 1 km: enough to recognise, not enough to find a house from a CI log.
        hits.append(Hit("photo-gps", "OPTICS", "high", "Photo with GPS location",
                        f"{lat:.5f},{lon:.5f}", f"near {lat:.2f}, {lon:.2f}"))
    if "serial" in meta:
        hits.append(Hit("camera-serial", "OPTICS", "low", "Camera serial number",
                        meta["serial"], meta["serial"]))
    return hits


def _example_token(value):
    if "EXAMPLE" in value.upper() or len(set(value[-16:])) <= 3 or _has_run(value):
        return True
    return any(example in value for example in KNOWN_EXAMPLES)


def _looks_fake(value):
    low = value.lower()
    if value[0] in "$%{<(" or "${" in value:
        return True
    if any(word in low for word in FAKE_WORDS):
        return True
    return len(set(value)) <= 3 or _has_run(value)


def _has_run(value, length=6):
    """True for "abcdef" or "123456" style runs, which random keys almost never contain."""
    low = value.lower()
    run = 1
    for a, b in zip(low, low[1:]):
        run = run + 1 if ord(b) - ord(a) == 1 else 1
        if run >= length:
            return True
    return False


def _entropy(value):
    counts = {c: value.count(c) for c in set(value)}
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def _jwt_role(token):
    payload = token.split(".")[1]
    try:
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (binascii.Error, ValueError):
        return ""
    return data.get("role", "") if isinstance(data, dict) else ""


def _unique(hits):
    first = {}
    for hit in hits:
        first.setdefault((hit.rule, hit.value), hit)
    return list(first.values())


class _Lines:
    def __init__(self, text):
        self.text = text
        self.starts = None

    def number(self, pos):
        if self.starts is None:
            self.starts = [m.end() for m in re.finditer("\n", self.text)]
        return bisect_right(self.starts, pos) + 1
