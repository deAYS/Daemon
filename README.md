# Daemon

`breach` checks a git repo before you make it public. It reads every file you have now, every older version of every file in your history, and every commit, and tells you what a stranger could pull out of it: keys, tokens, your username, your email, the GPS position inside a photo, a `.env` you deleted three months ago.

Making a private repo public publishes its whole history, not just the files you see today. Most people check the files. Almost nobody checks the history, and a file deleted in a later commit is still one `git checkout` away.

The names come from the daemons in Cyberpunk 2077's Breach Protocol. Each daemon is one kind of check.

| Daemon | Looks for |
| --- | --- |
| ICEPICK | API keys and tokens (AWS, GitHub, GitLab, Slack, Stripe, Google, `sk-` keys, Discord bot tokens and webhooks, Telegram, npm, PyPI, SendGrid, Supabase), private keys, Roblox login cookies, passwords inside URLs, hardcoded passwords |
| DATAMINE | You: your computer username, computer name and git email written into files, home folder paths like `C:\Users\<you>` or `/home/<you>`, real emails in commit metadata |
| OPTICS | GPS position and camera serial number inside JPEG and PNG photos |
| MASS VULNERABILITY | Files that should never be public: `.env`, SSH keys, `.pem`, `.pfx`, keystores, password databases, shell history, Terraform state, browser `.har` captures, `.netrc`, SQLite databases |
| PING | Private network addresses (`192.168.x.x`, `10.x.x.x`) |

## Install

Needs Python 3.10 or newer and git. No other dependencies.

```
pipx install git+https://github.com/deAYS/Daemon
```

or `pip install git+https://github.com/deAYS/Daemon`, or clone the repo and run `python -m breach` from inside it.

## Use

```
breach                 # scan the repo you are in
breach path/to/repo    # scan another one
```

```
BREACH PROTOCOL // my-bot
scanned 41 files, 236 older file versions, 58 commits

  ICEPICK              1
  DATAMINE             2
  OPTICS               1
  MASS VULNERABILITY   1
  PING                 0

VERDICT: DO NOT PUBLISH  1 critical, 2 high, 1 medium, 1 low

[CRITICAL] ICEPICK  Discord bot token   id 5c1e09a2
  value  MTA5...(72 chars)
  where  bot/config.js:4  (old version only, added in 9f3b2c1)
  fix    Revoke or rotate it at the provider now. Deleting the line does not undo a leak.

[HIGH] OPTICS  Photo with GPS location   id 0d7f4b18
  value  near 41.01, 28.97
  where  assets/banner.jpg
  fix    Strip the metadata (exiftool -all= <file>) or export the image again without it.
...
```

Found secrets are never printed in full unless you pass `--show-secrets`. That matters if you run it in CI, because CI logs of public repos are public.

| Option | Does |
| --- | --- |
| `--json` | print JSON instead of the report |
| `--fail-on LEVEL` | exit with 1 if anything this severe or worse is found: `critical`, `high` (default), `medium`, `low`, or `never` |
| `--no-history` | only check the files on disk |
| `--quiet` | print one line unless something blocks |
| `--show-secrets` | print found values in full |
| `--list` | list the daemons and everything they look for |
| `--install-hook` | run `breach --quiet` before every `git push` in this repo |

Exit codes: `0` nothing blocking, `1` something at or above `--fail-on`, `2` the scan could not run.

## What to do with a finding

**A key or token:** rotate it at the provider first. If it was ever pushed anywhere, deleting it from the repo does not help. Bots scan public GitHub for keys within minutes.

**Anything that lives in old commits:** removing the file today leaves it in history. If the repo was never public, the simplest fix is a fresh history. `breach` prints the exact commands for your branch. If the repo was already public or shared, rewrite history with [git filter-repo](https://github.com/newren/git-filter-repo) and force-push. Back up the folder before either.

**Your email in commit metadata:** set your GitHub noreply address (GitHub > Settings > Emails) with `git config --global user.email`. Old commits keep the old email until history is rewritten.

## False positives

Every finding has a short id. To hide it, put the id on its own line in a `.breachignore` file at the root of the repo. Lines that are not ids are path patterns:

```
# reviewed, it is a test fixture
5c1e09a2
tests/
*.snap
```

Some things are ignored on purpose: provider example keys (`AKIA...EXAMPLE`), values like `changeme` or `${TOKEN}`, keys with `abcdef` or `123456` runs, Supabase `anon` keys (they are meant to be public), and lockfiles. Guessed secrets (password-like strings, passwords in URLs) inside test files count as low.

## Limits

This is a second pair of eyes, not a guarantee. It does not read:

- secrets that are base64 encoded, encrypted, or split across lines
- files inside archives (`.zip`, `.tar`)
- files over 10 MB (they are still checked by name)
- local-only refs like stashes; it reads branches, tags and remote branches, which is what a push can publish
- HEIC photos, Office documents and PDFs

A shallow clone has no old history. Run `git fetch --unshallow` first; `breach` warns you if it sees one.

## Development

```
python -m unittest discover -s tests
python -m breach .
```

The tests build their fake tokens from pieces at runtime, so this repo never holds a string that looks like a real key.

## License

MIT
