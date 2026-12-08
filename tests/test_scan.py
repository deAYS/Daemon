import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest

from breach.cli import install_hook, main
from breach.daemons import Identity
from breach.scan import run_scan

GITHUB = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def sh(cwd, *args):
    subprocess.run(["git", "-c", "user.name=Alice", "-c", "user.email=alice@mail.test",
                    "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args],
                   cwd=cwd, env=GIT_ENV, check=True, capture_output=True)


def write(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def run_cli(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = main(list(args))
    return code, out.getvalue()


class RepoTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = self.tmp.name
        sh(self.root, "init")
        write(self.root, "config.py", f"TOKEN = '{GITHUB}'\n")
        sh(self.root, "add", "-A")
        sh(self.root, "commit", "-m", "add config")
        os.remove(os.path.join(self.root, "config.py"))
        write(self.root, "README.md", "hello\n")
        sh(self.root, "add", "-A")
        sh(self.root, "commit", "-m", "remove config")

    def tearDown(self):
        self.tmp.cleanup()

    def test_secret_in_old_commit(self):
        result = run_scan(self.root, identity=Identity())
        token = [f for f in result.findings if f.rule == "github-token"][0]
        self.assertFalse(token.current)
        self.assertEqual(token.locations[0].path, "config.py")
        self.assertEqual(len(token.locations[0].commit), 7)
        self.assertEqual(result.commits, 2)

    def test_commit_email_is_low(self):
        result = run_scan(self.root, identity=Identity())
        email = [f for f in result.findings if f.rule == "commit-email"][0]
        self.assertEqual((email.severity, email.value), ("low", "alice@mail.test"))

    def test_no_history_misses_old_secret(self):
        result = run_scan(self.root, history=False, identity=Identity())
        self.assertEqual([f for f in result.findings if f.daemon == "ICEPICK"], [])

    def test_cli_blocks_and_hides_secret(self):
        code, out = run_cli(self.root, "--json")
        self.assertEqual(code, 1)
        self.assertNotIn(GITHUB, out)
        self.assertEqual(json.loads(out)["verdict"], "DO NOT PUBLISH")

    def test_text_report(self):
        code, out = run_cli(self.root)
        self.assertEqual(code, 1)
        self.assertIn("VERDICT: DO NOT PUBLISH", out)
        self.assertIn("old version only, added in", out)
        self.assertNotIn(GITHUB, out)

    def test_ignore_by_id(self):
        result = run_scan(self.root, identity=Identity())
        token = [f for f in result.findings if f.rule == "github-token"][0]
        write(self.root, ".breachignore", f"# reviewed\n{token.id}\n")
        code, out = run_cli(self.root, "--json")
        self.assertEqual(code, 0)
        self.assertNotIn("github-token", out)

    def test_ignore_by_path(self):
        write(self.root, ".breachignore", "config.py\n")
        code, _ = run_cli(self.root, "--json")
        self.assertEqual(code, 0)

    def test_hook_install(self):
        path = install_hook(self.root)
        with open(path, encoding="utf-8") as fh:
            self.assertIn("-m breach --quiet", fh.read())
        install_hook(self.root)  # our own hook can be replaced without --force


class FolderTests(unittest.TestCase):
    def test_plain_folder(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "sub/.env", "A=1\n")
            write(root, "node_modules/x/.env", "A=1\n")
            result = run_scan(root, identity=Identity())
            self.assertFalse(result.in_git)
            self.assertEqual([loc.path for f in result.findings for loc in f.locations], ["sub/.env"])

    def test_clean_folder_exit_code(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.txt", "nothing here\n")
            code, out = run_cli(root)
            self.assertEqual(code, 0)
            self.assertIn("CLEAN", out)

    def test_missing_folder(self):
        code, _ = run_cli(os.path.join(tempfile.gettempdir(), "breach-does-not-exist"))
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
