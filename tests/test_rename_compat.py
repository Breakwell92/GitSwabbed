"""Clap Clinic was renamed GitSwabbed in v1.1.0. Repos set up before the
rename keep working on @v1: their list of advisories already reported, and
the values other systems match on. (Their JSON config file no longer is: see
OldConfigFileTest.)"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from helpers import load_git_swabbed
from test_installer import BASH, INSTALLER, RUNNER

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def write(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


class OldConfigFileTest(unittest.TestCase):
    """DEV-213: the config file is YAML now, and the JSON files of earlier
    versions (with either name) are no longer read: there were no installs
    to keep working."""
    def load(self, files):
        cc = load_git_swabbed(self)  # runs in an empty temporary directory
        for path, text in files.items():
            write(path, text)
        os.environ.pop("LOOKBACK_DAYS", None)
        os.environ["CONFIG_FILE"] = cc.CONFIG_DEFAULT
        cc.load_config_file()
        return cc

    def test_old_json_files_are_not_read(self):
        cc = self.load({".github/clap-clinic.json": json.dumps({"lookback-days": 9}),
                        ".github/git-swabbed.json": json.dumps({"lookback-days": 4})})
        self.assertNotIn("LOOKBACK_DAYS", os.environ)
        self.assertEqual(cc.CONFIG_ERRORS, [])

    def test_the_yaml_file_is_read(self):
        self.load({".github/git-swabbed.yml": "scanning:\n  lookback-days: 4\n"})
        self.assertEqual(os.environ.get("LOOKBACK_DAYS"), "4")

    def test_the_defaults_are_the_new_names(self):
        cc = load_git_swabbed(self)
        self.assertEqual(cc.CONFIG_DEFAULT, ".github/git-swabbed.yml")
        self.assertEqual(cc.SEEN_FILE, ".git-swabbed/seen.json")


class MatchedValuesTest(unittest.TestCase):
    """The webhook event keeps its old value until v2; the Jira labels don't."""

    def test_webhook_event(self):
        cc = load_git_swabbed(self, {"WEBHOOK_URL": "https://hooks.example.test/x"})
        sent = []
        with mock.patch.object(cc, "post_json", lambda url, payload, headers=None: sent.append(payload)):
            cc.notify_webhook("t", "b", {"findings": [], "pr_url": None})
        self.assertEqual(sent[0]["event"], "clap_clinic.findings")

    def test_jira_labels(self):
        cc = load_git_swabbed(self, {"JIRA_BASE_URL": "https://jira.example.test",
                                     "JIRA_PROJECT_KEY": "SEC", "JIRA_EMAIL": "a@b.test",
                                     "JIRA_API_TOKEN": "t"})
        sent = []
        with mock.patch.object(cc, "post_json", lambda url, payload, headers=None: sent.append(payload) or {"key": "SEC-1"}):
            cc.notify_jira("t", "b", {"findings": [], "pr_url": None})
        self.assertEqual(sent[0]["fields"]["labels"], ["security", "gitswabbed"])


def action_step(name):
    with open(os.path.join(ROOT, "action.yml")) as f:
        text = f.read()
    steps = re.split(r"\n(?=    - name: )", text)
    found = [s for s in steps if s.startswith(f"    - name: {name}\n")]
    if len(found) != 1:
        raise AssertionError(f"expected one step named {name!r}, found {len(found)}")
    return found[0]


class OldCacheMigrationTest(unittest.TestCase):
    def test_steps_restore_the_older_caches_only_when_there_is_no_list(self):
        new = action_step("Restore list of advisories already reported")
        old = action_step("Restore the list saved under the old name")
        move = action_step("Move the old list to the new name")
        by_name = action_step("Restore the list saved under the repository's name")
        self.assertIn("path: .git-swabbed\n", new)
        self.assertIn("key: ${{ steps.repo.outputs.key }}${{ github.run_id }}\n", new)
        self.assertIn("restore-keys: ${{ steps.repo.outputs.key }}\n", new)
        for step in (by_name, old, move):
            self.assertIn("if: steps.mode.outputs.check == '' && hashFiles('.git-swabbed/**') == ''\n", step)
        # restore only: saving is left to the first step, under the new name
        self.assertRegex(old, r"uses: actions/cache/restore@[0-9a-f]{40} # v")
        self.assertIn("path: .clap-clinic\n", old)
        self.assertIn("restore-keys: clap-clinic-seen-${{ inputs.repository }}-\n", old)
        with open(os.path.join(ROOT, "action.yml")) as f:
            text = f.read()
        self.assertLess(text.index(action_step("Find the repository's ID")), text.index(new))
        self.assertLess(text.index(new), text.index(by_name))
        self.assertLess(text.index(by_name), text.index(old))
        self.assertLess(text.index(old), text.index(move))
        self.assertLess(text.index(move), text.index("    - name: Install osv-scanner"))

    def run_move(self, files):
        tmp = tempfile.mkdtemp(prefix="git-swabbed-move-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        for path, text in files.items():
            write(os.path.join(tmp, path), text)
        script = action_step("Move the old list to the new name").split("run: |\n", 1)[1]
        script = "\n".join(line[8:] for line in script.splitlines())
        subprocess.run([BASH, "-euo", "pipefail", "-c", script], cwd=tmp, check=True,
                       capture_output=True)
        found = {}
        for dirpath, _, names in os.walk(tmp):
            for n in names:
                p = os.path.join(dirpath, n)
                with open(p) as f:
                    found[os.path.relpath(p, tmp)] = f.read()
        return found

    def test_the_old_list_is_moved(self):
        self.assertEqual(self.run_move({".clap-clinic/seen.json": "old", ".clap-clinic/packages.json": "p"}),
                         {".git-swabbed/seen.json": "old", ".git-swabbed/packages.json": "p"})

    def test_a_new_list_is_never_overwritten(self):
        files = {".clap-clinic/seen.json": "old", ".git-swabbed/seen.json": "new"}
        self.assertEqual(self.run_move(files), files)

    def test_nothing_to_move(self):
        self.assertEqual(self.run_move({}), {})


class StateFolderTest(unittest.TestCase):
    def test_state_files_under_either_name_stay_out_of_fix_prs(self):
        cc = load_git_swabbed(self)
        for path in (".git-swabbed/seen.json", ".git-swabbed/packages.json",
                     ".clap-clinic/seen.json"):
            self.assertTrue(cc.is_state_file(path), path)
        for path in ("package-lock.json", ".github/git-swabbed.json", "src/.git-swabbed.py"):
            self.assertFalse(cc.is_state_file(path), path)


# Where the old name may still appear: the compatibility points and notes.
OLD_NAME_ALLOWED = {
    ".gitignore", "README.md", "action.yml", "git_swabbed.py",
    "installer/gh-git-swabbed", "tests/test_rename_compat.py",
    "tests/test_published_names.py",
}


class LeftoverNameTest(unittest.TestCase):
    def test_the_old_name_is_only_where_it_is_kept_on_purpose(self):
        try:
            listed = subprocess.run(["git", "-C", ROOT, "ls-files", "-z"],
                                    capture_output=True, check=True).stdout
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("needs git and a git checkout")
        old = re.compile(r"clap[-_ ]?clinic", re.I)
        for name in (n for n in listed.decode().split("\0") if n):
            try:
                with open(os.path.join(ROOT, name), encoding="utf-8") as f:
                    text = f.read()
            except (UnicodeDecodeError, OSError):
                continue
            with self.subTest(path=name):
                if name not in OLD_NAME_ALLOWED:
                    self.assertIsNone(old.search(text))

    def test_the_code_names_it_only_in_the_kept_values(self):
        with open(os.path.join(ROOT, "git_swabbed.py")) as f:
            lines = [l.strip() for l in f if re.search(r"clap[-_ ]?clinic", l, re.I)]
        allowed = ('"event": "clap_clinic.findings"', 'return path.startswith((".git-swabbed/", ".clap-clinic/"))')
        for line in lines:
            with self.subTest(line=line):
                self.assertTrue(line.startswith(allowed), line)


class InstallerOldWorkflowTest(unittest.TestCase):
    def run_installer(self, preexisting):
        out = tempfile.mkdtemp(prefix="git-swabbed-installer-")
        self.addCleanup(shutil.rmtree, out, ignore_errors=True)
        for path in preexisting:
            write(os.path.join(out, "repo", path), "x")
        return out, subprocess.run([BASH, RUNNER, INSTALLER, out],
                                   input="slack\nnone\nn\nn\nn\nn\n",
                                   capture_output=True, text=True, timeout=60)

    def test_an_old_workflow_stops_the_installer(self):
        out, result = self.run_installer([".github/workflows/clap-clinic.yml"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("under its old name", result.stderr)
        self.assertFalse(os.path.exists(
            os.path.join(out, "repo", ".github", "workflows", "git-swabbed.yml")))

    def test_an_old_config_file_alone_does_not(self):
        out, result = self.run_installer([".github/clap-clinic.json"])
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
