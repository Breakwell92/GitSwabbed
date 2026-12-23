"""Offline tests for jira-sprint: which sprint a new issue goes to, and that
a sprint problem never loses the issue. Nothing is contacted."""
import contextlib
import io
import json
import os
import sys
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import setup_check
from helpers import GitSwabbedTestCase

SPRINT = {"id": 1007, "name": "Sprint 75", "state": "active"}
BOARD = "board?projectKeyOrId=SEC"
AGILE = "https://jira.example.test/rest/agile/1.0/"


def boards(*pairs):
    return {"values": [{"id": i, "type": t} for i, t in pairs]}


class JiraSprintTest(GitSwabbedTestCase):
    env = {"JIRA_BASE_URL": "https://jira.example.test/", "JIRA_PROJECT_KEY": "SEC",
           "JIRA_EMAIL": "a@b.test", "JIRA_API_TOKEN": "t"}

    def notify(self, setting, replies, post_error=None):
        """Runs notify_jira; replies maps an agile path to a reply or an HTTP
        status. Returns (ticket, posts, GET paths, output)."""
        posts, gets = [], []

        def post(url, payload, headers=None):
            posts.append((url, payload))
            if "/sprint/" in url:
                if post_error:
                    raise RuntimeError(post_error)
                return ""
            return {"key": "SEC-1"}

        def urlopen(req, timeout=None):
            path = req.full_url.removeprefix(AGILE)
            gets.append(path)
            self.assertTrue(req.get_header("Authorization").startswith("Basic "))
            reply = replies[path]
            if isinstance(reply, int):
                raise urllib.error.HTTPError(req.full_url, reply, "no", {}, io.BytesIO(b"no\n::error::x"))
            return contextlib.closing(io.BytesIO(json.dumps(reply).encode()))

        out = io.StringIO()
        with mock.patch.dict(os.environ, {"JIRA_SPRINT": setting}), \
                mock.patch.object(self.cc, "post_json", post), \
                mock.patch.object(self.cc.urllib.request, "urlopen", urlopen), \
                contextlib.redirect_stdout(out):
            ticket = self.cc.notify_jira("t", "b", {"findings": [], "pr_url": None})
        return ticket, posts, gets, out.getvalue()

    def assert_kept_in_backlog(self, result, words):
        ticket, posts, _, out = result
        self.assertEqual(ticket["key"], "SEC-1")
        self.assertIn("::warning::Could not add SEC-1 to the active sprint: ", out)
        self.assertIn(words, out)
        self.assertNotIn("\n::error::", out)

    def test_unset_leaves_the_backlog_alone(self):
        ticket, posts, gets, out = self.notify("", {})
        self.assertEqual((ticket["key"], len(posts), gets), ("SEC-1", 1, []))
        self.assertNotIn("::warning::", out)

    def test_active_finds_the_projects_sprint(self):
        _, posts, gets, out = self.notify("active", {
            BOARD: boards((7, "kanban"), (8, "simple"), (9, "simple")),
            "board/8/sprint?state=active": {"values": [SPRINT]},
            "board/9/sprint?state=active": 400})  # sprints turned off
        self.assertEqual(posts[1], (AGILE + "sprint/1007/issue", {"issues": ["SEC-1"]}))
        self.assertNotIn("board/7/sprint?state=active", gets)
        self.assertIn("added SEC-1 to Sprint 75", out)

    def test_one_sprint_on_two_boards_is_one_sprint(self):
        _, posts, _, _ = self.notify("active", {
            BOARD: boards((8, "scrum"), (9, "scrum")),
            "board/8/sprint?state=active": {"values": [SPRINT]},
            "board/9/sprint?state=active": {"values": [SPRINT]}})
        self.assertEqual(len(posts), 2)

    def test_a_board_id_skips_the_board_lookup(self):
        _, posts, gets, _ = self.notify("8", {"board/8/sprint?state=active": {"values": [SPRINT]}})
        self.assertEqual((gets, len(posts)), (["board/8/sprint?state=active"], 2))

    def test_problems_warn_and_keep_the_ticket(self):
        one = {BOARD: boards((8, "scrum"))}
        path = "board/8/sprint?state=active"
        for setting, replies, words in (
            ("active", {**one, path: {"values": []}}, "project SEC has no active sprint"),
            ("active", {**one, path: {"values": [SPRINT, {"id": 2, "name": "Other"}]}},
             "several active sprints (Sprint 75, Other); set jira-sprint to a board ID"),
            ("active", {BOARD: 403}, "HTTP 403"),
            ("8", {path: 400}, "HTTP 400"),
            ("next", {}, "jira-sprint must be active or a board ID, not 'next'"),
        ):
            with self.subTest(words=words):
                result = self.notify(setting, replies)
                self.assert_kept_in_backlog(result, words)
                self.assertEqual(len(result[1]), 1)

    def test_a_refused_move_warns_and_keeps_the_ticket(self):
        self.assert_kept_in_backlog(self.notify(
            "8", {"board/8/sprint?state=active": {"values": [SPRINT]}}, post_error="HTTP 403: no"), "HTTP 403")

    def test_live_setup_check(self):
        for sprints, status, words in (([SPRINT], setup_check.PASS, "its issues go to Sprint 75"),
                                       ([], setup_check.FAIL, "has no active sprint")):
            def get(url, headers=None):
                return 200, json.dumps({"values": sprints} if "/sprint?" in url else boards((8, "simple")))
            with self.subTest(words=words), mock.patch.dict(os.environ, {"JIRA_SPRINT": "active"}), \
                    mock.patch.object(setup_check, "http_get", get):
                result = setup_check.live_jira(self.cc)
                self.assertEqual(result[0], status)
                self.assertIn(words, result[1])


if __name__ == "__main__":
    unittest.main()
