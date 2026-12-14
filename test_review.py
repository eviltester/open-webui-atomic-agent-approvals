"""Restricted previews are clues, never authority to run a command."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from gate import Gate, render

ARTICLE = (
    "https://www.example.org/articles/a-practical-introduction-to-writing-a-long-article-title"
)
SHELL = {
    "tool": "os.shell.run",
    "category": "shell_dangerous",
    "sessionId": "internal-session",
    "approvalId": "internal-id",
    "reason": "internal reason",
    "workdir": "/private/workspace",
}


class TestRestrictedCards(unittest.TestCase):
    def test_shell_script_with_long_article_url(self):
        script = f"for u in {ARTICLE} https://example.com/watch?v=hidden-query {ARTICLE}; do curl -o /tmp/private.txt $u; done"
        card = render(
            "desktop",
            dict(SHELL, preview=f"bash -c '{script}'", commandSegments=[["bash", "-c", script]]),
        )
        self.assertEqual(card.choices, ("deny",))
        for clue in [
            "desktop",
            "Bash",
            "high risk",
            "curl",
            "under /tmp",
            "example.org",
            "example.com",
            "Why only Deny?",
            "long value in a web address",
            "this one request",
            "Atomic Agent",
        ]:
            self.assertIn(clue, card.content)
        self.assertEqual(1, card.content.count("example.org"))
        for detail in [
            "internal",
            "bash -c",
            "/articles",
            "private.txt",
            "hidden-query",
            "?v=",
            "https://",
            "$u",
            "workspace",
        ]:
            self.assertNotIn(detail, card.content)
        self.assertIn("Bash", card.review_summary)
        self.assertNotIn("example.org", card.review_summary)

    def test_quoted_web_download_in_bash(self):
        for quote in ("'", '"'):
            request = dict(SHELL, preview=f"bash -c {quote}curl -o /tmp/result {ARTICLE}{quote}")
            card = render("desktop", request)
            self.assertEqual(card.choices, ("deny",))
            self.assertIn("curl", card.content)
            self.assertIn("under /tmp", card.content)
            self.assertNotIn("result", card.content)

    def test_nested_web_download_in_bash(self):
        script = f'for link in {ARTICLE}; do status=$(curl -s -o /tmp/hidden-file -L "$link"); done'
        card = render("desktop", dict(SHELL, preview=f"bash -c '{script}'"))
        self.assertEqual(card.choices, ("deny",))
        for clue in ("curl", "under /tmp", "example.org", "Bash", "high risk"):
            self.assertIn(clue, card.content)
        for part in ("hidden-file", "$link", "/articles", "status="):
            self.assertNotIn(part, card.content)

    def test_no_urls_when_other_private_values_present(self):
        for fields in [
            {"commandSegments": [["echo", "password=hidden"]]},
            {"reason": "API key needed"},
            {"workdir": "/home/user/.ssh"},
            {"reason": "a" * 60},
            {"commandArgv": ["echo", "token"]},
        ]:
            request = SHELL | {"preview": f"curl {ARTICLE}"} | fields
            card = render("desktop", request)
            self.assertEqual(card.choices, ("deny",))
            self.assertNotIn("example.org", card.content)
            self.assertNotIn("password", card.content)
            self.assertNotIn("/home", card.content)

    def test_hide_private_hosts_and_query_strings(self):
        data = dict(
            SHELL,
            preview=f"bash -c 'curl {ARTICLE} https://internal.corp/path https://local.example.net/a https://192.0.2.1/a https://example.com?note=private-value'",
        )
        card = render("desktop", data)
        self.assertIn("example.org", card.content)
        for value in ["internal.corp", "local.example.net", "192.0.2.1", "private-value", "?note"]:
            self.assertNotIn(value, card.content)
        card = render(
            "desktop", dict(data, preview=f"curl https://alice:example@host.org/a {ARTICLE}")
        )
        self.assertNotIn("host.org", card.content)
        self.assertNotIn("alice", card.content)
        self.assertNotIn("example.org", card.content)

    def test_distinct_reasons_and_no_untrusted_text(self):
        for fields, expected in [
            ({}, "no usable preview"),
            ({"preview": "part..."}, "only part"),
            ({"preview": "check", "previewTruncated": True}, "only part"),
            ({"preview": "check", "commandUnreadable": True}, "inspect the complete script"),
            ({"preview": "x" * 3600}, "display limit"),
            ({"preview": "hidden <@all>"}, "hidden characters"),
            ({"preview": "echo password=hidden"}, "private data"),
            ({"preview": "check", "secretInput": True}, "direct review"),
        ]:
            with self.subTest(expected=expected):
                card = render("desktop", SHELL | fields)
                self.assertEqual(card.choices, ("deny",))
                self.assertIn(expected, card.content)
                self.assertIn("high risk", card.content)
                self.assertNotIn("<@all>", card.content)
                self.assertNotIn("internal reason", card.content)

    def test_do_not_echo_unknown_tool_or_category(self):
        request = dict(SHELL, tool="@everyone", category="private category", preview="password")
        card = render("desktop", request)
        for output in [card.content, card.review_summary]:
            self.assertNotIn("@everyone", output)
            self.assertNotIn("private category", output)

    def test_clear_upload_and_file_categories(self):
        for category, action in [
            ("http_write", "Send data"),
            ("fs_trash", "trash"),
            ("fs_write_workspace", "Change files"),
        ]:
            card = render(
                "desktop", dict(SHELL, tool="os.tool", category=category, preview="secret")
            )
            self.assertIn(action, card.content)
            self.assertEqual(card.choices, ("deny",))

    def test_migrates_previous_database_without_changing_old_cards(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.sqlite"
            db = sqlite3.connect(path)
            db.executescript("""
                CREATE TABLE cards (ref TEXT PRIMARY KEY, host TEXT NOT NULL, fingerprint TEXT NOT NULL,
                  nonce TEXT UNIQUE NOT NULL, message TEXT NOT NULL, etag TEXT NOT NULL, state TEXT NOT NULL,
                  synced INTEGER DEFAULT 0, created INTEGER);
                INSERT INTO cards VALUES ('a','desktop','f','n','m','t','denied',1,1);
            """)
            db.close()
            for _ in range(2):
                gate = Gate(path, "owner", "channel", {})
                try:
                    self.assertEqual(gate.row("a")["state"], "denied")
                    self.assertIsNone(gate.row("a")["review_summary"])
                finally:
                    gate.db.close()
