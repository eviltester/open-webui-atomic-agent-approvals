"""Check the configuration boundary using disposable credentials only."""

import json
import os
import secrets
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from configure import parse_agents, save, validate_origins


class TestAgents(unittest.TestCase):
    def test_local_and_remote_agents(self):
        origins = parse_agents(
            [
                "desktop=http://host.docker.internal:8787/",
                "laptop-2=https://laptop.example.org:9443",
            ]
        )
        self.assertEqual(
            origins,
            {
                "desktop": "http://host.docker.internal:8787",
                "laptop-2": "https://laptop.example.org:9443",
            },
        )

    def test_names_must_be_safe_filenames_and_labels(self):
        for name in ("", "../x", "a/b", "a\\b", "@here", "x\ny", "a" * 33, "Desk"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_origins({name: "https://node.example.org"})

    def test_reject_ambiguous_or_insecure_addresses(self):
        for address in (
            "http://node.example.org",
            "http://host.docker.internal.example.org",
            "https://user:pass@node.example.org",
            "https://node.example.org/api",
            "https://node.example.org?q=x",
            "https://node.example.org/#fragment",
            "ftp://node.example.org",
            "https://",
            "http://localhost:0",
            "https://node.example.org\n",
        ):
            with self.subTest(address=address), self.assertRaises(ValueError):
                validate_origins({"node": address})

    def test_distinct_agents_and_origins_required(self):
        for entries in (
            [],
            ["missing-origin"],
            ["a=https://one.example.org", "a=https://two.example.org"],
            ["a=https://one.example.org", "b=https://one.example.org/"],
        ):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                parse_agents(entries)


@unittest.skipUnless(os.name == "posix", "Linux setup")
class TestSetup(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.owner, self.channel = str(uuid.uuid4()), str(uuid.uuid4())
        self.origins = {"desktop": "https://desktop.example.org"}
        self.tokens = {"desktop": "atag_" + secrets.token_urlsafe(32)}

    def prepare(self, network="webui_default"):
        with patch("os.geteuid", return_value=1000):
            save(self.root, self.owner, self.channel, self.tokens, self.origins, network)

    def test_fresh_install_is_private_and_cannot_be_overwritten(self):
        self.prepare()
        private = self.root / "private"
        self.assertEqual(private.stat().st_mode & 0o077, 0)
        settings = (private / "settings.json").read_text()
        self.assertEqual(json.loads(settings)["agents"], self.origins)
        self.assertNotIn(self.tokens["desktop"], settings)
        env = (self.root / ".env").read_text()
        self.assertIn("WEBUI_NETWORK=webui_default\n", env)
        self.assertNotIn(self.tokens["desktop"], env)
        key = (private / "app.key").read_bytes()
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(key, (private / "app.key").read_bytes())

    def test_invalid_network_or_mismatched_tokens_leave_no_files(self):
        with self.assertRaises(ValueError):
            self.prepare("network\nAPP_UID=0")
        self.tokens.clear()
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(list(self.root.iterdir()))
