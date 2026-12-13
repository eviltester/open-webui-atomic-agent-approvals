"""Offline checks for the approval policy. No external services."""

import asyncio
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock

from bridge import make_server
from gate import Gate, fingerprint, identifier, render


class TestGate(IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "test.sqlite"
        self.client = SimpleNamespace(
            list_channels=AsyncMock(return_value=[{"id": "desk", "is_private": True}]),
            create_message=AsyncMock(return_value={"id": "m1", "etag": "78"}),
            update_message=AsyncMock(return_value={}),
        )
        self.action = {
            "sessionId": "s1",
            "approvalId": "pending-id",
            "tool": "os_shell_run",
            "category": "shell",
            "reason": "Check",
            "preview": "docker ps",
            "commandArgv": ["docker", "ps"],
        }
        self.agent = SimpleNamespace(
            current=AsyncMock(return_value=self.action), resolve=AsyncMock(return_value="allowed")
        )
        self.gate = self.restart()
        await self.gate.post(self.client, "desktop", self.action)
        self.ref = identifier("desktop", self.action)
        self.ticket = self.gate.row(self.ref)["nonce"]

    def restart(self):
        gate = Gate(self.path, "owner", "desk", {"desktop": self.agent})
        self.assertTrue(gate.bind("original", "app"))
        gate.online.add("desktop")
        return gate

    def event(self, **kw):
        data = {
            "action_id": "allow_once",
            "context": {"ticket": self.ticket},
            "message_id": "m1",
            "etag": "78",
        }
        data.update(kw.pop("data", {}))
        params = {
            "type": "channel.action",
            "actor": {"id": "owner"},
            "installation_id": "original",
            "app_id": "app",
            "channel_id": "desk",
            "data": data,
            "client": self.client,
            "execution_token": "verified",
        }
        params.update(kw)
        return SimpleNamespace(**params)

    async def drain(self):
        if self.gate.jobs:
            await asyncio.gather(*tuple(self.gate.jobs))

    async def asyncTearDown(self):
        await self.gate.close()
        self.temp.cleanup()

    async def test_wrong_user_channel_message_app_or_action(self):
        for wrong in (
            {"actor": {"id": "other", "is_admin": True}},
            {"channel_id": "other"},
            {"installation_id": "other"},
            {"app_id": "other"},
            {"execution_token": None},
            {"data": {"etag": "79"}},
            {"data": {"message_id": "m2"}},
            {"type": "channel.mention"},
            {"data": {"action_id": "always"}},
            {"data": {"context": {"ticket": "bad"}}},
        ):
            with self.subTest(fields=list(wrong)):
                self.assertEqual((await self.gate.action(self.event(**wrong))).type, "error")
        self.agent.resolve.assert_not_called()

    async def test_no_public_post_or_approval(self):
        self.client.list_channels.return_value = [{"id": "desk", "is_private": False}]
        with self.assertRaises(PermissionError):
            await self.gate.post(self.client, "desktop", dict(self.action, approvalId="new"))
        await self.gate.action(self.event())
        await self.drain()
        self.agent.resolve.assert_not_called()
        self.assertEqual(self.client.create_message.await_count, 1)

    async def test_first_click_wins(self):
        results = await asyncio.gather(
            self.gate.action(self.event()), self.gate.action(self.event(data={"action_id": "deny"}))
        )
        await self.drain()
        self.assertEqual(sorted(r.type for r in results), ["ack", "error"])
        self.agent.resolve.assert_awaited_once_with("pending-id", "allow-once")
        self.assertEqual(self.gate.row(self.ref)["state"], "allowed")

    async def test_changed_or_expired(self):
        self.agent.current.return_value = dict(self.action, preview="uname -a")
        await self.gate.action(self.event())
        await self.drain()
        self.agent.resolve.assert_not_called()
        self.assertEqual(self.gate.row(self.ref)["state"], "changed")

    async def test_offline_is_not_approval(self):
        self.gate.online.clear()
        self.assertEqual((await self.gate.action(self.event())).type, "error")
        self.agent.resolve.assert_not_called()

    async def test_no_retry_uncertain_post(self):
        self.agent.resolve.side_effect = TimeoutError
        await self.gate.action(self.event())
        await self.drain()
        self.assertEqual(self.gate.row(self.ref)["state"], "unknown")
        self.assertEqual((await self.gate.action(self.event())).type, "error")
        self.agent.resolve.assert_awaited_once()

    async def test_restart_during_delivery(self):
        self.gate.finish(self.ref, "sending")
        await self.gate.close()
        self.gate = self.restart()
        self.assertFalse(self.gate.bind("other", "app"))
        self.assertEqual(self.gate.row(self.ref)["state"], "unknown")
        self.assertEqual((await self.gate.action(self.event())).type, "error")
        self.agent.resolve.assert_not_called()

    async def test_replay_deduplicates(self):
        await self.gate.post(self.client, "desktop", dict(self.action, canAlways=True))
        self.assertEqual(self.client.create_message.await_count, 1)
        self.assertNotEqual(identifier("desktop", self.action), identifier("laptop", self.action))
        self.assertNotEqual(fingerprint(self.action), fingerprint(dict(self.action, sessionId="x")))

    async def test_hidden_cannot_be_approved_under_forged_click(self):
        item = dict(self.action, preview="cat .env", approvalId="new-id")
        await self.gate.post(self.client, "desktop", item)
        self.agent.current.return_value = item
        self.ticket = self.gate.row(identifier("desktop", item))["nonce"]
        await self.gate.action(self.event())
        await self.drain()
        self.agent.resolve.assert_not_called()

    async def test_secret_and_question_categories(self):
        for cat in ["shell_secret_input", "user_question"]:
            card = render("desktop", dict(self.action, category=cat, preview="private-value"))
            self.assertFalse(card.choices)
            self.assertNotIn("private-value", card.content)

    async def test_sensitive_and_incomplete_previews(self):
        for preview in [
            "cat ~/.ssh/id_rsa",
            "env",
            "echo atag_FAKE",
            "a" * 4000,
            "cmd <@U:user>",
            "echo password=foo",
            "echo " + chr(96) * 3,
            "docker ps ...",
            "foo\u202ebar",
        ]:
            card = render("desktop", dict(self.action, preview=preview))
            self.assertEqual(card.choices, ("deny",))
            self.assertNotIn(preview, card.content)
        self.assertFalse(
            "allow_once" in render("desktop", dict(self.action, commandUnreadable=True)).choices
        )

    async def test_distinct_tokens_required(self):
        with self.assertRaises(ValueError):
            make_server(
                "owner",
                "desk",
                "key",
                "unused",
                self.path,
                {"desktop": "abc", "laptop": "abc"},
                origins={"desktop": "https://one.example.org", "laptop": "https://two.example.org"},
            )

    async def test_clear_expired_only_after_successful_snapshot(self):
        self.agent.snapshot = AsyncMock(side_effect=ConnectionError)
        with self.assertRaises(ConnectionError):
            await self.gate.reconcile("desktop")
        self.assertEqual(self.gate.row(self.ref)["state"], "pending")
        self.agent.snapshot = AsyncMock(return_value={self.ref})
        await self.gate.reconcile("desktop")
        self.assertEqual(self.gate.row(self.ref)["state"], "pending")
        self.agent.snapshot = AsyncMock(return_value=set())
        await self.gate.reconcile("desktop")
        await self.gate.flush(self.client)
        self.assertEqual(self.gate.row(self.ref)["state"], "gone")
        self.assertEqual((await self.gate.action(self.event())).type, "error")
        self.agent.resolve.assert_not_called()

    async def test_denial_after_failed_recheck(self):
        self.agent.current.side_effect = ConnectionError()
        await self.gate.action(self.event())
        await self.drain()
        self.assertEqual(self.gate.row(self.ref)["state"], "pending")
        self.agent.resolve.assert_not_called()
        self.agent.current.side_effect = None
        self.agent.resolve.return_value = "denied"
        await self.gate.action(self.event(data={"action_id": "deny"}))
        await self.drain()
        self.agent.resolve.assert_awaited_once_with("pending-id", "deny")
