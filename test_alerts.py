"""No real tokens, agent calls or push delivery."""

import json
import secrets
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from alerts import AlertPump, Notifications
from gate import Gate


class TestNotifications(unittest.TestCase):
    def test_optional_config_and_secret(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            channel = str(uuid.uuid4())
            self.assertIsNone(Notifications.load(base, channel))
            token = "tk_" + secrets.token_hex(15)[:29]
            (base / "ntfy.token").write_text(token)
            settings = {"webui_origin": "https://chat.example.org"}
            (base / "ntfy.json").write_text(json.dumps(settings))
            loaded = Notifications.load(base, channel)
            self.assertEqual(loaded.channel_url, f"https://chat.example.org/channels/{channel}")
            self.assertNotIn(token, repr(loaded))
            self.assertEqual(loaded.reminder_seconds, 120)
            for bad in [
                {"webui_origin": "http://localhost"},
                {"webui_origin": "https://chat.example.org/x"},
                {"reminder_seconds": True},
                {"reminder_seconds": -5},
            ]:
                (base / "ntfy.json").write_text(json.dumps(settings | bad))
                with self.assertRaises(ValueError):
                    Notifications.load(base, channel)


class TestAlerts(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.data = {
            "sessionId": "abc",
            "approvalId": "id",
            "category": "shell",
            "tool": "run",
            "preview": "date",
        }
        self.agent = SimpleNamespace(current=AsyncMock(return_value=self.data), resolve=AsyncMock())
        self.client = SimpleNamespace(
            list_channels=AsyncMock(return_value=[{"id": "desk", "is_private": True}]),
            create_message=AsyncMock(return_value={"id": "msg", "etag": "abc"}),
        )
        self.config = SimpleNamespace(reminder_seconds=120, publish=AsyncMock())
        self.path = Path(temp.name) / "state.sqlite"
        self.start()
        await self.gate.post(self.client, "desktop", self.data)

    def start(self):
        self.gate = Gate(self.path, "owner", "desk", {"desktop": self.agent})
        self.gate.online.add("desktop")
        self.pump = AlertPump(self.gate, self.client, None, self.config)

    async def asyncTearDown(self):
        await self.gate.close()
        self.agent.resolve.assert_not_called()

    async def tick(self, seconds):
        with patch("alerts.time.time", return_value=1000 + seconds):
            await self.pump.tick()

    async def test_one_initial_and_one_reminder_across_restart(self):
        await self.tick(0)
        await self.gate.close()
        self.start()
        await self.tick(119)
        self.config.publish.assert_awaited_once_with(None, "desktop", False)
        await self.tick(120)
        await self.tick(3600)
        self.assertEqual(self.config.publish.await_count, 2)
        self.config.publish.assert_awaited_with(None, "desktop", True)

    async def test_no_reminder_for_already_handled_or_inflight_cards(self):
        await self.tick(0)
        for state in ["sending", "allowed", "denied", "unknown", "stale", "notice"]:
            self.gate.db.execute("UPDATE cards SET state=?", (state,))
            await self.tick(121)
        self.assertEqual(self.config.publish.await_count, 1)

    async def test_changed_and_expired_suppress_reminder(self):
        await self.tick(0)
        self.agent.current.return_value = dict(self.data, preview="different")
        await self.tick(120)
        self.agent.current.return_value = None
        await self.tick(150)
        self.assertEqual(self.config.publish.await_count, 1)

    async def test_decision_during_recheck_cancels_alert(self):
        def claim(*_):
            self.gate.db.execute("UPDATE cards SET state='sending'")
            return self.data

        self.agent.current.side_effect = claim
        await self.tick(0)
        self.config.publish.assert_not_called()

    async def test_private_only_and_online_only(self):
        self.gate.online.clear()
        await self.tick(0)
        self.agent.current.assert_not_called()
        self.gate.online.add("desktop")
        self.client.list_channels.return_value = []
        await self.tick(1)
        self.config.publish.assert_not_called()

    async def test_delivery_failure_retries_only_the_notification(self):
        self.config.publish.side_effect = [TimeoutError, None]
        await self.tick(0)
        await self.tick(4)
        self.assertEqual(self.config.publish.await_count, 1)
        await self.tick(5)
        self.assertEqual(self.config.publish.await_count, 2)
        self.assertEqual(self.gate.db.execute("SELECT state FROM cards").fetchone()[0], "pending")

    async def test_optional_reminder(self):
        self.config.reminder_seconds = 0
        await self.tick(0)
        await self.tick(300)
        self.assertEqual(self.config.publish.await_count, 1)
