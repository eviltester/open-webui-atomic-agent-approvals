"""Optional ntfy Web Push. Only a machine label, generic text and a channel link leave here."""

import asyncio
import json
import logging
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from uuid import UUID

import aiohttp

from configure import validate_origins
from gate import fingerprint

log = logging.getLogger("approvals")
PUBLISH_URL = "http://ntfy:8080/"
RETRY_DELAYS = (5, 20, 60)


@dataclass(frozen=True)
class Notifications:
    channel_url: str
    token: str = field(repr=False)
    reminder_seconds: int = 120

    @classmethod
    def load(cls, private, channel):
        config = private / "ntfy.json"
        if not config.exists():
            return None
        settings = json.loads(config.read_text())
        origin = validate_origins({"webui": settings["webui_origin"]})["webui"]
        delay = settings.get("reminder_seconds", 120)
        if not origin.startswith("https://"):
            raise ValueError("Use a private HTTPS origin for the notification link.")
        if type(delay) is not int or not (delay == 0 or 10 <= delay <= 86400):
            raise ValueError("Use zero to disable reminders or a delay of 10 to 86400 seconds.")
        token = (private / "ntfy.token").read_text().strip()
        if not re.fullmatch(r"tk_[a-zA-Z0-9]{29}", token):
            raise ValueError("Invalid ntfy publisher token.")
        return cls(f"{origin}/channels/{UUID(channel)}", token, delay)

    async def publish(self, session, host, reminder):
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", host):
            raise ValueError("Invalid machine label.")
        title = f"{host} still needs approval" if reminder else f"{host} needs approval"
        await self._send(session, title, "Review the pending request in Open WebUI.")

    async def _send(self, session, title, message):
        async with session.post(
            PUBLISH_URL,
            headers={"Authorization": "Bearer " + self.token},
            json={
                "topic": "approvals",
                "title": title,
                "message": message,
                "click": self.channel_url,
            },
            allow_redirects=False,
            timeout=aiohttp.ClientTimeout(total=6),
        ) as response:
            if response.status != 200:
                raise RuntimeError("Notification rejected")


class AlertPump:
    """Persist delivery progress per card. Never wait for push in the decision path."""

    def __init__(self, gate, client, session, settings):
        self.gate, self.client, self.session, self.settings = gate, client, session, settings
        self.db = gate.db
        self.db.execute("""CREATE TABLE IF NOT EXISTS alerts (
            nonce TEXT PRIMARY KEY, phase INTEGER, due INTEGER, attempts INTEGER)""")
        self.db.execute("DELETE FROM alerts WHERE nonce NOT IN (SELECT nonce FROM cards)")

    def save(self, card, phase, due=0, attempts=0):
        self.db.execute(
            "INSERT OR REPLACE INTO alerts VALUES (?,?,?,?)", (card["nonce"], phase, due, attempts)
        )

    async def deliver(self, card):
        host = card["host"]
        if host not in self.gate.online:
            return
        # Fetch an independent snapshot, including just before a delayed reminder.
        current = await self.gate.agents[host].current(host, card["ref"])
        if not current or fingerprint(current) != card["fingerprint"]:
            self.save(card, 2)
            return
        if not await self.gate.private(self.client):
            raise PermissionError("Private channel unavailable")
        fresh = self.gate.row(card["ref"])
        if (
            not fresh
            or fresh["nonce"] != card["nonce"]
            or fresh["state"] != "pending"
            or host not in self.gate.online
        ):
            return
        reminder = card["phase"] == 1
        await self.settings.publish(self.session, host, reminder)
        if not reminder and self.settings.reminder_seconds:
            self.save(card, 1, int(time.time()) + self.settings.reminder_seconds)
        else:
            self.save(card, 2)
        log.info("%s: ntfy accepted %s", host, "reminder" if reminder else "approval alert")

    async def tick(self):
        # 0 = initial alert, 1 = one reminder, 2 = finished. Only pending cards qualify.
        cards = self.db.execute(
            """SELECT c.ref,c.host,c.nonce,c.fingerprint,
            coalesce(a.phase,0) AS phase, coalesce(a.attempts,0) AS attempts
            FROM cards c LEFT JOIN alerts a ON a.nonce=c.nonce
            WHERE c.state='pending' AND coalesce(a.phase,0)<2 AND coalesce(a.due,0)<=?
            ORDER BY c.created""",
            (int(time.time()),),
        ).fetchall()
        for card in cards:
            if card["phase"] == 1 and not self.settings.reminder_seconds:
                self.save(card, 2)
                continue
            try:
                await self.deliver(card)
            except Exception as exc:  # noqa: BLE001 - retry only alerts, never decisions
                n = card["attempts"]
                if n < len(RETRY_DELAYS):
                    self.save(card, card["phase"], int(time.time()) + RETRY_DELAYS[n], n + 1)
                else:
                    self.save(card, 2)
                log.warning(
                    "%s: alert attempt %d failed (%s)", card["host"], n + 1, type(exc).__name__
                )

    async def run(self):
        while True:
            try:
                await self.tick()
            except Exception as exc:  # noqa: BLE001 - preserve the worker and keep secrets out of logs
                log.warning("Alert scan deferred (%s)", type(exc).__name__)
                await asyncio.sleep(10)
            await asyncio.sleep(1)


async def test_delivery():
    private = Path("/run/approvals")
    channel = json.loads((private / "settings.json").read_text())["channel_id"]
    notifications = Notifications.load(private, channel)
    if not notifications:
        raise SystemExit("Configure ntfy first.")
    async with aiohttp.ClientSession(
        trust_env=False, cookie_jar=aiohttp.DummyCookieJar()
    ) as session:
        await notifications._send(
            session,
            "Open WebUI notification test",
            "Test only. Tap to open your approvals channel.",
        )
    print("ntfy accepted the test. Check delivery on your subscribed devices.")


if __name__ == "__main__":
    if sys.argv[1:] != ["--test"]:
        raise SystemExit("Use python -m alerts --test to send one test notification.")
    try:
        asyncio.run(test_delivery())
    except (OSError, ValueError, RuntimeError, aiohttp.ClientError) as exc:
        raise SystemExit(f"Test delivery failed ({type(exc).__name__}).") from None
