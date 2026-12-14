"""Approval decisions. No shell access and no endpoints that accept commands."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

import aiohttp
from oix import Action, AppChannelReply

from review import WEB_URL, restricted_text

log = logging.getLogger("approvals")
ACTIONS = {"allow_once": "allow-once", "deny": "deny"}
END_STATES = {
    "allowed": "Allowed once. Execution has not been verified.",
    "denied": "Denied.",
    "gone": "No longer pending. No decision was sent from this card.",
    "changed": "The request changed. This card has been retired.",
    "stale": "The agent reports that this request is no longer pending.",
    "unknown": "Decision not confirmed. Check the agent before trying again.",
    "blocked": "The agent rejected the decision. No automatic retry.",
}
SECRET_MARKERS = (
    r"(?i)atag_|(?:sk|ghp|xox[baprs])[-_][\w-]{6,}|-----BEGIN|"
    r"bearer\s|api[_ -]?key|token\b|auth(?:orization)?\s*[:=]|password|passwd|"
    r"secret|cookie|\.env\b|\.ssh\b|private[_ -]key|/pair/|\bhttps?://[^/\s]+@|"
    r"(?:^|\s)(?:env|printenv|set)(?:\s|$)"
)
SENSITIVE = re.compile(SECRET_MARKERS + r"|[A-Za-z0-9_+/=-]{48,}")
UNSAFE_TEXT = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u206f]|\x60\x60\x60|<@|@(?:everyone|here)\b"
)
TRUNCATED = re.compile(r"(?:…|\.{3})\s*$|\[truncated\]|\btruncated\b", re.IGNORECASE)


def digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    ).hexdigest()


def identifier(host, data):
    # The same approval ID may be issued on two machines.
    return digest([host, data["approvalId"]])


def fingerprint(data):
    # These two presentation hints may change without changing the underlying call.
    return digest({k: v for k, v in data.items() if k not in ("canAlways", "alwaysLabel")})


def valid(data):
    return isinstance(data, dict) and all(
        isinstance(data.get(k), str) and 0 < len(data[k]) <= 512
        for k in ("approvalId", "sessionId", "category", "tool")
    )


@dataclass(frozen=True)
class Card:
    content: str
    choices: tuple[str, ...]
    review_summary: str | None = None


def restriction(data, preview, text, raw_segments):
    """Pick an explanation without weakening the original denial checks."""
    if data.get("secretInput") or data.get("question"):
        return "input"
    if data.get("commandUnreadable"):
        return "unreadable"
    if data.get("previewTruncated") or TRUNCATED.search(preview):
        return "truncated"
    if not preview.strip():
        return "missing"
    if len(text) > 3500:
        return "too_long"
    if UNSAFE_TEXT.search(text):
        return "format"
    combined = text + "\n" + raw_segments
    if SENSITIVE.search(combined):
        if (
            len(combined) <= 32768
            and any(SENSITIVE.search(link[0]) for link in WEB_URL.finditer(preview))
            and not re.search(SECRET_MARKERS, combined)
            and not SENSITIVE.search(WEB_URL.sub(" ", combined))
        ):
            return "long_url"
        return "sensitive"
    return None


def render(host: str, data: dict) -> Card:
    """Treat all agent output as untrusted data. Never interpret it as Markdown."""
    cat = data["category"]
    ref = digest([host, data["sessionId"]])[:8]
    title = f"**{host} · Approval requested**  \nSession {ref}"
    if cat in ("shell_secret_input", "user_question"):
        kind = "a private input" if cat == "shell_secret_input" else "an answer to a question"
        return Card(
            f"**{host} · Input needed**  \nSession {ref} needs {kind}. "
            "This is not a yes/no approval. Do not post secrets in this channel.",
            (),
        )
    preview = data.get("preview")
    if not isinstance(preview, str):
        preview = ""
    argv = data.get("commandArgv")
    if not preview and isinstance(argv, list) and argv and all(isinstance(x, str) for x in argv):
        preview = "Arguments: " + json.dumps(argv, ensure_ascii=True)
    fields = [
        ("Tool", data["tool"]),
        ("Category", cat),
        ("Folder", data.get("workdir")),
        ("Action", preview),
        ("Reason", data.get("reason")),
        ("Resources", data.get("affectedResources")),
        ("Outbound", data.get("egress")),
    ]
    text = "\n".join(
        f"{label}: " + (v if isinstance(v, str) else json.dumps(v, ensure_ascii=True))
        for label, v in fields
        if v
    )
    raw_segments = json.dumps([data.get("commandArgv"), data.get("commandSegments")])
    blocked = restriction(data, preview, text, raw_segments)
    if blocked:
        content, summary = restricted_text(host, ref, data, preview, blocked, SENSITIVE)
        return Card(content, ("deny",), summary)
    fence = chr(96) * 3
    return Card(
        f"{title}\n\n{fence}text\n{text}\n{fence}\n\nAllow once applies only to this request.",
        ("allow_once", "deny"),
    )


class Atomic:
    """One fixed origin and member token per machine. Never follow a redirect."""

    def __init__(self, session: aiohttp.ClientSession, url: str, token: str):
        self.http, self.url = session, url
        self.headers = {"Authorization": "Bearer " + token}

    async def requests(self, ready=None):
        timeout = aiohttp.ClientTimeout(total=None, sock_connect=6, sock_read=42)
        async with self.http.get(
            self.url + "/api/events",
            allow_redirects=False,
            headers={**self.headers, "Accept": "text/event-stream"},
            timeout=timeout,
        ) as res:
            if res.status != 200 or res.content_type != "text/event-stream":
                raise RuntimeError(f"event stream status {res.status}")
            if ready:
                ready()
            event, lines, size = "", [], 0
            async for raw in res.content:
                line = raw.decode("utf-8").rstrip("\r\n")
                size += len(raw)
                if size > 262144:
                    raise ValueError("event too large")
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:"):
                    lines.append(line[5:].lstrip(" "))
                elif not line:
                    if event == "approval_request":
                        payload = json.loads("\n".join(lines))
                        if valid(payload):
                            yield payload
                    event, lines, size = "", [], 0
            raise ConnectionError("agent stream ended")

    async def current(self, host, wanted):
        # Atomic replays the pending set on a new SSE subscription. Do not
        # approve from a cached card, from a text reply, or after a restart.
        ready = asyncio.Event()
        stream = self.requests(ready=ready.set)
        try:
            async with asyncio.timeout(4):
                async for item in stream:
                    if identifier(host, item) == wanted:
                        return item
        except TimeoutError:
            if not ready.is_set():
                raise ConnectionError("could not validate approval")
            return None
        finally:
            await stream.aclose()

    async def snapshot(self, host):
        # The HTTP server replays pending requests before its first SSE heartbeat.
        # Never infer that a card is stale when the connection could not be made.
        ready, seen = asyncio.Event(), set()
        stream = self.requests(ready=ready.set)
        try:
            async with asyncio.timeout(5):
                async for item in stream:
                    seen.add(identifier(host, item))
        except TimeoutError:
            if not ready.is_set():
                raise ConnectionError("agent did not send headers")
        finally:
            await stream.aclose()
        return seen

    async def resolve(self, approval, decision):
        if decision not in ACTIONS.values():
            raise ValueError("unsupported decision")
        async with self.http.post(
            self.url + "/api/approval/resolve",
            headers=self.headers,
            allow_redirects=False,
            json={"approvalId": approval, "decision": decision},
            timeout=aiohttp.ClientTimeout(total=9),
        ) as res:
            if res.status == 404:
                return "stale"
            if res.status in (400, 401, 403, 409, 422):
                return "blocked"
            if res.status != 200:
                return "unknown"
            answer = await res.json()
            allow = decision == "allow-once"
            if (
                answer.get("resolved") is True
                and answer.get("approvalId") == approval
                and answer.get("approved") is allow
                and not answer.get("grant")
            ):
                return "allowed" if allow else "denied"
            return "unknown"


def private_destination(channels, target):
    return any(c.get("id") == target and c.get("is_private") is True for c in channels)


class Gate:
    def __init__(self, db_path: Path, owner: str, channel: str, agents: dict):
        self.owner, self.channel, self.agents = owner, channel, agents
        self.db = sqlite3.connect(db_path, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS binding (slot INTEGER PRIMARY KEY, instance TEXT, app TEXT);
            CREATE TABLE IF NOT EXISTS cards (
                ref TEXT PRIMARY KEY, host TEXT NOT NULL, fingerprint TEXT NOT NULL,
                nonce TEXT UNIQUE NOT NULL, message TEXT NOT NULL, etag TEXT NOT NULL,
                state TEXT NOT NULL, synced INTEGER DEFAULT 0, created INTEGER);
            UPDATE cards SET state='unknown' WHERE state='sending';
        """)
        # Older cards have no context to recover. Save only a fixed action label
        # and a short session digest for new restricted cards, never the preview.
        if not any(
            col[1] == "review_summary" for col in self.db.execute("PRAGMA table_info(cards)")
        ):
            self.db.execute("ALTER TABLE cards ADD COLUMN review_summary TEXT")
        self.lock = asyncio.Lock()
        self.jobs = set()
        self.online = set()

    def bound(self):
        return self.db.execute("SELECT * FROM binding WHERE slot=1").fetchone()

    def bind(self, instance, app_id):
        self.db.execute("INSERT OR IGNORE INTO binding VALUES (1, ?, ?)", (instance, app_id))
        b = self.bound()
        return b["instance"] == instance and b["app"] == app_id

    def row(self, key):
        return self.db.execute("SELECT * FROM cards WHERE ref=?", (key,)).fetchone()

    async def private(self, client):
        return private_destination(await client.list_channels(), self.channel)

    async def post(self, client, host, data):
        if host not in self.agents or not valid(data):
            return
        ref, fp = identifier(host, data), fingerprint(data)
        async with self.lock:
            old = self.row(ref)
            if old and old["fingerprint"] == fp and old["state"] != "gone":
                return
            if old and old["state"] == "sending":
                return
            if not await self.private(client):
                raise PermissionError("private destination unavailable")
            if old and not old["synced"]:
                self.finish(ref, "changed" if old["fingerprint"] != fp else "gone")
                await self.sync_one(client, self.row(ref))
            card = render(host, data)
            nonce = secrets.token_urlsafe(24)
            actions = [
                Action(
                    action_id=c,
                    label="Allow once" if c == "allow_once" else "Deny",
                    context={"ticket": nonce},
                )
                for c in card.choices
            ]
            msg = await client.create_message(self.channel, content=card.content, actions=actions)
            self.db.execute(
                """INSERT OR REPLACE INTO cards
                (ref, host, fingerprint, nonce, message, etag, state, created, review_summary)
                VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    ref,
                    host,
                    fp,
                    nonce,
                    msg["id"],
                    str(msg["etag"]),
                    "pending" if actions else "notice",
                    int(time.time()),
                    card.review_summary,
                ),
            )
            log.info("%s: posted request %s", host, ref[:8])

    def finish(self, ref, state):
        self.db.execute("UPDATE cards SET state=?, synced=0 WHERE ref=?", (state, ref))

    async def sync_one(self, client, row):
        text = f"**{row['host']} · {END_STATES[row['state']]}**"
        if row["review_summary"]:
            text += f"\n\n{row['review_summary']}"
        try:
            await client.update_message(row["message"], etag=row["etag"], content=text, actions=[])
        except Exception as exc:
            if getattr(exc, "status", None) not in (404, 412):
                raise
        self.db.execute(
            "UPDATE cards SET synced=1 WHERE ref=? AND nonce=? AND state=?",
            (row["ref"], row["nonce"], row["state"]),
        )

    async def reconcile(self, host):
        rows = self.db.execute(
            """SELECT ref, nonce FROM cards WHERE host=?
                    AND state IN ('pending','notice')""",
            (host,),
        ).fetchall()
        if not rows or host not in self.online:
            return
        seen = await self.agents[host].snapshot(host)
        for item in rows:
            if item["ref"] not in seen:
                self.db.execute(
                    """UPDATE cards SET state='gone', synced=0 WHERE nonce=?
                                  AND state IN ('pending','notice')""",
                    (item["nonce"],),
                )

    async def flush(self, client):
        rows = self.db.execute("""SELECT * FROM cards WHERE synced=0
                AND state NOT IN ('pending','notice','sending') LIMIT 25""").fetchall()
        if rows and await self.private(client):
            for row in rows:
                await self.sync_one(client, row)
        self.db.execute(
            "DELETE FROM cards WHERE synced=1 AND created<?", (int(time.time()) - 30 * 86400,)
        )

    async def action(self, event):
        # oix has verified the WebUI execution token, actor and data with authorize.
        reject = AppChannelReply(
            type="error", content="This approval is no longer available to you."
        )
        binding = self.bound()
        if (
            not binding
            or event.type != "channel.action"
            or event.installation_id != binding["instance"]
            or event.app_id != binding["app"]
            or event.actor.get("id") != self.owner
            or event.channel_id != self.channel
            or not event.execution_token
        ):
            return reject
        data = event.data
        choice = data.get("action_id")
        context = data.get("context")
        token = context.get("ticket") if isinstance(context, dict) else None
        if not isinstance(token, str) or not isinstance(choice, str) or choice not in ACTIONS:
            return reject
        row = self.db.execute("SELECT * FROM cards WHERE nonce=?", (token,)).fetchone()
        if (
            not row
            or row["state"] != "pending"
            or row["message"] != data.get("message_id")
            or row["etag"] != str(data.get("etag"))
        ):
            return reject
        if row["host"] not in self.online:
            return AppChannelReply(type="error", content="Agent offline. No decision sent.")
        # No await between checking and claiming. Never retry a POST on an unknown result.
        claimed = self.db.execute(
            "UPDATE cards SET state='sending' WHERE nonce=? AND state='pending'", (token,)
        ).rowcount
        if claimed != 1:
            return reject
        job = asyncio.create_task(self._deliver(event.client, row, choice))
        self.jobs.add(job)
        job.add_done_callback(self.jobs.discard)
        return AppChannelReply(type="ack")

    async def _deliver(self, client, row, choice):
        host, key = row["host"], row["ref"]
        agent = self.agents[host]
        sent = False
        try:
            if not await self.private(client):
                raise PermissionError("destination changed")
            data = await agent.current(host, key)
            if data is None:
                outcome = "gone"
            elif (
                fingerprint(data) != row["fingerprint"] or choice not in render(host, data).choices
            ):
                outcome = "changed"
            elif host not in self.online:
                raise ConnectionError("agent disconnected")
            else:
                sent = True
                outcome = await agent.resolve(data["approvalId"], ACTIONS[choice])
        except Exception as exc:  # noqa: BLE001 - isolate SDK failures without logging sensitive payloads
            log.warning("%s: %s during decision", host, type(exc).__name__)
            if not sent:
                self.db.execute(
                    "UPDATE cards SET state='pending' WHERE ref=? AND state='sending'", (key,)
                )
                try:
                    if await self.private(client):
                        await client.create_message(
                            self.channel,
                            parent_id=row["message"],
                            content=f"**{host}** is unreachable. No decision was sent. Try again when it reconnects.",
                        )
                except Exception as exc:  # noqa: BLE001 - isolate SDK failures without logging sensitive payloads
                    log.warning("%s: retry notice failed (%s)", host, type(exc).__name__)
                return
            outcome = "unknown"
        self.finish(key, outcome)
        log.info("%s: request %s %s", host, key[:8], outcome)
        try:
            await self.sync_one(client, self.row(key))
        except Exception as exc:  # noqa: BLE001 - isolate SDK failures without logging sensitive payloads
            log.warning("%s: will refresh card (%s)", host, type(exc).__name__)

    async def close(self):
        if self.jobs:
            await asyncio.gather(*tuple(self.jobs), return_exceptions=True)
        self.db.close()
