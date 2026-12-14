"""Test the real app protocol in a disposable WebUI with simulated Atomic endpoints."""

import asyncio
import json
import secrets
import tempfile
from pathlib import Path

import aiohttp
from aiohttp import web

import alerts
from bridge import SCOPES, configured
from configure import save

WEB = "http://webui:8080"
URL = "http://connector:8000/events"


async def start(app, port, host="127.0.0.1"):
    runner = web.AppRunner(app, access_log=None, shutdown_timeout=1)
    await runner.setup()
    await web.TCPSite(runner, host, port).start()
    return runner


class FakeAgent:
    """Only fake data. No commands, files, real credentials or model calls."""

    def __init__(self, name, token):
        self.token = token
        self.calls = []
        self.listeners = set()
        self.pending = {}
        self.host = name
        self.app = web.Application()
        self.app.router.add_get("/api/events", self.sse)
        self.app.router.add_post("/api/approval/resolve", self.resolve)

    def check(self, request):
        if request.headers.get("Authorization") != "Bearer " + self.token:
            raise web.HTTPUnauthorized()

    def publish(self, rid, cmd):
        obj = {
            "approvalId": rid,
            "sessionId": "test-" + self.host,
            "tool": "os_shell_run",
            "category": "shell",
            "reason": "Read CPU or system status",
            "preview": cmd,
            "commandArgv": cmd.split(),
            "workdir": "/tmp",
            "canAlways": True,
        }
        self.pending[rid] = obj
        for q in self.listeners:
            q.put_nowait(obj)

    async def sse(self, req):
        self.check(req)
        stream = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
        await stream.prepare(req)
        q = asyncio.Queue()
        self.listeners.add(q)
        for p in self.pending.values():
            q.put_nowait(p)
        try:
            while True:
                try:
                    raw = await asyncio.wait_for(q.get(), 0.3)
                    frame = "event: approval_request\ndata: " + json.dumps(raw) + "\n\n"
                except TimeoutError:
                    frame = ": keepalive\n\n"
                await stream.write(frame.encode())
        except (ConnectionError, RuntimeError):
            pass
        finally:
            self.listeners.discard(q)
        return stream

    async def resolve(self, req):
        self.check(req)
        body = await req.json()
        assert set(body) == {"approvalId", "decision"} and body["decision"] in (
            "allow-once",
            "deny",
        )
        rid = body["approvalId"]
        self.calls.append((rid, body["decision"]))
        if self.pending.pop(rid, None) is None:
            raise web.HTTPNotFound()
        return web.json_response(
            {"resolved": True, "approvalId": rid, "approved": body["decision"] == "allow-once"}
        )


async def work(http, stack, state):
    headers = {}

    async def api(route, data=None, method=None):
        async with http.request(
            method or ("POST" if data is not None else "GET"),
            WEB + "/api/v1/" + route,
            headers=headers,
            json=data,
            allow_redirects=False,
        ) as r:
            if r.status >= 300:
                details = (
                    (await r.text()).replace(appkey, "<key>").replace(passwd, "<password>")[:210]
                )
                raise RuntimeError(f"Test call {route} returned {r.status}: {details}")
            return await r.json()

    passwd = "T-" + secrets.token_urlsafe(26) + "aB2!"
    appkey = secrets.token_urlsafe(40)
    for _ in range(100):
        try:
            async with http.get(WEB + "/health") as r:
                if r.status == 200:
                    break
        except aiohttp.ClientError:
            pass
        await asyncio.sleep(1)
    else:
        raise RuntimeError("Test WebUI did not start")
    account = await api(
        "auths/signup", {"email": "owner@example.org", "password": passwd, "name": "Lab owner"}
    )
    headers["Authorization"] = "Bearer " + account["token"]
    owner = account["id"]
    channel = (
        await api(
            "channels/create",
            {
                "name": "approvals",
                "type": "group",
                "is_private": True,
                "user_ids": [],
                "access_grants": [],
            },
        )
    )["id"]
    print("PASS  Throwaway owner and private channel")
    tokens = {name: "atag_" + secrets.token_urlsafe(32) for name in ("desktop", "laptop")}
    agents = {name: FakeAgent(name, t) for name, t in tokens.items()}
    origins = {}
    for i, (name, agent) in enumerate(agents.items()):
        port = 9801 + i
        stack.append(await start(agent.app, port))
        origins[name] = f"http://127.0.0.1:{port}"
    save(state, owner, channel, tokens, origins, "lab")
    # Capture requests on loopback. The lab has no internet access or real subscriptions.
    alerts.PUBLISH_URL = "http://127.0.0.1:9810/"
    received = []
    push_key = "tk_" + secrets.token_hex(15)[:29]
    (state / "private" / "ntfy.token").write_text(push_key)
    (state / "private" / "ntfy.json").write_text(
        json.dumps({"webui_origin": "https://chat.example.org", "reminder_seconds": 10})
    )

    async def capture(request):
        if request.headers.get("Authorization") != "Bearer " + push_key:
            raise web.HTTPUnauthorized()
        received.append(await request.json())
        return web.json_response({"event": "message"})

    ntfy = web.Application()
    ntfy.router.add_post("/", capture)
    stack.append(await start(ntfy, 9810))

    async def expect_alert(title):
        for _ in range(70):
            if any(item.get("title") == title for item in received):
                break
            await asyncio.sleep(0.25)
        matches = [item for item in received if item.get("title") == title]
        assert matches == [
            {
                "title": title,
                "topic": "approvals",
                "click": f"https://chat.example.org/channels/{channel}",
                "message": "Review the pending request in Open WebUI.",
            }
        ]

    appkey = (state / "private" / "app.key").read_text().strip()

    def connector():
        return configured(state / "private", state / "state" / "cards.sqlite3")

    stack.append(await start(connector(), 8000, "0.0.0.0"))
    cfg = {"url": URL, "api_key": appkey}
    manifest = await api("apps/manifest/preview", cfg)
    assert sorted(manifest["requested_scopes"]) == sorted(SCOPES)
    appid = (
        await api(
            "apps",
            dict(
                **cfg, manifest=manifest, slug="approvals", granted_scopes=SCOPES, access_grants=[]
            ),
        )
    )["id"]
    await api(f"apps/{appid}/connect", {})
    await api(f"channels/{channel}/apps", {"app_id": appid})
    print("PASS  Manifest, restricted install, signed Socket.IO connection, channel membership")

    async def messages():
        return [x for x in await api(f"channels/{channel}/messages") if x.get("app_id") == appid]

    async def wait_for(phrase):
        for _ in range(48):
            cards = await messages()
            for item in cards:
                if phrase in item.get("content", ""):
                    return item
            await asyncio.sleep(0.25)
        raise RuntimeError(f"Expected simulated card {phrase!r}, app cards: {len(cards)}")

    async def press(msg, choice):
        return await api(
            f"apps/{appid}/interactions", {"message_id": msg["id"], "action_id": choice}
        )

    agents["desktop"].publish("same-id", "docker ps")
    agents["laptop"].publish("same-id", "hostname")
    a = await wait_for("docker ps")
    b = await wait_for("Action: hostname")
    assert a["id"] != b["id"]
    assert [q["label"] for q in a["data"]["app"]["actions"]] == ["Allow once", "Deny"]
    assert not agents["desktop"].calls and not agents["laptop"].calls
    print("PASS  Two independent SSE feeds; distinct cards for identical request IDs")
    await expect_alert("desktop needs approval")
    await expect_alert("laptop needs approval")
    print("PASS  Authenticated ntfy posts contain only generic text and the channel link")
    # The signed card alone is not a credential.
    async with http.post(
        WEB + f"/api/v1/apps/{appid}/interactions",
        json={"message_id": a["id"], "action_id": "allow_once"},
    ) as anonymous:
        assert anonymous.status in (401, 403), anonymous.status
    assert not agents["desktop"].calls
    print("PASS  Anonymous click refused")
    await press(a, "allow_once")
    await wait_for("desktop · Allowed once")
    assert agents["desktop"].calls == [("same-id", "allow-once")] and not agents["laptop"].calls
    await expect_alert("laptop still needs approval")
    assert not any(item["title"] == "desktop still needs approval" for item in received)
    print("PASS  One live reminder for the pending card, none for the accepted decision")
    await press(b, "deny")
    await wait_for("laptop · Denied")
    assert agents["laptop"].calls == [("same-id", "deny")]
    print("PASS  Owner Allow once and Deny through Open WebUI's real interaction route")
    assert all(not item["data"].get("app", {}).get("actions") for item in await messages())
    agents["desktop"].publish("expired", "free -m")
    stale = await wait_for("free -m")
    del agents["desktop"].pending["expired"]
    await press(stale, "allow_once")
    await wait_for("No longer pending")
    assert len(agents["desktop"].calls) == 1
    print("PASS  Stale action blocked before delivery; completed buttons removed")
    agents["laptop"].publish("sensitive", "echo password=should-stay-private")
    redacted = await wait_for("Restricted request")
    assert "Run a shell command" in redacted["content"]
    assert "Why only Deny?" in redacted["content"]
    assert "credentials or private data" in redacted["content"]
    for _ in range(40):
        if sum(item["title"] == "laptop needs approval" for item in received) == 2:
            break
        await asyncio.sleep(0.25)
    assert sum(item["title"] == "laptop needs approval" for item in received) == 2
    assert "should-stay-private" not in json.dumps(received)
    assert "should-stay-private" not in json.dumps(redacted)
    assert [q["action_id"] for q in redacted["data"]["app"]["actions"]] == ["deny"]
    print("PASS  Sensitive preview is withheld and cannot be approved")
    # Restart the connector with the same key and database. WebUI must reconnect
    # to the same installation and pending cards must not duplicate.
    await stack.pop().cleanup()
    stack.append(await start(connector(), 8000, "0.0.0.0"))
    await asyncio.sleep(1)
    await api(f"apps/{appid}/connect", {})
    agents["desktop"].publish("after-reconnect", "uptime")
    await wait_for("Action: uptime")
    await asyncio.sleep(1.5)
    assert sum(item["title"] == "laptop needs approval" for item in received) == 2
    assert sum("Restricted request" in m["content"] for m in await messages()) == 1
    await press(redacted, "deny")
    for _ in range(30):
        if any(
            m["id"] == redacted["id"] and "Denied" in m.get("content", "") for m in await messages()
        ):
            break
        await asyncio.sleep(0.2)
    assert agents["laptop"].calls == [("same-id", "deny"), ("sensitive", "deny")]
    latest = next(msg for msg in await messages() if msg["id"] == redacted["id"])
    assert (
        "Run a shell command" in latest["content"]
        and "should-stay-private" not in latest["content"]
    )
    assert not latest["data"].get("app", {}).get("actions")
    print("PASS  Denied receipt keeps the action type across restart without exposing private data")
    assert any(
        m["id"] == redacted["id"] and "Denied" in m.get("content", "") for m in await messages()
    )
    print(
        "PASS  Restart with persisted cards; duplicate replay suppressed and previous button still works"
    )


async def main():
    stack = []
    async with aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=20), cookie_jar=aiohttp.DummyCookieJar()
    ) as http:
        with tempfile.TemporaryDirectory() as tmp:
            try:
                await work(http, stack, Path(tmp))
            finally:
                for runner in reversed(stack):
                    await runner.cleanup()


asyncio.run(main())
