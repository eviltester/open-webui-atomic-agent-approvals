"""Private Open WebUI Channel App. Loads no keys from an Open WebUI database."""

import asyncio
import json
import logging
import os
from contextlib import suppress
from pathlib import Path

import aiohttp
from aiohttp import web
from oix import App

from alerts import AlertPump, Notifications
from configure import validate_origins
from gate import Atomic, Gate

SCOPES = ["channels:read", "channels:messages:write"]
log = logging.getLogger("approvals")


async def watch(name, atomic, gate, client):
    delay = 2
    while True:
        try:
            async for payload in atomic.requests(ready=lambda: gate.online.add(name)):
                await gate.post(client, name, payload)
                delay = 2
        except Exception as exc:  # noqa: BLE001 - isolate SDK failures without logging sensitive payloads
            # Do not log agent bodies, command lines, URLs containing secrets, or tokens.
            log.warning("%s: event feed offline (%s). Reconnecting.", name, type(exc).__name__)
        finally:
            gate.online.discard(name)
        await asyncio.sleep(delay)
        delay = min(45, delay * 2)


async def retire_stale(host, gate):
    while True:
        await asyncio.sleep(45)
        try:
            await gate.reconcile(host)
        except Exception as exc:  # noqa: BLE001 - isolate SDK failures without logging sensitive payloads
            log.warning("%s: stale check deferred (%s)", host, type(exc).__name__)


async def supervise(socket, app, gate, feeds, session, notifications):
    """Only one trusted Open WebUI installation may use this process."""
    active = None
    while True:
        try:
            # oix 0.8 has no public ready hook. These are its authenticated peers.
            ready = {
                (p["installation_id"], p["app_id"]) for p in socket.peers.values() if p["ready"]
            }
            bound = gate.bound()
            if bound:
                ready.intersection_update({(bound["instance"], bound["app"])})
            target = next(iter(ready)) if len(ready) == 1 else None
            if active and target != active:
                return  # outer supervisor cancels streams and rebinds
            if target:
                client = app.client(target[0])
                if not active:
                    if not await gate.private(client) or not gate.bind(*target):
                        await asyncio.sleep(2)
                        continue
                    active = target
                    log.info("Connected to the designated private approval channel")
                    for name, agent in gate.agents.items():
                        feeds[name] = asyncio.create_task(watch(name, agent, gate, client))
                        feeds[name + "-retire"] = asyncio.create_task(retire_stale(name, gate))
                    if notifications:
                        pump = AlertPump(gate, client, session, notifications)
                        feeds[None] = asyncio.create_task(pump.run())
                        log.info("ntfy approval alerts enabled")
                await gate.flush(client)
            await asyncio.sleep(2)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - isolate SDK failures without logging sensitive payloads
            log.warning("Waiting for the private channel (%s)", type(exc).__name__)
            await asyncio.sleep(4)


async def run_feeds(socket, app, gate, session, notifications):
    while True:
        feeds = {}
        try:
            await supervise(socket, app, gate, feeds, session, notifications)
        finally:
            for task in feeds.values():
                task.cancel()
            await asyncio.gather(*feeds.values(), return_exceptions=True)
        await asyncio.sleep(1)


def make_server(owner, channel, app_key, pem, state_path, tokens, *, origins, notifications=None):
    endpoints = validate_origins(origins)
    if not owner or not channel or not tokens or set(tokens) != set(endpoints):
        raise ValueError("A pinned owner, channel and at least one agent are required")
    if (
        not app_key
        or len(set(tokens.values()) | {app_key}) != len(tokens) + 1
        or not all(tokens.values())
    ):
        raise ValueError("Use separate tokens for each agent and the app")
    app = App(
        manifest_id="home-approvals",
        name="Machine approvals",
        description="Owner-only, one-time decisions for Atomic Agent requests.",
        api_key=app_key,
        private_key=pem,
        scopes=SCOPES,
    )

    @web.middleware
    async def authenticate(request, handler):
        try:
            app.authenticate(request.headers.get("Authorization", ""))
        except PermissionError:
            raise web.HTTPUnauthorized(text="App authentication required") from None
        return await handler(request)

    server = web.Application(client_max_size=1048576, middlewares=[authenticate])
    socket = app._get_socket("aiohttp")
    socket.server.attach(server, socketio_path="events/socket.io")

    async def manifest(request):
        return web.json_response(app.manifest)

    server.router.add_get("/events", manifest)

    async def lifetime(_):
        async with aiohttp.ClientSession(
            trust_env=False, cookie_jar=aiohttp.DummyCookieJar(), read_bufsize=262144
        ) as session:
            agents = {n: Atomic(session, endpoints[n], token) for n, token in tokens.items()}
            gate = Gate(state_path, owner, channel, agents)
            app.on("channel.action")(gate.action)
            await socket.start()
            task = asyncio.create_task(run_feeds(socket, app, gate, session, notifications))
            try:
                yield
            finally:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task
                await gate.close()
                await app.close()

    async def stop_socket(_):
        # Closing the active socket here avoids waiting for WebSocket keepalive at shutdown.
        for sid in list(socket.peers):
            await socket.server.disconnect(sid, namespace="/apps")

    server.on_shutdown.append(stop_socket)
    server.cleanup_ctx.append(lifetime)
    return server


def configured(private=Path("/run/approvals"), state_path=Path("/state/cards.sqlite3")):
    cfg = json.loads((private / "settings.json").read_text())
    if cfg.get("enabled") is not True:
        raise ValueError("Live connections are disabled")
    origins = validate_origins(cfg["agents"])
    return make_server(
        cfg["owner_id"],
        cfg["channel_id"],
        (private / "app.key").read_text().strip(),
        (private / "signing.pem").read_text(),
        state_path,
        {name: (private / (name + ".token")).read_text().strip() for name in origins},
        origins=origins,
        notifications=Notifications.load(private, cfg["channel_id"]),
    )


if __name__ == "__main__":
    os.umask(0o077)
    logging.basicConfig(level=logging.WARNING)
    log.setLevel(logging.INFO)
    web.run_app(configured(), host="0.0.0.0", port=8000, access_log=None, print=None)
