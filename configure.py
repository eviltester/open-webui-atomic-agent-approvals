"""First-time setup, run interactively as the account that owns this folder."""

import argparse
import getpass
import json
import os
import re
import secrets
import sys
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from yarl import URL


def validate_origins(origins):
    """Only local configuration can select a destination for each member token."""
    if not isinstance(origins, dict) or not origins:
        raise ValueError("Configure at least one agent with its origin.")
    result = {}
    for name, address in origins.items():
        # Names are also used as token filenames and in Markdown.
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name):
            raise ValueError(
                "Use a short lowercase agent name, starting with a letter, with optional digits and hyphens."
            )
        if not isinstance(address, str) or not re.fullmatch(
            r"https?://[^/\\@?#\s\x00-\x1f\x7f]+/?", address
        ):
            raise ValueError("Use an HTTP(S) origin without credentials, path, query or fragment.")
        url = URL(address)
        if (
            not url.raw_host
            or not url.port
            or url.raw_user is not None
            or url.raw_password is not None
        ):
            raise ValueError("Invalid agent origin.")
        if url.scheme == "http" and url.raw_host not in {
            "127.0.0.1",
            "::1",
            "localhost",
            "host.docker.internal",
        }:
            raise ValueError("Use HTTPS for remote agents.")
        origin = str(url.origin())
        if origin in result.values():
            raise ValueError("Each machine requires a distinct origin.")
        result[name] = origin
    return result


def parse_agents(entries):
    result = {}
    for entry in entries:
        name, sep, address = entry.partition("=")
        if not sep or name in result:
            raise ValueError("Specify a unique NAME=ORIGIN for each --agent.")
        result[name] = address
    return validate_origins(result)


def save(folder, owner, channel, tokens, origins, network):
    # Existing credentials are never replaced by this script.
    if os.geteuid() == 0:
        raise ValueError("Run without sudo as the project owner.")
    if (folder / "private").exists() or (folder / ".env").exists() or (folder / "state").exists():
        raise ValueError("Existing installation files found. Nothing has been overwritten.")
    origins = validate_origins(origins)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", network):
        raise ValueError("Expected the name of the external Docker network.")
    if set(tokens) != set(origins):
        raise ValueError("Supply one token for each configured machine.")
    if len(set(tokens.values())) != len(tokens):
        raise ValueError("Each machine requires a different token.")
    if not all(re.fullmatch(r"atag_[A-Za-z0-9_-]{43}", t) for t in tokens.values()):
        raise ValueError("Expected named Atomic tokens. No secrets were written.")
    owner, channel = str(uuid.UUID(owner)), str(uuid.UUID(channel))
    if owner == channel:
        raise ValueError("Select a different channel and owner.")
    key = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    private = folder / "private"
    private.mkdir(mode=0o700)
    (folder / "state").mkdir(mode=0o700)
    (folder / ".env").write_text(
        f"APP_UID={os.getuid()}\nAPP_GID={os.getgid()}\nWEBUI_NETWORK={network}\n"
    )
    (private / "app.key").write_text(secrets.token_hex(32) + "\n")
    (private / "signing.pem").write_bytes(key)
    for name, token in tokens.items():
        (private / (name + ".token")).write_text(token + "\n")
    settings = {"owner_id": owner, "channel_id": channel, "agents": origins, "enabled": True}
    (private / "settings.json").write_text(json.dumps(settings, indent=2) + "\n")


if __name__ == "__main__":
    os.umask(0o077)
    p = argparse.ArgumentParser(description="Prepare private files for the owner-only channel app.")
    p.add_argument("--network", required=True, help="Docker network shared with Open WebUI")
    p.add_argument(
        "--agent",
        required=True,
        action="append",
        metavar="NAME=ORIGIN",
        help="Repeat once per Atomic Agent. Enter tokens at the hidden prompts.",
    )
    opts = p.parse_args()
    if not sys.stdin.isatty():
        raise SystemExit("Run from an interactive terminal so tokens are hidden.")
    try:
        origins = parse_agents(opts.agent)
        user_id = input("Your Open WebUI user UUID: ").strip()
        channel_id = input("Private approvals channel UUID: ").strip()
        save(
            Path(__file__).resolve().parent,
            user_id,
            channel_id,
            {name: getpass.getpass(f"{name} dedicated member token: ").strip() for name in origins},
            origins,
            opts.network,
        )
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    print("Prepared private configuration. No services launched.")
