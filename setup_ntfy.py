"""Optional first-time ntfy setup on the Docker host. Run as the project owner."""

import base64
import getpass
import json
import os
import re
import secrets
import string
import sys
from pathlib import Path

import bcrypt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from configure import validate_origins


def encode_key(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def provision(root, webui, public_url, contact, reader, password_hash):
    webui, public_url = validate_origins({"webui": webui, "ntfy": public_url}).values()
    if not all(url.startswith("https://") for url in (webui, public_url)):
        raise ValueError("Both public-facing browser origins require HTTPS.")
    if not re.fullmatch(r"[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+", contact):
        raise ValueError("Enter a working Web Push contact email.")
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", reader) or reader == "publisher":
        raise ValueError("Choose a distinct lowercase reader name.")
    secret = root / "private"
    config = root / "ntfy" / "private"
    data = root / "ntfy" / "data"
    if not (secret / "settings.json").is_file():
        raise ValueError("Configure the approvals connector first.")
    if any(
        path.exists()
        for path in (secret / "ntfy.token", secret / "ntfy.json", config / "server.yml")
    ):
        raise ValueError("Existing notification files found. Refusing to overwrite keys.")
    if data.is_dir() and any(data.iterdir()):
        raise ValueError("Existing ntfy state found. Restore the matching keys instead.")
    for folder in (config, data):
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Unused random password. Only the publishing token goes to the connector.
    publisher = bcrypt.hashpw(
        secrets.token_urlsafe(32).encode(), bcrypt.gensalt(12, prefix=b"2a")
    ).decode()
    token = "tk_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(29))
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    shared = "/var/lib/ntfy/"
    settings = {
        "base-url": public_url,
        "listen-http": ":8080",
        "cache-file": shared + "cache.db",
        "cache-duration": "1h",
        "auth-file": shared + "auth.db",
        "auth-default-access": "deny-all",
        "enable-login": True,
        "require-login": True,
        "enable-signup": False,
        "auth-users": [f"{reader}:{password_hash}:user", f"publisher:{publisher}:user"],
        "auth-access": [f"{reader}:approvals:ro", "publisher:approvals:wo"],
        "auth-tokens": [f"publisher:{token}:Approvals"],
        "web-push-public-key": encode_key(public),
        "web-push-private-key": encode_key(key.private_numbers().private_value.to_bytes(32, "big")),
        "web-push-file": shared + "webpush.db",
        "web-push-email-address": contact,
        "log-level": "warn",
    }
    # JSON is a YAML subset. No secrets in Compose, command arguments or environment.
    with (config / "server.yml").open("x") as stream:
        json.dump(settings, stream, indent=2)
    with (secret / "ntfy.token").open("x") as stream:
        stream.write(token + "\n")
    with (secret / "ntfy.json").open("x") as stream:
        json.dump({"webui_origin": webui, "reminder_seconds": 120}, stream, indent=2)


def main():
    os.umask(0o077)
    if os.geteuid() == 0 or not sys.stdin.isatty():
        raise SystemExit("Use an interactive terminal as the non-root owner.")
    webui = input("Open WebUI HTTPS origin: ").strip()
    ntfy = input("ntfy HTTPS origin: ").strip()
    contact = input("Contact email shared with browser push providers: ").strip()
    reader = input("Read-only ntfy username: ").strip()
    pw = getpass.getpass("New ntfy password (at least 12 characters): ")
    if len(pw) < 12 or len(pw.encode()) > 72 or pw != getpass.getpass("Repeat password: "):
        raise SystemExit("Passwords must match, with 12+ characters and at most 72 bytes.")
    hashed = bcrypt.hashpw(pw.encode(), bcrypt.gensalt(12, prefix=b"2a")).decode()
    provision(Path(__file__).resolve().parent, webui, ntfy, contact, reader, hashed)
    print("ntfy settings created. Keep the ntfy and private directories confidential.")


if __name__ == "__main__":
    main()
