# Atomic Agent approvals for Open WebUI

Review requests from several [Atomic Agent](https://atomicagent.io/) machines in one private [Open WebUI channel](https://docs.openwebui.com/features/channels/apps/). Each card shows the machine name, a session reference and an action preview. Choose **Allow once** or **Deny**. The app replaces the buttons with a receipt when the agent confirms your decision.

> **desktop · Approval requested**
> Session 7c38ae12
>
> ```text
> Tool: os_shell_run
> Category: shell
> Action: docker ps
> Reason: Check which services are running
> ```
>
> **Allow once**  ·  **Deny**

The connector runs as a separate Docker service. It listens to each agent's event stream and uses [Open WebUI's app protocol](https://docs.openwebui.com/features/channels/building-apps/) to post cards and receive button clicks. You can keep using your existing chat and model connections. No Open WebUI source changes are required.

**What to expect**

- Open the private channel to review a request, even when you started the task in another chat. [Optional mobile alerts](NOTIFICATIONS.md) link straight to this channel.
- Only actions that Atomic Agent gates generate requests. The feed covers all sessions visible to the agent token. Check the machine and preview before deciding.
- An approval authorises one call. Check the original conversation for the actual result.
- A sleeping machine can reconnect independently while other machines continue working.

## Try it without real agents

The integration test starts a disposable Open WebUI and two simulated agents on an internal Docker network. It creates its own credentials and channel, publishes no host ports and mounts no production data. It checks both decisions, anonymous clicks, stale requests, sensitive previews and recovery after restart.

```sh
git clone https://github.com/eviltester/open-webui-atomic-agent-approvals.git
cd open-webui-atomic-agent-approvals
docker pull ghcr.io/open-webui/open-webui:v0.14.0-slim
bash lab.sh
```

The lab uses Bash, Docker and OpenSSL. It cleans up its containers and network on exit. The image and build cache can remain on disk.

## Install

This is an independent project for a single trusted owner. The reference setup uses Linux, Docker Compose, Python 3.12, Open WebUI 0.14.0, the oix 0.8.0 SDK and Atomic Agent 0.12.0. Open WebUI Apps is experimental. Run the lab again before changing versions.

### 1. Prepare Open WebUI

1. Identify the existing Docker network shared with Open WebUI. Use `docker network ls` to check its name. Use a trusted network where the service name `approvals` is free.
2. Add `http://approvals:8000` to the Open WebUI service's `APP_ALLOWED_PRIVATE_ORIGINS` environment variable. Keep any existing comma-separated origins. Recreate the WebUI service with its existing volumes if you changed its environment. This briefly interrupts sessions.
3. In the admin section of **Settings → Features**, enable **Apps** and **Channels**.
4. Create a private group channel, for example **#approvals**, with only yourself as a human member. Record the channel UUID from its URL and your Open WebUI user UUID from your account or admin records. The setup needs both IDs.

### 2. Create one member token per machine

Run this on each participating agent machine as the account that runs Atomic Agent.

```sh
atag http tokens add private-approvals --role member
```

Keep the token private. A member token can authorise actions on its machine. Use a distinct dedicated token for each agent. Keep approval gates enabled and avoid putting credentials in chat, URLs or shell arguments.

### 3. Configure the connector

From the cloned repository on the Docker host, run setup as a non-root user. Substitute your existing network and reachable origins. Supply one `--agent` per machine. The example uses an agent on the Docker host and another behind a private HTTPS endpoint.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.lock
.venv/bin/python configure.py --network webui_default \
  --agent desktop=http://host.docker.internal:8787 \
  --agent laptop=https://laptop.example.org:9443
```

- Choose unique lowercase labels of up to 32 characters, starting with a letter. Digits and hyphens are allowed. Labels appear on the cards.
- Use the origin only, without `/api` or a trailing path. Remote agents require HTTPS with a trusted certificate. Private DNS must resolve inside Docker.
- `host.docker.internal` points to the Docker host. An agent bound only to the host's loopback address may need a private HTTPS proxy. Keep agent endpoints off the public internet.
- Enter the owner and channel UUIDs, then paste each member token at its hidden prompt. Setup generates a separate app key and signing key. It refuses to overwrite an existing installation.

```sh
docker compose config -q
docker compose up -d --build
```

### 4. Connect the app

Under **Settings → Integrations → Apps** in the Open WebUI admin section, select **Add app**.

| Field | Value |
| --- | --- |
| App URL | `http://approvals:8000/events` |
| API key | Contents of `private/app.key`, transferred privately |
| Access | Restricted to the owner |
| Scopes | `channels:read` and `channels:messages:write` |

Connect the app. In the private channel, open the member list, choose **Add Member**, select **Machine approvals** under Apps and add it. Check `docker compose logs --tail 20 approvals` for the connection message.

Ask an agent to perform a harmless action that requires approval under your policy. Try **Deny** first. Confirm the result in the initiating chat. Never approve an unfamiliar command just to exercise the buttons.

## Optional mobile alerts

Use [self-hosted ntfy with Web Push](NOTIFICATIONS.md) to receive a generic alert on Android, iPhone or iPad when a new approval card appears. The connector sends one reminder after two minutes if the same request is still pending. No command, session details or approval controls appear in the alert.

This is opt-in. The base installation does not need ntfy. A separate background worker checks the request again before sending an alert, so slow push delivery does not block decisions.

## When a card only offers Deny

The connector withholds a command when it cannot show enough detail for an informed approval. A restricted card describes the operation, gives the reason for withholding the preview and explains what denial does. For example, a long article address can resemble a credential.

> **desktop · Restricted request**
>
> **Requested**  Run a shell command flagged as high risk by Atomic Agent (Bash)
>
> It appears to use curl to fetch web content and save a file under /tmp.
>
> **Sites mentioned**  example.org
>
> **Why only Deny?**  A long value in a web address could be a secret. The full preview is hidden.

**Deny** refuses the pending call. The larger task may continue. To investigate before deciding, open the matching request in Atomic Agent on the named machine. If the full action is unclear, leave it unapproved.

The hints use fixed action labels and, for certain long web addresses, up to five simple site names found in the preview. They cannot establish which sites a script will actually contact or what else it may do. The connector never fetches the links to generate these hints. The receipt retains the action label and a short session reference. Existing receipts stay unchanged. Mobile alerts still contain only generic text, the machine label and the link to the private channel.

## How decisions are handled

- The app checks the configured private channel and pins the first matching WebUI installation and app identity in SQLite. It checks the authenticated owner, channel, message, version and one-time ticket on clicks. Typed replies do not grant permission.
- Before sending a decision, the connector looks up the live request again and compares its fingerprint. The first valid click claims the request. If delivery is uncertain, the connector records that state and avoids automatically repeating the decision. Check the machine directly if this happens.
- Incomplete, potentially sensitive or unreadable previews offer denial only. Secret-entry prompts and multiple-choice questions produce a notice. Handle those in Atomic Agent. Filtering cannot catch every secret. The channel may retain command details and paths, so keep its membership restricted.
- Protect `private/`, `state/` and `.env`. The app keeps credentials in the private directory and decision metadata in SQLite. The container runs without a published port, Docker socket or access to the Open WebUI database. The Docker build includes only the files allowed by `.dockerignore`.

## Troubleshooting and removal

| Symptom | Check |
| --- | --- |
| App manifest fails to load | Shared network, exact allowed origin, `/events` suffix and the app key |
| Connected but no cards | Private channel membership, configured UUIDs, agent connectivity and whether the action actually needs permission |
| Agent offline or request expired | Check the agent directly. A card can outlive its request. |
| Allowed but no result | Check the original task on the agent. The receipt confirms only the decision. |

To stop the connector, run `docker compose down` in this repository. To retire it, disable the app in Open WebUI, remove its dedicated allowed origin if unused and revoke the dedicated token on each machine with `atag http tokens remove private-approvals`. Preserve any unrelated credentials and settings.

## Development

Run `.venv/bin/python -m unittest -v` for the offline tests after installing the locked dependencies. Run `bash lab.sh` for the integration checks. The lab exercises the real WebUI interaction API with simulated [Atomic Agent HTTP endpoints](https://atomicagent.io/docs/reference/serve/) and a local ntfy receiver. It tests the alert body, reminder and cancellation without contacting a push provider or operating a real machine.

## Licence

[MIT](LICENSE) © 2026 Alan Richardson. Open WebUI, Atomic Agent, ntfy and the Python dependencies retain their own licences.
