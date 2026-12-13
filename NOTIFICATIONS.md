# Mobile approval alerts

The optional Docker Compose service runs [ntfy](https://docs.ntfy.sh/config/#web-push) alongside the connector. Its web app can receive background notifications while Open WebUI is closed. Open WebUI remains the only place in this integration where you can authorise or deny an action.

**An example notification**

> **desktop needs approval**
>
> Review the pending request in Open WebUI.

The notification includes a link to the configured private channel. Choose machine labels you are comfortable displaying on a lock screen. No command preview, credential, session ID or decision button is sent. Browser vendors still handle Web Push delivery. They receive the Web Push contact email you configure. Use an address or alias you control.

## Set up the server

Start with a [working base installation](README.md#install) using a trusted HTTPS URL for Open WebUI. Choose a second private HTTPS origin for ntfy, for example the same DNS name with port 8443. The two services must use different origins. Use trusted HTTPS, including on a private network.

1. From the connector directory on the Linux Docker host, install the extra password hashing library in the existing virtual environment. Run the interactive setup as the project owner.

   ```sh
   .venv/bin/python -m pip install bcrypt
   .venv/bin/python setup_ntfy.py
   ```

2. Supply the two HTTPS origins without paths, a contact email for the push service, a reader name and a **new** password. Store the password in your password manager. The script generates Web Push keys and a separate write-only publisher token. Keep `ntfy/`, `private/`, `state/` and `.env` private and back them up together. Setup refuses to overwrite existing keys.

3. Include the optional service. If `compose.override.yaml` already exists, merge the settings from `compose.ntfy.yaml` into it before continuing. Otherwise use the commands below.

   ```sh
   cp -n compose.ntfy.yaml compose.override.yaml
   docker compose config -q
   docker compose up -d --build
   docker compose ps
   ```

   The ntfy listener is bound to `127.0.0.1:8789`. The connector publishes to `http://ntfy:8080` on a separate internal Docker network. An outbound network lets ntfy contact browser push providers. Anonymous access and registration are disabled. The reader can subscribe to `approvals` and the connector can publish only to that topic.

4. Reverse proxy the ntfy HTTPS origin to `http://127.0.0.1:8789` with WebSocket support. For [Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve), check the port is free before adding the listener. Use an account with permission to manage Serve.

   ```sh
   tailscale serve status
   tailscale serve --bg --https=8443 http://127.0.0.1:8789
   tailscale serve status
   ```

   The resulting host and port must match the ntfy HTTPS origin entered in setup. Confirm the service is tailnet-only. Check the URL from another device with private network access.

## Subscribe each device

Use the [ntfy web app](https://docs.ntfy.sh/subscribe/pwa/). These instructions use browser Web Push. The native iOS client uses a different delivery mechanism.

- **iPhone and iPad** with iOS or iPadOS 16.4 or later — open your ntfy HTTPS address in Safari. Select **Share → Add to Home Screen** and launch that icon.
- **Android** — open your ntfy HTTPS address in Chrome. Select **Install app** or **Add to Home screen** and launch it.

Sign in with your ntfy reader account, subscribe to `approvals` on that same server, and allow notifications. Enable background notifications if the setting is available. Sign in to Open WebUI on the device too. The private network must be reachable when you open the channel.

## Check a locked device

Close the apps and lock the device. From the connector directory, run the following command once. It sends **one test alert to all subscribed devices**. It creates no approval card and sends no command to any agent.

```sh
docker compose exec -T approvals python -m alerts --test
```

Tap the alert to check that the private channel opens. A successful server response confirms that ntfy accepted the test. Delivery still depends on the device, the browser push provider, notification permissions and system settings. If you see no alert, check the topic name, OS notification settings, Focus or Do Not Disturb, and the installed web app. Open that app periodically to renew the subscription.

## Behaviour and operation

- A new pending card triggers an alert. One reminder follows after 120 seconds if the same request is still waiting. The connector rechecks the agent, the request fingerprint and the private destination. It skips completed requests, offline agents and input-only notices. Old alerts can remain visible after a decision.
- The worker records delivery progress in the connector database across restarts. If sending fails it retries with delays of 5, 20 and 60 seconds. An interrupted response can cause a duplicate notification. Notification retries never repeat a decision.
- Change `reminder_seconds` in `private/ntfy.json` to `0` to disable reminders or to an integer between 10 and 86400. Run `docker compose restart approvals` to reload the change.
- To disable alerts, rename `private/ntfy.json` to `private/ntfy.json.disabled`, restart the connector, and stop the ntfy service with `docker compose stop ntfy`. If retiring the service, remove only its proxy listener and optional Compose settings. Keep the WebUI listener and connector credentials intact.
- The ntfy message cache lasts one hour. Web Push keys, subscriptions and password hashes persist in the protected ntfy directory. Avoid sharing raw configuration and logs.
