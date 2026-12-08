# C-Store 24/7 Relay 2.1

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/Sopnilrawal/cstore247-relay)

## A new store's own cloud back office (2.1)
1. Press **Deploy to Render** (above), log in to Render, name the service after the store (e.g. `relay-green-bay`),
   press **Apply**. Several stores: one service per store - each has its own key, password and pairing code. Render makes a new random `AGENT_KEY` and
   `PAIR_PASSWORD` for this site only (`render.yaml`) - no two stores share a key. Wait about 3 minutes for **Live**.
2. Render -> this service -> **Environment** -> copy `PAIR_PASSWORD`.
3. Open `https://<this site>.onrender.com/pair`, paste the password, press **Copy the code**.
4. On the store PC: **Setup -> Remote view** -> paste the code -> **Connect**.
New code later: Render -> Environment -> `AGENT_KEY` -> Generate -> Save; the store PC: Disconnect, then steps 3-4.
Free Render sites sleep when idle. For always-on remote view, upgrade this service to a paid plan in Render: open the
service, then Settings, then Instance Type. Render bills each service separately; check render.com/pricing for
current prices.

The only way into a store's PC from outside: phones and the back office talk to this service over HTTPS; the
store PC (C-Store 24/7 PC 2.36+) only connects **out** to it. Nothing is opened on the store's router or firewall.

## Render settings
- Build and start commands: unchanged from 1.x (as already set on the Render service; for a new service:
  build `pip install -r requirements.txt`, start `uvicorn app:app --host 0.0.0.0 --port $PORT`).
- Environment:
  - `AGENT_KEY` – the store PC's connection key (32+ characters). The same value goes on the store PC's Setup
    page → Relay → Connection key. Never in an address, a page or a log.
  - `ACCESS_KEY` – only for the old phone links (`/k/<key>/…`) during the switch from relay 1.x. Delete it once
    the store PC's Setup page shows 0 old-link requests and "Old phone links" is set to blocked.

## What changed from 1.x
- No key in any address: the store PC checks every request (paired phone's own key, PIN login with a 12-hour
  session + CSRF, lockouts).
- The store PC connects with plain HTTPS polls (`/agent/poll`, `/agent/reply/<id>`) – every poll is incoming
  traffic, so Render's free plan does not sleep. The 1.x StoreConnector WebSocket (`/agent`) still works.
- HTTPS only; the Setup page and raw files from the store PC are never passed through.
- "Store PC offline" answer (503 JSON with how long and whether the store should be open) for the phone's alert.

## Tests
`pip install fastapi "uvicorn[standard]" httpx websockets` then `python -m unittest test_relay` (18 tests).

Merging `relay-2.0` into `main` makes Render deploy it. Follow the store PC's READ-ME-2.36.0 (SWITCH-OVER).
