"""
C-Store 24/7 Relay 2.0 - cloud side (was the ScratchAgent Relay 1.x).

Phones and browsers talk to this server over HTTPS. The store PC only ever connects OUT to it (nothing is opened
on the router or the store's firewall). Each request is passed to the store PC and the answer is streamed back.

Two ways for the store PC to connect (both use AGENT_KEY in the Authorization header, never in an address):
  * 2.0: the C-Store 24/7 PC program (2.36+) asks POST /agent/poll in a loop (each call waits up to 25 s for work)
    and sends each answer with POST /agent/reply/<id>. Plain HTTPS: every call is incoming traffic, so Render's
    free plan never sees 15 quiet minutes, and a dropped call is simply the next call.
  * 1.x: the old StoreConnector's WebSocket at /agent - kept so nothing breaks before the store PC is updated.
When both are connected, the 2.0 channel is used.

Protection:
  1. No key in any address any more. The store PC itself checks every request: a paired phone's own device key,
     a browser login (PIN -> 12-hour session cookie + CSRF token), or the PIN header. Lockouts are counted there
     (5 wrong PINs -> 15 minutes) and here (10 failures from one phone, 100 from one address -> 15 minutes).
  2. Old phone links (/k/<ACCESS_KEY>/...) still work during the switch: they are marked X-Relay-Legacy so the
     store PC counts them, and the store PC's Setup switch "Old phone links: allowed / blocked" turns them off.
     Without ACCESS_KEY set, old links are simply not found.
  3. HTTPS only (plain HTTP is redirected for GET, refused otherwise).
  4. The Setup page (anything named "setup") and the raw-file downloads of the store PC are never passed through.
  5. Every request passed on carries X-Forwarded-For = the caller's address and X-Relay = this version, set here
     (any the caller sent are dropped), so the store PC never takes relay traffic for "on the store PC".
  6. The keys never appear in the log, not even in part.

Settings (environment variables on the hosting service):
  AGENT_KEY   long secret the store PC uses to log in (required, 32+ characters)
  ACCESS_KEY  only for the old phone links during the switch (optional; remove it once old links are blocked)
  PAIR_PASSWORD       opens /pair, where the owner copies the PAIRING CODE (2.1; made by render.yaml, 12+)
  PROVISION_PASSWORD  opens /provision, where the installer enters a new store's profile (2.38, optional, 12+)
  STORE_PROFILE       the encrypted profile from /provision, until the store PC is set up (then remove it)
"""
import os
import time
import json
import base64
import asyncio
import secrets
import logging
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import Response, StreamingResponse, JSONResponse, RedirectResponse

# .strip(): a space or line break pasted into the hosting service's settings box must not break the login
AGENT_KEY = os.environ.get("AGENT_KEY", "").strip()
ACCESS_KEY = os.environ.get("ACCESS_KEY", "").strip()
ALLOW_HTTP = os.environ.get("RELAY_ALLOW_HTTP", "") == "1"      # tests / a local copy only - never on Render
COOKIE = "relay_access"                                          # 1.x browsers' old-link cookie
MAX_BODY = 25 * 1024 * 1024
FIRST_BYTE_TIMEOUT = 300               # camera clips can take 1-2 minutes to make
FAIL_LIMIT, FAIL_WINDOW, BLOCK_FOR = 10, 15 * 60, 15 * 60
IP_CEILING = 100
PING_EVERY, SILENT_LIMIT = 20, 75      # 1.x WebSocket keep-alive (seconds)
POLL_HOLD = 25                         # 2.0: a poll waits this long for work
POLL_FRESH = 45                        # 2.0: the store PC counts as connected this long after its last poll
VERSION = "2.1"
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
       "transfer-encoding", "upgrade", "host", "content-length", "cookie", "x-forwarded-for",
       "x-forwarded-proto", "x-forwarded-host", "x-forwarded-port", "forwarded", "x-real-ip",
       "true-client-ip", "cf-connecting-ip", "x-request-start", "rndr-id", "render-proxy-ttl",
       "x-relay", "x-relay-legacy", "authorization"}
# raw files from the store PC's disk are never passed through (the store PC refuses them too)
BLOCKED_PATHS = ("/api/pricebook/file", "/api/close/pdi", "/api/camera/calib-img", "/api/setup")

log = logging.getLogger("relay")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def _hint(k):
    return f"{len(k)} characters" if k else "EMPTY"


class _MaskKeys(logging.Filter):
    """Old phone links hold ACCESS_KEY in the path, and the web server logs every path: replace both keys."""
    def filter(self, record):
        try:
            msg = record.getMessage()
        except Exception:
            return True
        for k in (ACCESS_KEY, AGENT_KEY):
            if k and k in msg:
                msg = msg.replace(k, "<key>")
                record.msg, record.args = msg, None
        # 2.38.1: no query string in any log line (a one-time link key ?k=..., dates, names) - only the path
        if "?" in msg and _QUERY.search(msg):
            record.msg, record.args = _QUERY.sub(r"\1?<query hidden>", msg), None
        return True


_QUERY = re.compile(r"(/[^\s\"?]*)\?[^\s\"]*")


for _name in ("", "relay", "uvicorn", "uvicorn.access", "uvicorn.error"):
    logging.getLogger(_name).addFilter(_MaskKeys())
for _h in logging.getLogger().handlers:
    _h.addFilter(_MaskKeys())

log.info("relay %s settings: AGENT_KEY %s | ACCESS_KEY (old phone links) %s", VERSION, _hint(AGENT_KEY), _hint(ACCESS_KEY))
if len(AGENT_KEY) < 32:
    log.warning("AGENT_KEY must be set (32+ characters). The store PC cannot connect.")


def _agent_key_ok(given: str) -> bool:
    return len(AGENT_KEY) >= 32 and bool(given) and secrets.compare_digest(given, AGENT_KEY)


def _bearer(headers) -> str:
    auth = headers.get("authorization", "").strip()
    return auth[7:].strip() if auth.lower().startswith("bearer ") else headers.get("x-agent-key", "").strip()


# ---------------------------------------------------------------- the store connection (1.x WebSocket + 2.0 polls)
class Agent:
    def __init__(self):
        self.ws = None                 # 1.x
        self.since = None
        self.last_seen = None
        self.next_id = 1
        self.pending = {}              # id -> asyncio.Queue of ("start", status, headers) / ("chunk", b) / ("end",) / ("err", msg)
        self.send_lock = asyncio.Lock()
        # 2.0
        self.outbox = None             # asyncio.Queue of request dicts (made on first use, inside the event loop)
        self.poll_seen = None          # time of the last poll
        self.poll_since = None
        self.poll_version = ""
        self.hours = None              # {"open": "06:00", "close": "21:00", "utcOffsetMin": -360}
        self.legacy_allowed = True     # the store PC's Setup switch, sent with every poll

    def box(self):
        if self.outbox is None:
            self.outbox = asyncio.Queue()
        return self.outbox

    def polling(self) -> bool:
        return self.poll_seen is not None and time.time() - self.poll_seen < POLL_FRESH

    def connected(self) -> bool:
        return self.polling() or self.ws is not None

    def last_contact(self):
        return max([t for t in (self.poll_seen, self.last_seen) if t] or [0]) or None

    async def send(self, obj):
        async with self.send_lock:
            await self.ws.send_text(json.dumps(obj))

    async def deliver(self, req: dict):
        if self.polling():
            await self.box().put(req)
        elif self.ws is not None:
            await self.send({"t": "req", **req})
        else:
            raise ConnectionError("store PC not connected")


agent = Agent()


def in_store_hours(now=None) -> bool:
    h = agent.hours or {}
    try:
        off = int(h.get("utcOffsetMin", 0))
        o, c = h.get("open", ""), h.get("close", "")
        if not o or not c:
            return True
        local = (now or datetime.now(timezone.utc)) + timedelta(minutes=off)
        t = local.strftime("%H:%M")
        return o <= t < c if o < c else (t >= o or t < c)      # a night shift past midnight
    except (ValueError, TypeError):
        return True


def offline():
    last = agent.last_contact()
    return JSONResponse({"error": "store_offline", "relay": VERSION,
                         "message": "The store PC is not connected right now (turned off, or no internet).",
                         "offlineSeconds": int(time.time() - last) if last else None,
                         "inStoreHours": in_store_hours()}, status_code=503, headers={"Cache-Control": "no-store"})


@app.post("/agent/poll")
async def agent_poll(request: Request):
    if not _agent_key_ok(_bearer(request.headers)):
        log.warning("store PC poll refused: wrong or missing key")
        return Response("Not found", status_code=404, media_type="text/plain")
    try:
        info = json.loads(await request.body() or b"{}")
    except ValueError:
        info = {}
    now = time.time()
    if not agent.polling():
        agent.poll_since = now
        log.info("store PC connected (%s)", str(info.get("version", "?"))[:40])
    agent.poll_seen, agent.poll_version = now, str(info.get("version", ""))[:40]
    if isinstance(info.get("hours"), dict):
        agent.hours = info["hours"]
    if isinstance(info.get("legacyAllowed"), bool):
        agent.legacy_allowed = info["legacyAllowed"]
    box, reqs = agent.box(), []
    try:
        hold = POLL_HOLD
        try:
            hold = min(POLL_HOLD, max(0.0, float(info.get("hold", POLL_HOLD))))  # tests ask for a short hold
        except (TypeError, ValueError):
            pass
        reqs.append(await asyncio.wait_for(box.get(), timeout=hold))
        while not box.empty() and len(reqs) < 20:
            reqs.append(box.get_nowait())
    except asyncio.TimeoutError:
        pass
    agent.poll_seen = time.time()
    return JSONResponse({"relay": VERSION, "reqs": reqs}, headers={"Cache-Control": "no-store"})


@app.post("/agent/reply/{rid}")
async def agent_reply(rid: int, request: Request):
    if not _agent_key_ok(_bearer(request.headers)):
        return Response("Not found", status_code=404, media_type="text/plain")
    agent.poll_seen = time.time()
    q = agent.pending.get(rid)
    if q is None:
        async for _ in request.stream():
            pass
        return JSONResponse({"ok": False, "why": "the caller is gone"})
    try:
        status = int(request.headers.get("x-relay-status", "502"))
        headers = json.loads(base64.b64decode(request.headers.get("x-relay-headers", "") or b"W10="))
    except (ValueError, TypeError):
        status, headers = 502, []
    await q.put(("start", status, headers))
    try:
        async for chunk in request.stream():
            if chunk:
                await q.put(("chunk", chunk))
    finally:
        await q.put(("end",))
    return JSONResponse({"ok": True})


@app.websocket("/agent")
async def agent_socket(ws: WebSocket):
    """1.x StoreConnector (until the store PC runs 2.36 and the old connector is turned off)."""
    if not _agent_key_ok(_bearer(ws.headers)):
        log.warning("old store connector refused: wrong or missing key")
        await ws.close(code=4401)
        return
    await ws.accept()
    old = agent.ws
    agent.ws, agent.since, agent.last_seen = ws, time.time(), time.time()
    if old is not None:
        try:
            await old.close(code=4000)
        except Exception:
            pass
    log.info("old store connector connected (connector %s)", ws.headers.get("x-connector-version", "unknown version"))
    pinger = asyncio.create_task(_keepalive(ws))
    try:
        while True:
            msg = await ws.receive()
            agent.last_seen = time.time()
            if msg.get("type") == "websocket.disconnect":
                break
            if msg.get("bytes") is not None:
                data = msg["bytes"]
                q = agent.pending.get(int.from_bytes(data[:4], "big"))
                if q:
                    await q.put(("chunk", data[4:]))
            elif msg.get("text") is not None:
                m = json.loads(msg["text"])
                q = agent.pending.get(m.get("id"))
                if m.get("t") == "pong" or q is None:
                    continue
                if m["t"] == "res":
                    await q.put(("start", int(m["s"]), m.get("h", [])))
                elif m["t"] == "end":
                    await q.put(("end",))
                elif m["t"] == "err":
                    await q.put(("err", m.get("msg", "store PC error")))
    except WebSocketDisconnect:
        pass
    finally:
        pinger.cancel()
        if agent.ws is ws:
            agent.ws = None
            if not agent.polling():
                for q in agent.pending.values():
                    await q.put(("err", "store PC disconnected"))
            log.info("old store connector disconnected")


def _answers_pings(ws) -> bool:
    v = ws.headers.get("x-connector-version", "")
    try:
        return int(v.split(".")[0]) >= 3
    except ValueError:
        return False


async def _keepalive(ws):
    try:
        while True:
            await asyncio.sleep(PING_EVERY)
            if _answers_pings(ws) and time.time() - (agent.last_seen or 0) > SILENT_LIMIT:
                log.warning("old store connector silent for %d s - closing so it reconnects", SILENT_LIMIT)
                await ws.close(code=4008)
                return
            try:
                await agent.send({"t": "ping", "at": int(time.time())}) if agent.ws is ws else None
            except Exception:
                return
    except asyncio.CancelledError:
        pass


# ---------------------------------------------------------------- lockout (the store PC counts PINs itself)
fails = defaultdict(deque)
blocked = {}
DEVICE_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


def client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    return xff.split(",")[-1].strip() if xff else (request.client.host if request.client else "?")


def lock_keys(request: Request, ip: str):
    dev = request.headers.get("x-device-id", "").strip()
    who = "d:" + dev if DEVICE_RE.match(dev) else "ip:" + ip
    return who, "ipc:" + ip


def is_blocked(*keys):
    now = time.time()
    for k in keys:
        until = blocked.get(k)
        if until and until > now:
            return True
        blocked.pop(k, None)
    return False


def _count(k, limit, now):
    d = fails[k]
    d.append(now)
    while d and d[0] < now - FAIL_WINDOW:
        d.popleft()
    if len(d) >= limit:
        blocked[k] = now + BLOCK_FOR
        d.clear()
        log.warning("blocked %s for %d min after %d failures", k.split(":", 1)[0] + ":…" + k[-4:], BLOCK_FOR // 60, limit)


def add_fail(who, ceiling_key):
    now = time.time()
    _count(who, FAIL_LIMIT, now)
    if ceiling_key != who:
        _count(ceiling_key, IP_CEILING, now)


def not_found():
    return Response("Not found", status_code=404, media_type="text/plain")


def _secure(resp):
    resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    return resp


# ---------------------------------------------------------------- health (the store PC calls it every 5 minutes)
@app.get("/healthz")
async def healthz():
    return {"ok": True, "relay": VERSION}


@app.get("/relay-status")
async def relay_status():
    """No secrets: whether the store PC is connected and since when (the phone's "store PC offline" check)."""
    last = agent.last_contact()
    return _secure(JSONResponse({"relay": VERSION, "store_connected": agent.connected(),
                                 "offlineSeconds": None if agent.connected() or not last else int(time.time() - last),
                                 "inStoreHours": in_store_hours()}, headers={"Cache-Control": "no-store"}))


# ---------------------------------------------------------------- 2.38: new-store profile + Store key (/provision)
import provision  # noqa: E402
provision.mount(app, allow_http=ALLOW_HTTP, client_ip=client_ip, add_fail=add_fail, is_blocked=is_blocked,
                lock_keys=lock_keys, secure=_secure, agent_key_ok=_agent_key_ok, bearer=_bearer,
                agent_key=lambda: AGENT_KEY)

# ---------------------------------------------------------------- 2.1: pairing code for a store's own site (/pair)
import pairing  # noqa: E402
pairing.mount(app, allow_http=ALLOW_HTTP, client_ip=client_ip, add_fail=add_fail, is_blocked=is_blocked,
              lock_keys=lock_keys, secure=_secure, agent_key=lambda: AGENT_KEY, agent=agent)


# ---------------------------------------------------------------- everything else goes to the store PC
@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
async def forward(full_path: str, request: Request):
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    if proto != "https" and not ALLOW_HTTP:
        if request.method in ("GET", "HEAD"):
            return RedirectResponse("https://" + request.headers.get("host", "") + request.url.path, status_code=301)
        return Response("HTTPS only", status_code=400, media_type="text/plain")

    ip = client_ip(request)
    who, ceiling = lock_keys(request, ip)
    if is_blocked(who, ceiling):
        return _secure(Response("Too many failed attempts. Try again in 15 minutes.", status_code=429, media_type="text/plain"))

    path = "/" + full_path
    legacy, set_cookie = False, False
    if path.startswith("/k/"):
        prefix = f"/k/{ACCESS_KEY}"
        if len(ACCESS_KEY) >= 24 and (path == prefix or path.startswith(prefix + "/")):
            path, legacy, set_cookie = path[len(prefix):] or "/", True, True
        else:
            add_fail(who, ceiling)
            return not_found()
    elif len(ACCESS_KEY) >= 24 and secrets.compare_digest(request.cookies.get(COOKIE, ""), ACCESS_KEY):
        legacy = True
    if legacy and not agent.legacy_allowed:
        return _secure(Response("This old phone link is turned off. Pair the phone again: on the store PC open the Setup page "
                                "and scan the new pairing code.", status_code=410, media_type="text/plain"))

    low = path.lower()
    if any("setup" in seg for seg in low.split("/")) or any(low == p or low.startswith(p + "/") or low.startswith(p + "?") for p in BLOCKED_PATHS):
        return _secure(Response("This only works on the store PC itself.", status_code=403, media_type="text/plain"))

    if not agent.connected():
        return _secure(offline())

    body = await request.body()
    if len(body) > MAX_BODY:
        return Response("Upload too big", status_code=413, media_type="text/plain")

    query = request.url.query
    headers = [[k, v] for k, v in request.headers.items() if k.lower() not in HOP]
    headers.append(["x-forwarded-for", ip])
    headers.append(["x-forwarded-proto", "https"])
    headers.append(["x-relay", VERSION])
    if legacy:
        headers.append(["x-relay-legacy", "1"])
    other_cookies = "; ".join(f"{k}={v}" for k, v in request.cookies.items() if k != COOKIE)
    if other_cookies:
        headers.append(["cookie", other_cookies])

    rid = agent.next_id
    agent.next_id = (agent.next_id % 2_000_000_000) + 1
    q: asyncio.Queue = asyncio.Queue()
    agent.pending[rid] = q
    try:
        await agent.deliver({"id": rid, "m": request.method, "p": path + (f"?{query}" if query else ""),
                             "h": headers, "b": base64.b64encode(body).decode() if body else ""})
        first = await asyncio.wait_for(q.get(), timeout=FIRST_BYTE_TIMEOUT)
    except asyncio.TimeoutError:
        agent.pending.pop(rid, None)
        await _cancel(rid)
        return _secure(Response("The store PC took too long to answer.", status_code=504, media_type="text/plain"))
    except Exception:
        agent.pending.pop(rid, None)
        return _secure(offline())

    if first[0] != "start":
        agent.pending.pop(rid, None)
        return _secure(Response(f"Store PC error: {first[1] if len(first) > 1 else ''}", status_code=502, media_type="text/plain"))

    status, resp_headers = first[1], first[2]
    # 2.37: a 403 the store PC marks as a role refusal ("Staff can't change prices") is not a failed login
    refused = any(k.lower() == "x-cs247-refused" for k, _ in resp_headers)
    if status == 401 or (status == 403 and not refused):
        add_fail(who, ceiling)

    out_headers, extra_cookies = {}, []
    for k, v in resp_headers:
        lk = k.lower()
        if lk in ("connection", "keep-alive", "transfer-encoding", "content-length"):
            continue
        if lk == "location" and "://" in v:
            rest = v.split("://", 1)[1]
            v = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
        if lk == "set-cookie":
            extra_cookies.append(v)
            continue
        out_headers[k] = v

    async def stream():
        try:
            while True:
                item = await asyncio.wait_for(q.get(), timeout=FIRST_BYTE_TIMEOUT)
                if item[0] == "chunk":
                    yield item[1]
                else:
                    break
        except (asyncio.TimeoutError, asyncio.CancelledError):
            await _cancel(rid)
            raise
        finally:
            agent.pending.pop(rid, None)

    resp = StreamingResponse(stream(), status_code=status, headers=out_headers)
    for c in extra_cookies:
        resp.raw_headers.append((b"set-cookie", c.encode("latin-1")))
    if set_cookie:
        resp.set_cookie(COOKIE, ACCESS_KEY, max_age=400 * 24 * 3600, httponly=True, secure=True, samesite="lax")
    resp.headers["Cache-Control"] = resp.headers.get("Cache-Control", "no-store")
    return _secure(resp)


async def _cancel(rid):
    try:
        if agent.ws is not None and not agent.polling():
            await agent.send({"t": "cancel", "id": rid})
    except Exception:
        pass
