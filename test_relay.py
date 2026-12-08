"""Relay 2.0 tests (1.x tests kept: the old connector and old phone links must keep working):  python -m unittest test_relay   (needs fastapi, httpx; run from this folder)"""
import base64
import importlib
import json
import os
import sys
import threading
import time
import unittest

AGENT_KEY = "A" * 40
ACCESS_KEY = "k" * 32
os.environ["AGENT_KEY"], os.environ["ACCESS_KEY"] = AGENT_KEY, ACCESS_KEY
os.environ["RELAY_ALLOW_HTTP"] = "1"   # the tests talk plain HTTP to 127.0.0.1
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
relay = importlib.import_module("app")
from fastapi.testclient import TestClient  # noqa: E402

DEV_A = "devA-0123456789abcdef"
DEV_B = "devB-0123456789abcdef"


def fresh():
    relay.fails.clear()
    relay.blocked.clear()
    relay.agent.poll_seen = None
    relay.agent.last_seen = None
    relay.agent.legacy_allowed = True
    relay.agent.hours = None


class Lockout(unittest.TestCase):
    def setUp(self):
        fresh()
        self.c = TestClient(relay.app)

    def bad(self, dev=None, ip=None):
        h = {}
        if dev:
            h["X-Device-Id"] = dev
        if ip:
            h["X-Forwarded-For"] = ip
        return self.c.get("/k/wrong-key-xxxxxxxxxxxx/api/ping", headers=h).status_code

    def test_one_phone_is_blocked_not_the_carrier(self):
        for _ in range(10):
            self.assertEqual(self.bad(DEV_A, "100.64.1.1"), 404)
        self.assertEqual(self.bad(DEV_A, "100.64.1.1"), 429)     # phone A blocked
        self.assertEqual(self.bad(DEV_B, "100.64.1.1"), 404)     # phone B on the same carrier address is not

    def test_address_ceiling_100(self):
        for i in range(100):
            self.bad(f"dev{i:04d}-0123456789abcdef", "100.64.2.2")
        self.assertEqual(self.bad("devNEW-0123456789abcdef", "100.64.2.2"), 429)
        self.assertEqual(self.bad("devNEW-0123456789abcdef", "100.64.2.3"), 404)   # another address is fine

    def test_no_device_id_counts_per_address_like_1_1(self):
        for _ in range(10):
            self.bad(None, "100.64.3.3")
        self.assertEqual(self.bad(None, "100.64.3.3"), 429)

    def test_bad_device_id_is_ignored(self):
        for _ in range(10):
            self.bad("x", "100.64.4.4")                           # too short: counted per address
        self.assertEqual(self.bad(None, "100.64.4.4"), 429)

    def test_health_and_no_key_hints(self):
        self.assertEqual(self.c.get("/healthz").json(), {"ok": True, "relay": relay.VERSION})
        self.assertEqual(relay._hint(AGENT_KEY), "40 characters")
        self.assertNotIn("AA", relay._hint(AGENT_KEY))


class LogMasking(unittest.TestCase):
    def test_keys_never_reach_the_log(self):
        import logging as lg
        rec = lg.LogRecord("uvicorn.access", lg.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d',
                           ("1.2.3.4:5", "GET", f"/k/{ACCESS_KEY}/api/ping", "1.1", 200), None)
        relay._MaskKeys().filter(rec)
        self.assertNotIn(ACCESS_KEY, rec.getMessage())
        self.assertIn("/k/<key>/api/ping", rec.getMessage())
        rec2 = lg.LogRecord("relay", lg.INFO, __file__, 1, "agent %s", (AGENT_KEY,), None)
        relay._MaskKeys().filter(rec2)
        self.assertEqual(rec2.getMessage(), "agent <key>")


class LiveRelay:
    """The relay under a real uvicorn server (one event loop, like on Render) + a real WebSocket 'connector'."""
    def __init__(self):
        import socket
        import uvicorn
        sk = socket.socket(); sk.bind(("127.0.0.1", 0)); self.port = sk.getsockname()[1]; sk.close()
        self.server = uvicorn.Server(uvicorn.Config(relay.app, host="127.0.0.1", port=self.port, log_level="warning"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        deadline = time.time() + 10
        while not self.server.started and time.time() < deadline:
            time.sleep(0.05)
        self.base = f"http://127.0.0.1:{self.port}"

    def connector(self, version="3.0"):
        from websockets.sync.client import connect
        h = {"Authorization": "Bearer " + AGENT_KEY}
        if version:
            h["X-Connector-Version"] = version
        return connect(f"ws://127.0.0.1:{self.port}/agent", additional_headers=h)

    def stop(self):
        self.server.should_exit = True
        self.thread.join(5)


def next_req(ws):
    while True:
        m = json.loads(ws.recv(timeout=10))
        if m.get("t") == "req":
            return m


def answer(ws, m, status, body=b"", extra=()):
    ws.send(json.dumps({"t": "res", "id": m["id"], "s": status, "h": [["content-type", "application/json"], *extra]}))
    if body:
        ws.send(m["id"].to_bytes(4, "big") + body)
    ws.send(json.dumps({"t": "end", "id": m["id"]}))


class Forwarding(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.relay = LiveRelay()

    @classmethod
    def tearDownClass(cls):
        cls.relay.stop()

    def setUp(self):
        fresh()

    def phone(self, path, headers, out):
        import httpx
        r = httpx.get(self.relay.base + path, headers=headers, timeout=20)
        out.append((r.status_code, r.text))

    def test_forwarded_for_is_set_and_spoofing_dropped(self):
        with self.relay.connector() as ws:
            time.sleep(0.2)
            out = []
            t = threading.Thread(target=self.phone, args=(f"/k/{ACCESS_KEY}/api/ping?x=1",
                {"X-Token": "<pin>", "X-Device-Id": DEV_A, "X-Forwarded-For": "203.0.113.9"}, out))
            t.start()
            m = next_req(ws)
            h = {k.lower(): v for k, v in m["h"]}
            self.assertEqual(m["p"], "/api/ping?x=1")                       # /k/<key> removed
            self.assertEqual(h["x-forwarded-for"], "203.0.113.9")          # the phone's address, set by the relay
            self.assertEqual([k.lower() for k, _ in m["h"]].count("x-forwarded-for"), 1)
            self.assertEqual(h["x-device-id"], DEV_A)
            self.assertEqual(h["x-token"], "<pin>")
            answer(ws, m, 200, b'{"ok":true}')
            t.join(10)
            self.assertEqual(out, [(200, '{"ok":true}')])

    def test_store_pc_401_counted_per_device(self):
        with self.relay.connector() as ws:
            time.sleep(0.2)
            for i in range(10):
                out = []
                t = threading.Thread(target=self.phone, args=(f"/k/{ACCESS_KEY}/api/day", {"X-Device-Id": DEV_A}, out))
                t.start()
                answer(ws, next_req(ws), 401)
                t.join(10)
                self.assertEqual(out[0][0], 401)
            out = []
            self.phone(f"/k/{ACCESS_KEY}/api/day", {"X-Device-Id": DEV_A}, out)
            self.assertEqual(out[0][0], 429)                                # this phone is blocked ...
            t = threading.Thread(target=self.phone, args=(f"/k/{ACCESS_KEY}/api/day", {"X-Device-Id": DEV_B}, out))
            t.start()
            answer(ws, next_req(ws), 200, b"{}")                           # ... another phone is not
            t.join(10)
            self.assertEqual(out[1][0], 200)

    def test_role_refusal_not_counted(self):
        # 2.37: a Staff phone tapping a Manager screen gets 403 + X-CS247-Refused every time - never blocked
        with self.relay.connector() as ws:
            time.sleep(0.2)
            for i in range(15):
                out = []
                t = threading.Thread(target=self.phone, args=("/api/pricebook/changes", {"X-Device-Id": DEV_A}, out))
                t.start()
                answer(ws, next_req(ws), 403, b"role", [["X-CS247-Refused", "role"]])
                t.join(10)
                self.assertEqual(out[0][0], 403)


class KeepAlive(unittest.TestCase):
    def setUp(self):
        fresh()
        self.saved = relay.PING_EVERY, relay.SILENT_LIMIT
        relay.PING_EVERY, relay.SILENT_LIMIT = 0.2, 0.7

    def tearDown(self):
        relay.PING_EVERY, relay.SILENT_LIMIT = self.saved

    def test_relay_pings_the_connector(self):
        c = TestClient(relay.app)
        with c.websocket_connect("/agent", headers={"Authorization": "Bearer " + AGENT_KEY, "X-Connector-Version": "3.0"}) as ws:
            m = json.loads(ws.receive_text())
            self.assertEqual(m["t"], "ping")
            ws.send_text(json.dumps({"t": "pong", "at": m["at"]}))
            self.assertEqual(json.loads(ws.receive_text())["t"], "ping")   # still connected after the pong

    def test_silent_3x_connector_is_dropped_old_one_is_not(self):
        self.assertTrue(relay._answers_pings(type("W", (), {"headers": {"x-connector-version": "3.0"}})()))
        self.assertFalse(relay._answers_pings(type("W", (), {"headers": {"x-connector-version": "2.1"}})()))
        self.assertFalse(relay._answers_pings(type("W", (), {"headers": {}})()))
        c = TestClient(relay.app)
        with c.websocket_connect("/agent", headers={"Authorization": "Bearer " + AGENT_KEY}) as ws:   # old connector: no version
            deadline = time.time() + 1.5
            pings = 0
            while time.time() < deadline:
                if json.loads(ws.receive_text())["t"] == "ping":
                    pings += 1                                      # keeps getting pings, never closed
            self.assertGreaterEqual(pings, 3)


class Relay20(unittest.TestCase):
    """2.0: the store PC polls over plain HTTPS; no key in any address; old links marked; HTTPS only."""
    @classmethod
    def setUpClass(cls):
        cls.relay = LiveRelay()

    @classmethod
    def tearDownClass(cls):
        cls.relay.stop()

    def setUp(self):
        fresh()
        import httpx
        self.h = httpx

    def poll(self, key=AGENT_KEY, **info):
        info.setdefault("version", "CStore247 2.36.0")
        info.setdefault("hold", 2)
        return self.h.post(self.relay.base + "/agent/poll", json=info, headers={"Authorization": "Bearer " + key}, timeout=10)

    def reply(self, m, status, body=b"", headers=(("content-type", "application/json"),)):
        hb = base64.b64encode(json.dumps([list(x) for x in headers]).encode()).decode()
        return self.h.post(self.relay.base + f"/agent/reply/{m['id']}", content=body,
                           headers={"Authorization": "Bearer " + AGENT_KEY, "X-Relay-Status": str(status), "X-Relay-Headers": hb}, timeout=10)

    def call(self, path, headers, out, method="GET"):
        r = self.h.request(method, self.relay.base + path, headers=headers, timeout=20)
        out.append((r.status_code, r.text, r.headers))

    def roundtrip(self, path, headers=None, status=200, body=b'{"ok":true}', method="GET"):
        self.poll(hold=0)                                     # connected
        out = []
        t = threading.Thread(target=self.call, args=(path, headers or {}, out, method))
        t.start()
        m = None
        for _ in range(5):
            reqs = self.poll(hold=3).json()["reqs"]
            if reqs:
                m = reqs[0]
                break
        self.assertIsNotNone(m, "the request never reached the store PC")
        self.assertEqual(self.reply(m, status, body).json(), {"ok": True})
        t.join(10)
        return m, out[0]

    def test_poll_needs_the_key_and_the_key_is_never_in_an_address(self):
        self.assertEqual(self.poll(key="wrong" * 10).status_code, 404)
        self.assertEqual(self.poll(key="short").status_code, 404)
        self.assertEqual(self.poll(hold=0).json(), {"relay": relay.VERSION, "reqs": []})

    def test_new_request_needs_no_key_and_is_marked(self):
        m, (code, text, hdr) = self.roundtrip("/api/day?date=2026-11-21", {"X-Device-Key": "dk", "X-Relay": "fake", "X-Relay-Legacy": "1",
                                                                       "Authorization": "Bearer x", "X-Forwarded-For": "1.2.3.4"})
        h = {k.lower(): v for k, v in m["h"]}
        self.assertEqual((code, text), (200, '{"ok":true}'))
        self.assertEqual(m["p"], "/api/day?date=2026-11-21")
        self.assertEqual(h["x-relay"], relay.VERSION)                 # set here, the caller's own dropped
        self.assertNotIn("x-relay-legacy", h)                 # a forged legacy mark is dropped
        self.assertNotIn("authorization", h)
        self.assertEqual(h["x-device-key"], "dk")
        self.assertEqual(h["x-forwarded-proto"], "https")
        self.assertEqual(hdr["strict-transport-security"], "max-age=31536000")

    def test_old_link_still_works_and_is_marked_until_blocked(self):
        m, (code, _, _) = self.roundtrip(f"/k/{ACCESS_KEY}/api/ping")
        h = {k.lower(): v for k, v in m["h"]}
        self.assertEqual((code, m["p"], h.get("x-relay-legacy")), (200, "/api/ping", "1"))
        self.poll(hold=0, legacyAllowed=False)                # the Setup switch: blocked
        r = self.h.get(self.relay.base + f"/k/{ACCESS_KEY}/api/ping", timeout=10)
        self.assertEqual(r.status_code, 410)
        self.assertNotIn(ACCESS_KEY, r.text)

    def test_setup_and_raw_files_never_pass(self):
        self.poll(hold=0)
        for p in ("/setup", "/api/setup", "/api/setup/pair", "/SETUP", "/api/pricebook/file?name=x", "/api/close/pdi?date=2026-11-21",
                  "/api/camera/calib-img?id=1", f"/k/{ACCESS_KEY}/setup"):
            self.assertEqual(self.h.get(self.relay.base + p, timeout=10).status_code, 403, p)

    def test_offline_answer_for_the_phone(self):
        relay.agent.poll_seen = time.time() - 700
        relay.agent.hours = {"open": "00:00", "close": "23:59", "utcOffsetMin": 0}
        r = self.h.get(self.relay.base + "/api/alerts", timeout=10)
        j = r.json()
        self.assertEqual((r.status_code, j["error"], j["inStoreHours"]), (503, "store_offline", True))
        self.assertGreaterEqual(j["offlineSeconds"], 699)
        s = self.h.get(self.relay.base + "/relay-status", timeout=10).json()
        self.assertFalse(s["store_connected"])

    def test_streams_a_big_answer_and_cookies(self):
        big = b"x" * (3 * 1024 * 1024)
        self.poll(hold=0)
        out = []
        t = threading.Thread(target=self.call, args=("/api/camera/clip?id=1", {}, out))
        t.start()
        m = None
        for _ in range(5):
            reqs = self.poll(hold=3).json()["reqs"]
            if reqs:
                m = reqs[0]
                break
        self.reply(m, 200, big, headers=(("content-type", "video/mp4"), ("set-cookie", "cs247_session=abc; Secure; HttpOnly; SameSite=Strict")))
        t.join(20)
        code, text, hdr = out[0]
        self.assertEqual((code, len(text)), (200, len(big)))
        self.assertIn("SameSite=Strict", hdr["set-cookie"])

    def test_http_is_refused_on_render(self):
        relay.ALLOW_HTTP = False
        try:
            c = TestClient(relay.app, base_url="http://relay.example")
            r = c.get("/backoffice", follow_redirects=False)
            self.assertEqual((r.status_code, r.headers["location"]), (301, "https://relay.example/backoffice"))
            self.assertEqual(c.post("/api/login", json={"pin": "1"}).status_code, 400)
        finally:
            relay.ALLOW_HTTP = True

    def test_store_hours_with_offset_and_midnight(self):
        from datetime import datetime, timezone
        relay.agent.hours = {"open": "06:00", "close": "21:00", "utcOffsetMin": -360}
        self.assertTrue(relay.in_store_hours(datetime(2026, 11, 30, 14, 0, tzinfo=timezone.utc)))    # 8:00 local
        self.assertFalse(relay.in_store_hours(datetime(2026, 11, 30, 4, 0, tzinfo=timezone.utc)))    # 22:00 local
        relay.agent.hours = {"open": "18:00", "close": "02:00", "utcOffsetMin": 0}
        self.assertTrue(relay.in_store_hours(datetime(2026, 11, 30, 1, 0, tzinfo=timezone.utc)))


if __name__ == "__main__":
    unittest.main()


class LogMasking(unittest.TestCase):
    def test_no_query_string_or_key_in_logs(self):
        # 2.38.1: a one-time camera link (?k=...) and any other query never reach the log
        import logging as _l
        rec = _l.LogRecord("uvicorn.access", _l.INFO, __file__, 1, '%s - "%s %s HTTP/1.1" %d', ("1.2.3.4", "GET", "/camera?time=2026&k=" + "a" * 32, 302), None)
        relay._MaskKeys().filter(rec)
        msg = rec.getMessage()
        self.assertNotIn("a" * 32, msg)
        self.assertIn("/camera?<query hidden>", msg)
        rec = _l.LogRecord("uvicorn.access", _l.INFO, __file__, 1, "GET /k/%s/api/day", (ACCESS_KEY,), None)
        relay._MaskKeys().filter(rec)
        self.assertNotIn(ACCESS_KEY, rec.getMessage())
