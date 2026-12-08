"""2.1 /pair tests:  python -m unittest test_pair   (run from this folder)"""
import importlib
import os
import sys
import time
import unittest

os.environ["AGENT_KEY"], os.environ["ACCESS_KEY"] = "A" * 40, "k" * 32   # the same as test_relay (one module, all files)
os.environ["RELAY_ALLOW_HTTP"] = "1"
os.environ["PAIR_PASSWORD"] = "pair-password-1234"
os.environ["RENDER_EXTERNAL_URL"] = "https://store-test.onrender.com"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
relay = importlib.import_module("app")
import pairing  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


class Pair(unittest.TestCase):
    def setUp(self):
        relay.fails.clear()
        relay.blocked.clear()
        relay.app.state.pair["fails"].clear()
        relay.app.state.pair["blocked"].clear()
        relay.agent.poll_seen = relay.agent.last_seen = None
        relay.agent.ws = None
        self.c = TestClient(relay.app)

    def test_code_round_trip_and_typos(self):
        for key in ["A" * 40, "qT9+/x=Zk0Lp2mNvB4rS8uW1yE6hJcXaFgDsKe3oPi0=", "x" * 44]:
            code = pairing.make_code("https://store-test.onrender.com/", key)
            self.assertTrue(code.startswith("CS247-"))
            self.assertEqual(pairing.read_code(code), ("https://store-test.onrender.com", key))
            self.assertEqual(pairing.read_code("  " + code.lower()[:30] + "\n" + code.lower()[30:] + " "), ("https://store-test.onrender.com", key))
            bad = code[:10] + ("B" if code[10] != "B" else "C") + code[11:]
            self.assertIsNone(pairing.read_code(bad))
        self.assertIsNone(pairing.read_code("hello"))
        self.assertIsNone(pairing.read_code("CS247-"))

    def test_page_needs_the_password_and_locks(self):
        r = self.c.get("/pair")
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("A" * 40, r.text)
        self.assertIn("no-store", r.headers["cache-control"])
        for i in range(5):
            r = self.c.post("/pair/show", json={"password": "wrong"})
            self.assertEqual(r.status_code, 403)
            self.assertNotIn("A" * 40, r.text)
        r = self.c.post("/pair/show", json={"password": "pair-password-1234"})
        self.assertEqual(r.status_code, 429)   # locked even with the right password

    def test_code_shown_then_masked_after_pairing(self):
        r = self.c.post("/pair/show", json={"password": "pair-password-1234"})
        self.assertEqual(r.status_code, 200)
        d = r.json()
        self.assertFalse(d["paired"])
        self.assertIn("service", d)
        self.assertEqual(pairing.read_code(d["code"]), ("https://store-test.onrender.com", "A" * 40))
        relay.agent.poll_seen = time.time()                    # the store PC connected
        d = self.c.post("/pair/show", json={"password": "pair-password-1234"}).json()
        self.assertEqual(d, {"paired": True, "last4": "AAAA"})

    def test_check_key(self):
        self.assertEqual(self.c.get("/pair/check", headers={"Authorization": "Bearer " + "A" * 40}).status_code, 200)
        self.assertEqual(self.c.get("/pair/check", headers={"Authorization": "Bearer " + "B" * 40}).status_code, 401)
        self.assertEqual(self.c.get("/pair/check").status_code, 401)

    def test_answered_here_not_by_the_store_pc(self):
        paths = [r.path for r in relay.app.routes]
        for p in ("/pair", "/pair/show", "/pair/check"):
            self.assertLess(paths.index(p), paths.index("/{full_path:path}"))

    def test_off_without_password(self):
        old = os.environ.pop("PAIR_PASSWORD")
        try:
            self.assertIn('if ("0" !== "1")', self.c.get("/pair").text)
            self.assertEqual(self.c.post("/pair/show", json={"password": ""}).status_code, 403)
        finally:
            os.environ["PAIR_PASSWORD"] = old


if __name__ == "__main__":
    unittest.main()
