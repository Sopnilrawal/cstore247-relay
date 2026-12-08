"""2.38 /provision tests:  python -m unittest test_provision   (run from this folder)"""
import hashlib
import importlib
import json
import os
import sys
import time
import unittest

os.environ["AGENT_KEY"], os.environ["ACCESS_KEY"] = "A" * 40, "k" * 32   # the same as test_relay (one module, both files)
os.environ["RELAY_ALLOW_HTTP"] = "1"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
relay = importlib.import_module("app")
from fastapi.testclient import TestClient  # noqa: E402

PW = "provision-password-123"
SECRET = "7K3MQ9WX2HDPVT6R"
TOKEN = hashlib.sha256(("cs247-claim:" + SECRET).encode()).hexdigest()


def blob(id_="profile-0001", expires=None, token=TOKEN):
    return {"v": 1, "id": id_, "salt": "c2FsdA==", "iv": "aXY=", "ct": "Y2lwaGVy",
            "verifier": hashlib.sha256(token.encode()).hexdigest(), "expires": expires or int(time.time()) + 3600}


class Provision(unittest.TestCase):
    def setUp(self):
        relay.fails.clear()
        relay.blocked.clear()
        p = relay.app.state.provision
        p.pending, p.claimed, p.sessions, p.pw_fails, p.pw_blocked = None, set(), {}, {}, {}
        os.environ["PROVISION_PASSWORD"] = PW
        os.environ.pop("STORE_PROFILE", None)
        self.c = TestClient(relay.app, base_url="https://mainst.onrender.com")

    def login(self):
        r = self.c.post("/provision/login", json={"password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["csrf"]

    def test_off_without_password(self):
        os.environ["PROVISION_PASSWORD"] = "short"
        self.assertIn('if ("0"==="1")', self.c.get("/provision").text)                        # page shows "setup is off"
        self.assertEqual(self.c.post("/provision/login", json={"password": "short"}).status_code, 403)

    def test_password_lockout(self):
        for i in range(5):
            self.assertEqual(self.c.post("/provision/login", json={"password": "wrong-%d" % i}).status_code, 403)
        self.assertEqual(self.c.post("/provision/login", json={"password": PW}).status_code, 429)

    def test_save_needs_login_and_csrf(self):
        self.assertEqual(self.c.post("/provision/save", json=blob()).status_code, 401)
        self.login()
        self.assertEqual(self.c.post("/provision/save", json=blob()).status_code, 401)          # no CSRF header
        csrf = self.login()
        self.assertEqual(self.c.post("/provision/save", json=blob(), headers={"X-CSRF": csrf}).status_code, 200)
        bad = blob()
        bad["expires"] = int(time.time()) + 30 * 86400                                          # more than 7 days
        self.assertEqual(self.c.post("/provision/save", json=bad, headers={"X-CSRF": csrf}).status_code, 400)

    def test_claim_once_with_the_right_token(self):
        csrf = self.login()
        self.c.post("/provision/save", json=blob(), headers={"X-CSRF": csrf})
        pc = TestClient(relay.app, base_url="https://mainst.onrender.com")
        self.assertEqual(pc.post("/provision/claim", json={"token": "0" * 64}).status_code, 404)
        r = pc.post("/provision/claim", json={"token": TOKEN})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["agentKey"], relay.AGENT_KEY)
        self.assertEqual(r.json()["profile"]["ct"], "Y2lwaGVy")
        self.assertEqual(pc.post("/provision/claim", json={"token": TOKEN}).status_code, 404)    # once only
        self.assertFalse(self.c.get("/provision/status").json()["pending"])

    def test_render_copy_survives_a_restart_and_expires(self):
        os.environ["STORE_PROFILE"] = json.dumps(blob("profile-render"))                         # memory is empty
        st = self.c.get("/provision/status")
        self.assertEqual(st.status_code, 401)
        self.login()
        self.assertTrue(self.c.get("/provision/status").json()["pending"])
        r = self.c.post("/provision/claim", json={"token": TOKEN})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(self.c.get("/provision/status").json()["renderHasOld"])                  # "remove it"
        os.environ["STORE_PROFILE"] = json.dumps(blob("profile-old", expires=int(time.time()) - 5))
        self.assertEqual(self.c.post("/provision/claim", json={"token": TOKEN}).status_code, 404)

    def test_wrong_keys_lock_out(self):
        for i in range(10):
            self.c.post("/provision/claim", json={"token": "%064x" % i})
        self.assertEqual(self.c.post("/provision/claim", json={"token": TOKEN}).status_code, 429)

    def test_leftover_needs_the_store_pc_key(self):
        self.assertEqual(self.c.get("/provision/leftover").status_code, 401)
        os.environ["STORE_PROFILE"] = json.dumps(blob())
        r = self.c.get("/provision/leftover", headers={"Authorization": "Bearer " + relay.AGENT_KEY})
        self.assertTrue(r.json()["storeProfileInRender"])


if __name__ == "__main__":
    unittest.main()
