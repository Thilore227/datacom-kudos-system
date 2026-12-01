"""Executable acceptance tests: isolated SQLite databases and real HTTP requests."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import logging
from pathlib import Path
import tempfile
import threading
import unittest

from app import Store, Problem, digest, hash_password, verify_password, make_server


class KudosTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.now = 1800000000
        self.store = Store(Path(self.temp.name) / "test.db", "test-only-key-not-for-deployment", lambda: self.now)
        self.password = "Fictional-test-password-2026"
        self.alice_id = self.store.create_user("Alice Example", "alice@example.test", self.password)
        self.bob_id = self.store.create_user("Bob Example", "bob@example.test", self.password)
        self.admin_id = self.store.create_user("Admin Example", "admin@example.test", self.password, "admin")
        self.token, self.session = self.store.login("alice@example.test", self.password, "test")
        self.admin_token, self.admin_session = self.store.login("admin@example.test", self.password, "test")
        self.alice, self.admin = self.session["user"], self.admin_session["user"]
        self.server = make_server(self.store, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp.cleanup()

    def request(self, path, method="GET", data=None, actor="alice", headers=None, raw=None):
        h = {"Origin": self.server.origin}
        if actor:
            token, session = (self.admin_token, self.admin_session) if actor == "admin" else (self.token, self.session)
            h.update({"Cookie": "kudos_session=" + token, "X-CSRF-Token": session["csrf_token"]})
        body = raw
        if data is not None:
            body = json.dumps(data).encode()
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        conn.request(method, path, body=body, headers=h)
        response = conn.getresponse()
        content = response.read()
        parsed = json.loads(content) if "application/json" in response.getheader("Content-Type", "") else content
        result = response.status, parsed, dict(response.getheaders())
        conn.close()
        return result

    def create(self, message="Thanks for helping!", recipient=None):
        return self.store.create_kudos(self.alice, recipient or self.bob_id, message)["id"]

    def assertProblem(self, code, function, *args):
        with self.assertRaises(Problem) as ctx:
            function(*args)
        self.assertEqual(ctx.exception.status, code)

    def test_password_hashes_are_salted_and_verified(self):
        a, b = hash_password(self.password), hash_password(self.password)
        self.assertNotEqual(a, b)
        self.assertNotIn(self.password, a)
        self.assertTrue(verify_password(self.password, a))
        self.assertFalse(verify_password("incorrect", a))

    def test_login_cookie_and_no_password_exposure(self):
        status, body, headers = self.request("/api/login", "POST", {"email":" ALICE@example.test ","password":self.password}, actor=None)
        self.assertEqual(status, 200)
        self.assertEqual(body["user"]["role"], "employee")
        self.assertNotIn("password", json.dumps(body))
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        self.assertIn("SameSite=Strict", headers["Set-Cookie"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        token = headers["Set-Cookie"].split(";", 1)[0].split("=", 1)[1]
        with self.store.db() as db:
            self.assertIsNone(db.execute("SELECT 1 FROM sessions WHERE token_hash=?", (token,)).fetchone())
            self.assertIsNotNone(db.execute("SELECT 1 FROM sessions WHERE token_hash=?", (digest(token),)).fetchone())

    def test_login_generic_error_inactive_and_throttle(self):
        for email in ("alice@example.test", "missing@example.test"):
            status, body, _ = self.request("/api/login", "POST", {"email":email,"password":"wrong"}, actor=None)
            self.assertEqual(status, 401)
            self.assertEqual(body["error"]["message"], "Invalid email or password.")
        with self.store.db(True) as db:
            db.execute("UPDATE users SET is_active=0 WHERE id=?", (self.bob_id,))
        self.assertProblem(401, self.store.login, "bob@example.test", self.password, "other")
        for _ in range(10):
            self.assertProblem(401, self.store.login, "absent@example.test", "wrong", "other")
        self.assertProblem(429, self.store.login, "absent@example.test", "wrong", "other")
        self.now += 901
        self.assertProblem(401, self.store.login, "absent@example.test", "wrong", "other")

    def test_client_login_throttle(self):
        with self.store.db(True) as db:
            db.executemany("INSERT INTO login_attempts(account_key,client_key,created_at) VALUES(?,?,?)",
                           [(digest(str(i)),digest("127.0.0.1"),self.now) for i in range(50)])
        status, _, headers = self.request("/api/login", "POST", {"email":"new@example.test","password":"wrong"}, actor=None)
        self.assertEqual(status, 429)
        self.assertEqual(headers["Retry-After"], "900")

    def test_authentication_expiry_logout_and_deactivation(self):
        self.assertEqual(self.request("/api/kudos", actor=None)[0], 401)
        self.assertEqual(self.request("/api/me")[0], 200)
        self.now += 28800
        self.assertEqual(self.request("/api/me")[0], 401)
        self.token, self.session = self.store.login("alice@example.test", self.password, "test")
        self.assertEqual(self.request("/api/logout", "POST", {})[0], 200)
        self.assertEqual(self.request("/api/me")[0], 401)
        self.token, self.session = self.store.login("alice@example.test", self.password, "test")
        with self.store.db(True) as db:
            db.execute("UPDATE users SET is_active=0 WHERE id=?", (self.alice_id,))
        self.assertEqual(self.request("/api/me")[0], 401)

    def test_current_role_checked_each_request(self):
        self.assertEqual(self.request("/api/admin/kudos", actor="admin")[0], 200)
        with self.store.db(True) as db:
            db.execute("UPDATE users SET role='employee' WHERE id=?", (self.admin_id,))
        self.assertEqual(self.request("/api/admin/kudos", actor="admin")[0], 403)

    def test_colleagues_and_invalid_recipients(self):
        status, body, _ = self.request("/api/users")
        self.assertEqual(status, 200)
        self.assertEqual([r["name"] for r in body["items"]], ["Admin Example", "Bob Example"])
        with self.store.db(True) as db:
            db.execute("UPDATE users SET is_active=0 WHERE id=?", (self.bob_id,))
        self.assertEqual(len(self.request("/api/users")[1]["items"]), 1)
        for recipient in (self.alice_id, self.bob_id, 999, 0, True, "2", 2**80):
            with self.subTest(recipient=recipient):
                self.assertEqual(self.request("/api/kudos", "POST", {"recipient_id":recipient,"message":"Thanks"})[0], 422)

    def test_create_persistence_whitespace_and_unicode(self):
        status, body, _ = self.request("/api/kudos", "POST", {"recipient_id":self.bob_id,"message":"  Thanks 🌟  "})
        self.assertEqual(status, 201)
        with self.store.db() as db:
            row = db.execute("SELECT * FROM kudos WHERE id=?", (body["id"],)).fetchone()
            self.assertEqual(row["message"], "Thanks 🌟")
            self.assertEqual(row["sender_id"], self.alice_id)
            self.assertEqual(row["is_visible"], 1)
            self.assertEqual(row["created_at"], self.now)

    def test_message_boundaries_and_forged_sender(self):
        for message in ("", "   ", "x"*501, None, 1, "a\x00b", "\ud800"):
            self.assertEqual(self.request("/api/kudos", "POST", {"recipient_id":self.bob_id,"message":message})[0], 422)
        self.assertEqual(self.request("/api/kudos", "POST", {"recipient_id":self.bob_id,"message":"🌟"*500})[0], 201)
        self.assertEqual(self.request("/api/kudos", "POST", {"recipient_id":self.bob_id,"message":"Hello","sender_id":self.admin_id})[0], 422)

    def test_duplicate_window_and_rate_window(self):
        self.create()
        self.assertProblem(409, self.create, "  Thanks for helping!  ")
        self.now += 300
        self.create()
        for i in range(4):
            self.create(f"Message {i}")
        self.assertProblem(429, self.create, "One too many")
        self.now += 60
        self.create("One too many")

    def test_parallel_duplicate_is_atomic(self):
        def attempt(_):
            try:
                self.create("Concurrent thank you")
                return 201
            except Problem as exc:
                return exc.status
        with ThreadPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(attempt, range(6)))
        self.assertEqual(outcomes.count(201), 1)
        self.assertEqual(outcomes.count(409), 5)

    def test_parallel_rate_limit_is_atomic(self):
        def attempt(i):
            try:
                self.create(f"Concurrent {i}")
                return 201
            except Problem as exc:
                return exc.status
        with ThreadPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(attempt, range(6)))
        self.assertEqual(outcomes.count(201), 5)
        self.assertEqual(outcomes.count(429), 1)

    def test_pagination_newest_first_and_empty(self):
        self.assertEqual(self.request("/api/kudos")[1], {"items":[],"next_cursor":None})
        ids = [self.create(f"Thank you {i}") for i in range(5)]
        page = self.request("/api/kudos?limit=2")[1]
        seen = [i["id"] for i in page["items"]]
        while page["next_cursor"]:
            page = self.request(f"/api/kudos?limit=2&before={page['next_cursor']}")[1]
            seen += [i["id"] for i in page["items"]]
        self.assertEqual(seen, ids[::-1])
        for q in ("limit=0","limit=51","limit=x","before=-1","limit=2&limit=3","limit=", "before=99999999999999999999999", "other=1"):
            self.assertEqual(self.request("/api/kudos?"+q)[0],400)

    def test_admin_only_all_routes(self):
        kid = self.create()
        for path, method, data in [("/api/admin/kudos","GET",None),("/api/admin/audit","GET",None),
                                   (f"/api/admin/kudos/{kid}","PATCH",{"action":"hide","reason":"Review"}),
                                   (f"/api/admin/kudos/{kid}","DELETE",{"reason":"Review"})]:
            self.assertEqual(self.request(path,method,data)[0],403)
        self.assertEqual(len(self.request("/api/kudos")[1]["items"]),1)

    def test_hide_restore_delete_and_audit(self):
        kid = self.create()
        path=f"/api/admin/kudos/{kid}"
        self.assertEqual(self.request(path,"PATCH",{"action":"hide","reason":"Off-topic"},"admin")[0],200)
        self.assertEqual(self.request("/api/kudos")[1]["items"],[])
        row=self.request("/api/admin/kudos",actor="admin")[1]["items"][0]
        self.assertEqual(row["is_visible"],0)
        self.assertEqual(row["moderated_by"],self.admin_id)
        self.assertEqual(self.request(path,"PATCH",{"action":"hide","reason":"Again"},"admin")[0],409)
        self.assertEqual(self.request(path,"PATCH",{"action":"restore","reason":"Reviewed"},"admin")[0],200)
        self.assertEqual(len(self.request("/api/kudos")[1]["items"]),1)
        self.assertNotIn("reason_for_moderation",self.request("/api/kudos")[1]["items"][0])
        self.assertEqual(self.request(path,"DELETE",{"reason":"Remove"},"admin")[0],200)
        self.assertEqual(self.request("/api/kudos")[1]["items"],[])
        self.assertEqual(self.request(path,"DELETE",{"reason":"Again"},"admin")[0],404)
        history=self.request("/api/admin/audit",actor="admin")[1]["items"]
        self.assertEqual([r["action"] for r in history],["delete","restore","hide"])
        self.assertNotIn("Thanks for helping!",json.dumps(history))
        self.assertProblem(409,self.create)
        with self.store.db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM kudos").fetchone()[0],0)
            self.assertNotIn("Thanks for helping!",str([tuple(r) for r in db.execute("SELECT * FROM submission_events")]))

    def test_deletion_does_not_reset_rate_limit(self):
        ids=[self.create(f"Thank you {i}") for i in range(5)]
        for kid in ids:
            self.store.moderate(self.admin,kid,"delete","Testing")
        self.assertProblem(429,self.create,"New content")

    def test_moderation_validation_and_atomic_audit(self):
        kid=self.create()
        for action,reason,code in [("delete","valid",422),("hide"," ",422),("hide","x"*301,422),("other","valid",422)]:
            self.assertEqual(self.request(f"/api/admin/kudos/{kid}","PATCH",{"action":action,"reason":reason},"admin")[0],code)
        self.assertEqual(self.request("/api/admin/kudos/999","PATCH",{"action":"hide","reason":"valid"},"admin")[0],404)
        self.assertEqual(self.request("/api/admin/audit",actor="admin")[1]["items"],[])
        with self.store.db(True) as db:
            db.execute("CREATE TRIGGER reject_audit BEFORE INSERT ON moderation_events BEGIN SELECT RAISE(ABORT,'test rejection'); END")
        import sqlite3
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.moderate(self.admin,kid,"hide","valid")
        self.assertEqual(len(self.request("/api/kudos")[1]["items"]),1)

    def test_csrf_and_origin_enforced(self):
        body={"recipient_id":self.bob_id,"message":"Hello"}
        for headers in ({"X-CSRF-Token":""},{"X-CSRF-Token":"wrong"},{"Origin":"https://attacker.example"},{"Origin":""}):
            self.assertEqual(self.request("/api/kudos","POST",body,headers=headers)[0],403)
        self.assertEqual(self.request("/api/login","POST",{"email":"alice@example.test","password":self.password},actor=None,headers={"Origin":"https://attacker.example"})[0],403)
        self.assertEqual(self.request("/api/kudos")[1]["items"],[])

    def test_malformed_body_content_type_size_and_routes(self):
        self.assertEqual(self.request("/api/kudos","POST",raw=b"{",headers={"Content-Type":"application/json"})[0],400)
        self.assertEqual(self.request("/api/kudos","POST",raw=b"[]",headers={"Content-Type":"application/json"})[0],400)
        self.assertEqual(self.request("/api/kudos","POST",raw=b"{}",headers={"Content-Type":"text/plain"})[0],415)
        self.assertEqual(self.request("/api/kudos","POST",raw=b" "*16385,headers={"Content-Type":"application/json"})[0],413)
        self.assertEqual(self.request("/api/kudos","PUT",{})[0],405)
        for path in ("/api/kudos/1", "/../app.py", "/data/kudos.db", "/not-found"):
            self.assertEqual(self.request(path)[0],404)

    def test_sql_and_html_are_plain_text(self):
        message="<img src=x onerror=alert(1)> '; DROP TABLE users; --"
        self.create(message)
        self.assertEqual(self.request("/api/kudos")[1]["items"][0]["message"],message)
        self.assertEqual(len(self.request("/api/users")[1]["items"]),2)
        script=(Path(__file__).parent/"static/app.js").read_text()
        self.assertIn("textContent",script)
        self.assertNotIn("innerHTML",script)

    def test_static_security_headers_and_secure_cookie(self):
        for path in ("/","/app.js","/style.css"):
            status,_,headers=self.request(path,actor=None)
            self.assertEqual(status,200)
            self.assertIn("frame-ancestors 'none'",headers["Content-Security-Policy"])
            self.assertEqual(headers["X-Content-Type-Options"],"nosniff")
        self.server.secure=True
        response=self.request("/api/login","POST",{"email":"alice@example.test","password":self.password},actor=None)
        self.assertIn("; Secure",response[2]["Set-Cookie"])


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    unittest.main(verbosity=2)
