"""Kudos: a spec-driven, standard-library learning application (Python 3.12+)."""
import argparse
from contextlib import contextmanager
import getpass
import hashlib
import hmac
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent
LOG = logging.getLogger("kudos")


class Problem(Exception):
    def __init__(self, status, code, message):
        self.status, self.code, self.message = status, code, message
        super().__init__(message)


def fail(status, code, message):
    raise Problem(status, code, message)


def text(value, maximum, label):
    if not isinstance(value, str):
        fail(422, "validation", f"{label} must be text.")
    value = value.strip()
    if not 1 <= len(value) <= maximum or "\x00" in value:
        fail(422, "validation", f"{label} must contain 1–{maximum} characters and no NUL.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        fail(422, "validation", f"{label} contains invalid Unicode.")
    return value


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    derived = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1)
    return salt + ":" + derived.hex()


def verify_password(password, stored):
    return hmac.compare_digest(hash_password(password, stored.split(":")[0]), stored)


class Store:
    def __init__(self, path, secret, clock=time.time):
        self.path, self.secret, self.clock = str(path), secret.encode(), clock
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.db() as db:
            db.executescript((ROOT / "schema.sql").read_text())
        # Equal-cost password check for an unknown account; never a usable account.
        self.dummy_hash = hash_password(secrets.token_urlsafe(32))

    @contextmanager
    def db(self, write=False):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            if write:
                db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def now(self):
        return int(self.clock())

    def create_user(self, name, email, password, role="employee"):
        name, email = text(name, 100, "Name"), text(email, 254, "Email").lower()
        if "@" not in email or role not in ("employee", "admin") or not 12 <= len(password) <= 256:
            fail(422, "validation", "Use a valid email, role, and a password of 12–256 characters.")
        password_hash = hash_password(password)
        with self.db(True) as db:
            return db.execute("INSERT INTO users(name,email,password_hash,role,created_at) VALUES(?,?,?,?,?)",
                              (name, email, password_hash, role, self.now())).lastrowid

    @staticmethod
    def public_user(row):
        return {key: row[key] for key in ("id", "name", "email", "role")}

    def login(self, email, password, client):
        email = text(email, 254, "Email").lower()
        if not isinstance(password, str) or not 1 <= len(password) <= 256:
            fail(401, "credentials", "Invalid email or password.")
        # Reject unpaired surrogates without revealing whether an account exists.
        try:
            password.encode("utf-8")
        except UnicodeEncodeError:
            fail(401, "credentials", "Invalid email or password.")
        now = self.now()
        with self.db(True) as db:
            db.execute("DELETE FROM login_attempts WHERE created_at<=?", (now - 900,))
            count = db.execute("SELECT count(*) FROM login_attempts WHERE account_key=?", (digest(email),)).fetchone()[0]
            ip_count = db.execute("SELECT count(*) FROM login_attempts WHERE client_key=?", (digest(client),)).fetchone()[0]
            if count >= 10 or ip_count >= 50:
                fail(429, "login_rate", "Too many login attempts. Try again in 15 minutes.")
            db.execute("INSERT INTO login_attempts(account_key,client_key,created_at) VALUES(?,?,?)",
                       (digest(email), digest(client), now))
            user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            valid = verify_password(password, user["password_hash"] if user else self.dummy_hash)
            if valid and user and user["is_active"]:
                token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
                db.execute("DELETE FROM sessions WHERE expires_at<=?", (now,))
                db.execute("INSERT INTO sessions VALUES(?,?,?,?)", (digest(token), user["id"], csrf, now + 28800))
                result = (token, {"user": self.public_user(user), "csrf_token": csrf})
            else:
                result = None
        # Raise only AFTER committing the failed-attempt counter.
        if result is None:
            fail(401, "credentials", "Invalid email or password.")
        return result

    def session(self, token):
        with self.db() as db:
            row = db.execute("SELECT u.*,s.csrf_token FROM sessions s JOIN users u ON u.id=s.user_id "
                             "WHERE s.token_hash=? AND s.expires_at>? AND u.is_active=1", (digest(token), self.now())).fetchone()
            if row is None:
                fail(401, "authentication", "Please sign in.")
            return {"user": self.public_user(row), "csrf_token": row["csrf_token"]}

    @staticmethod
    def admin(user):
        if user["role"] != "admin":
            fail(403, "authorization", "Administrator access is required.")

    def logout(self, token):
        with self.db(True) as db:
            db.execute("DELETE FROM sessions WHERE token_hash=?", (digest(token),))

    def users(self, user):
        with self.db() as db:
            return {"items": [dict(r) for r in db.execute(
                "SELECT id,name FROM users WHERE is_active=1 AND id<>? ORDER BY name COLLATE NOCASE,id", (user["id"],))]}

    def create_kudos(self, user, recipient, message):
        message = text(message, 500, "Message")
        if type(recipient) is not int or not 0 < recipient < 2**63 or recipient == user["id"]:
            fail(422, "recipient", "Choose another active colleague.")
        now = self.now()
        key = hmac.new(self.secret, message.encode(), hashlib.sha256).hexdigest()
        with self.db(True) as db:
            if not db.execute("SELECT 1 FROM users WHERE id=? AND is_active=1", (recipient,)).fetchone():
                fail(422, "recipient", "Choose another active colleague.")
            db.execute("DELETE FROM submission_events WHERE created_at<=?", (now - 300,))
            if db.execute("SELECT 1 FROM submission_events WHERE sender_id=? AND recipient_id=? AND message_digest=?",
                          (user["id"], recipient, key)).fetchone():
                fail(409, "duplicate", "This kudos was already submitted in the last five minutes.")
            count = db.execute("SELECT count(*) FROM submission_events WHERE sender_id=? AND created_at>?",
                               (user["id"], now - 60)).fetchone()[0]
            if count >= 5:
                fail(429, "submission_rate", "Please wait a minute before sending more kudos.")
            kid = db.execute("INSERT INTO kudos(sender_id,recipient_id,message,created_at) VALUES(?,?,?,?)",
                             (user["id"], recipient, message, now)).lastrowid
            db.execute("INSERT INTO submission_events(sender_id,recipient_id,message_digest,created_at) VALUES(?,?,?,?)",
                       (user["id"], recipient, key, now))
            return {"id": kid}

    def feed(self, user, before, limit, admin=False, audit=False):
        if admin or audit:
            self.admin(user)
        with self.db() as db:
            if audit:
                sql = "SELECT e.*,u.name AS actor FROM moderation_events e JOIN users u ON u.id=e.actor_id WHERE e.id<? ORDER BY e.id DESC LIMIT ?"
            else:
                columns = "k.id,k.message,k.created_at,s.name AS sender,r.name AS recipient"
                if admin:
                    columns += ",k.is_visible,k.moderated_by,k.moderated_at,k.reason_for_moderation"
                sql = f"SELECT {columns} FROM kudos k JOIN users s ON s.id=k.sender_id JOIN users r ON r.id=k.recipient_id WHERE k.id<?"
                if not admin:
                    sql += " AND k.is_visible=1"
                sql += " ORDER BY k.id DESC LIMIT ?"
            rows = [dict(r) for r in db.execute(sql, (before, limit + 1))]
            return {"items": rows[:limit], "next_cursor": rows[limit - 1]["id"] if len(rows) > limit else None}

    def moderate(self, user, kid, action, reason):
        self.admin(user)
        reason = text(reason, 300, "Reason")
        if action not in ("hide", "restore", "delete"):
            fail(422, "action", "Choose hide or restore.")
        with self.db(True) as db:
            row = db.execute("SELECT is_visible FROM kudos WHERE id=?", (kid,)).fetchone()
            if row is None:
                fail(404, "not_found", "Kudos no longer exists.")
            if action != "delete" and row["is_visible"] == int(action == "restore"):
                fail(409, "transition", "Kudos is already in that state.")
            now = self.now()
            if action == "delete":
                db.execute("DELETE FROM kudos WHERE id=?", (kid,))
            else:
                db.execute("UPDATE kudos SET is_visible=?,moderated_by=?,moderated_at=?,reason_for_moderation=? WHERE id=?",
                           (int(action == "restore"), user["id"], now, reason, kid))
            db.execute("INSERT INTO moderation_events(kudos_id,actor_id,action,reason,created_at) VALUES(?,?,?,?,?)",
                       (kid, user["id"], action, reason, now))
        return {"ok": True}


class Handler(BaseHTTPRequestHandler):
    server_version = "Kudos"

    def log_message(self, fmt, *args):
        pass  # No raw URLs, credentials, content or cookie values in access logs.

    def reply(self, status, body, content_type="application/json; charset=utf-8", cookie=None):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=True).encode()
        self.send_response(status)
        for key, value in {
            "Content-Type": content_type, "Content-Length": str(len(body)), "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
            "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"
        }.items():
            self.send_header(key, value)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        if status == 429:
            self.send_header("Retry-After", "900" if getattr(self, "login_route", False) else "60")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        LOG.info("request method=%s status=%s", self.command, status)

    def cookie(self, token, age=28800):
        return f"kudos_session={token}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict" + ("; Secure" if self.server.secure else "")

    def token(self):
        try:
            cookies = SimpleCookie(self.headers.get("Cookie", ""))
            return cookies["kudos_session"].value if "kudos_session" in cookies else ""
        except CookieError:
            return ""

    def body(self):
        if self.headers.get("Transfer-Encoding"):
            fail(400, "body", "Transfer encoding is not supported.")
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            fail(415, "content_type", "Send application/json.")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            fail(400, "body", "Invalid content length.")
        if length < 0 or length > 16384:
            fail(413, "body_size", "Request body is too large.")
        try:
            value = json.loads(self.rfile.read(length))
        except (ValueError, UnicodeError):
            fail(400, "json", "Send a valid JSON object.")
        if not isinstance(value, dict):
            fail(400, "json", "Send a JSON object.")
        return value

    @staticmethod
    def page(query):
        try:
            q = parse_qs(query, keep_blank_values=True, max_num_fields=10)
            if set(q) - {"before", "limit"} or any(len(v) != 1 for v in q.values()):
                raise ValueError
            before, limit = int(q.get("before", [str(2**63 - 1)])[0]), int(q.get("limit", ["20"])[0])
            if not 0 < before <= 2**63 - 1 or not 1 <= limit <= 50:
                raise ValueError
            return before, limit
        except ValueError:
            fail(400, "pagination", "Use a positive before ID and a limit of 1–50.")

    def dispatch(self):
        self.connection.settimeout(10)
        try:
            url = urlsplit(self.path)
            path, method, store = url.path, self.command, self.server.store
            static = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"), "/style.css": ("style.css", "text/css")}
            if path in static:
                if method != "GET":
                    fail(405, "method", "Use GET.")
                filename, mime = static[path]
                return self.reply(200, (ROOT / "static" / filename).read_bytes(), mime + "; charset=utf-8")
            match = re.fullmatch(r"/api/admin/kudos/([1-9][0-9]{0,17})", path)
            routes = {"/api/login": {"POST"}, "/api/logout": {"POST"}, "/api/me": {"GET"},
                      "/api/users": {"GET"}, "/api/kudos": {"GET", "POST"}, "/api/admin/kudos": {"GET"}, "/api/admin/audit": {"GET"}}
            allowed = {"PATCH", "DELETE"} if match else routes.get(path)
            if allowed is None:
                fail(404, "not_found", "Route not found.")
            if method not in allowed:
                fail(405, "method", "Method not allowed.")
            self.login_route = path == "/api/login"
            mutation = method != "GET"
            if mutation and self.headers.get("Origin") != self.server.origin:
                fail(403, "origin", "Request origin is not allowed.")
            payload = self.body() if mutation else {}
            if self.login_route:
                token, result = store.login(payload.get("email"), payload.get("password"), self.client_address[0])
                return self.reply(200, result, cookie=self.cookie(token))
            token = self.token()
            session = store.session(token)
            if mutation and not hmac.compare_digest(self.headers.get("X-CSRF-Token", "").encode(), session["csrf_token"].encode()):
                fail(403, "csrf", "Invalid CSRF token. Refresh and retry.")
            user = session["user"]
            if path == "/api/me":
                return self.reply(200, session)
            if path == "/api/logout":
                store.logout(token)
                return self.reply(200, {"ok": True}, cookie=self.cookie("", 0))
            if path == "/api/users":
                return self.reply(200, store.users(user))
            if path == "/api/kudos" and method == "POST":
                if set(payload) != {"recipient_id", "message"}:
                    fail(422, "fields", "Supply only recipient_id and message.")
                return self.reply(201, store.create_kudos(user, payload.get("recipient_id"), payload.get("message")))
            if match:
                if method == "PATCH" and set(payload) != {"action", "reason"} or method == "DELETE" and set(payload) != {"reason"}:
                    fail(422, "fields", "Supply the required moderation fields.")
                action = "delete" if method == "DELETE" else payload.get("action")
                if method == "PATCH" and action not in ("hide", "restore"):
                    fail(422, "action", "Choose hide or restore.")
                return self.reply(200, store.moderate(user, int(match[1]), action, payload.get("reason")))
            before, limit = self.page(url.query)
            return self.reply(200, store.feed(user, before, limit, admin=path == "/api/admin/kudos", audit=path == "/api/admin/audit"))
        except Problem as exc:
            self.reply(exc.status, {"error": {"code": exc.code, "message": exc.message}})
        except sqlite3.OperationalError:
            LOG.error("database operation failed")
            self.reply(503, {"error": {"code": "database", "message": "Service busy. Please retry."}})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            LOG.warning("request disconnected or timed out")
        except Exception:
            LOG.error("unexpected request failure", exc_info=True)
            self.reply(500, {"error": {"code": "internal", "message": "An unexpected error occurred."}})

    do_GET = do_POST = do_PATCH = do_DELETE = do_PUT = do_OPTIONS = do_HEAD = dispatch


def make_server(store, host="127.0.0.1", port=8000, origin=None, secure=False):
    server = ThreadingHTTPServer((host, port), Handler)
    server.store, server.secure = store, secure
    server.origin = origin or f"http://{host}:{server.server_port}"
    if urlsplit(server.origin).scheme == "https" and not secure:
        server.server_close()
        raise ValueError("HTTPS requires --secure-cookie")
    return server


def local_secret(directory):
    value = os.environ.get("KUDOS_SECRET")
    if value:
        if len(value) < 32:
            raise ValueError("KUDOS_SECRET must have at least 32 characters")
        return value
    path = directory / "app.secret"
    directory.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        with path.open("x", encoding="utf-8") as file:
            file.write(secrets.token_urlsafe(48))
        path.chmod(0o600)
    return path.read_text().strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("init", "add-user", "serve"))
    parser.add_argument("--data", type=Path, default=ROOT / "data")
    parser.add_argument("--name")
    parser.add_argument("--email")
    parser.add_argument("--role", choices=("employee", "admin"), default="employee")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--origin")
    parser.add_argument("--secure-cookie", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    store = Store(args.data / "kudos.db", local_secret(args.data))
    if args.command == "add-user":
        if not args.name or not args.email:
            parser.error("--name and --email are required")
        password = getpass.getpass("Password (12–256 characters): ")
        if password != getpass.getpass("Confirm password: "):
            parser.error("Passwords do not match")
        try:
            store.create_user(args.name, args.email, password, args.role)
        except (Problem, sqlite3.IntegrityError) as exc:
            parser.error(str(exc))
        print("Account created.")
    elif args.command == "serve":
        server = make_server(store, port=args.port, origin=args.origin, secure=args.secure_cookie)
        print(f"Kudos running at {server.origin}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
    else:
        print("Database initialized. Use add-user to create accounts.")


if __name__ == "__main__":
    main()
