PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('employee','admin')),
 is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0,1)), created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
 token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
 csrf_token TEXT NOT NULL, expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS session_expiry ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS kudos (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 sender_id INTEGER NOT NULL REFERENCES users(id), recipient_id INTEGER NOT NULL REFERENCES users(id),
 message TEXT NOT NULL CHECK(length(message) BETWEEN 1 AND 500), created_at INTEGER NOT NULL,
 is_visible INTEGER NOT NULL DEFAULT 1 CHECK(is_visible IN (0,1)),
 moderated_by INTEGER REFERENCES users(id), moderated_at INTEGER, reason_for_moderation TEXT,
 CHECK(sender_id <> recipient_id)
);
CREATE INDEX IF NOT EXISTS feed_order ON kudos(is_visible, id DESC);
CREATE TABLE IF NOT EXISTS moderation_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, kudos_id INTEGER NOT NULL,
 actor_id INTEGER NOT NULL REFERENCES users(id),
 action TEXT NOT NULL CHECK(action IN ('hide','restore','delete')),
 reason TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_lookup ON moderation_events(kudos_id,id DESC);
CREATE TABLE IF NOT EXISTS submission_events (
 id INTEGER PRIMARY KEY, sender_id INTEGER NOT NULL REFERENCES users(id),
 recipient_id INTEGER NOT NULL REFERENCES users(id), message_digest TEXT NOT NULL,
 created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS submission_window ON submission_events(sender_id,created_at);
CREATE TABLE IF NOT EXISTS login_attempts (
 id INTEGER PRIMARY KEY, account_key TEXT NOT NULL, client_key TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS login_account ON login_attempts(account_key,created_at);
CREATE INDEX IF NOT EXISTS login_client ON login_attempts(client_key,created_at);
