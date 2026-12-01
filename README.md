# Kudos — celebrate your colleagues

A spec-driven implementation of Datacom's Forage Task 2. Employees send short
messages of appreciation; administrators can hide, restore and delete them.
The dashboard is private to signed-in employees. This public source code contains
no real employee data and no deployed credentials.

## Start locally

Requires Python **3.12 or newer** with SQLite and scrypt support. No third-party
packages or package installation are needed.

```sh
python app.py init
python app.py add-user --name "Alex Example" --email alex@example.test --role admin
python app.py add-user --name "Sam Example" --email sam@example.test
python app.py serve
```

Each `add-user` command prompts twice for a password (12–256 characters) without
echoing it. Use your own passwords. There are **no default passwords**. Open
<http://127.0.0.1:8000>, sign in and send a kudos to the other account. Sign in as
the administrator to use Moderation and inspect the audit history.

Use the exact displayed origin: `localhost` and `127.0.0.1` are different origins.
Changing the port with `--port 8080` automatically updates the default origin.
Use `--data PATH` on **each command** to store data in another directory.
The generated database and random HMAC key live in ignored `data/` by default.
Keep the key stable across restarts. Alternatively provide `KUDOS_SECRET` through
your process environment (at least 32 characters). Never commit it.

## Tests

```sh
python test_app.py
```

The suite creates temporary databases and real local HTTP servers. It checks
authentication, authorization, CSRF/origin boundaries, validation, moderation,
audit consistency, cursor pagination, duplicate/rate windows and concurrent
submissions. It uses controlled time, not sleeps, for time-window assertions.
Loopback network access is required. See `TEST_RESULTS.txt` for an actual run and
`IMPLEMENTATION_LOG.md` for the verification scope and limitations.

## Project map

| File | Purpose |
|---|---|
| `SPECIFICATION.md` | Requirements, technical design, acceptance criteria and implementation plan approved before coding. |
| `app.py` | Account commands, SQLite service, sessions and HTTP API. |
| `schema.sql` | Tables, integrity constraints and indexes. |
| `static/index.html` | Accessible login, compose, feed and moderation layout. |
| `static/app.js` | Real API integration, plain-text rendering, pagination and feedback. |
| `static/style.css` | Responsive desktop/mobile styling. |
| `test_app.py` | Executable service and HTTP integration tests. |
| `IMPLEMENTATION_LOG.md` | Approval record, development decisions and honest verification evidence. |

## Moderation and privacy

`is_visible` defaults to true. Hidden messages are excluded in server-side feed
queries, not merely hidden with CSS. Only current administrators can moderate.
Hiding and restoring record actor, reason and timestamp. Deletion removes the
message row; an audit event with its ID remains. Audit events do not copy message
text. Five-minute keyed duplicate metadata remains until the next successful
submission prunes it. SQL deletion is not a forensic secure-erasure guarantee;
backups and database free pages need an organizational retention policy.

Messages allow 1–500 trimmed Unicode code points; NUL and invalid Unicode are
rejected. Duplicate text to the same recipient is rejected for five minutes.
A sender may create five kudos per rolling minute. Deleting content does not
reset those limits. No automated profanity classifier is claimed.

Sessions last eight hours and are invalidated on logout. Login permits at most
10 attempts per normalized email and 50 per direct client IP in a rolling
15-minute window (including successful attempts). Behind a reverse proxy the IP
limit may apply to all clients together; this learning server does not trust
forwarded headers. Production needs a reviewed identity/rate-limit strategy.

## Deployment boundary

This is a working local learning application, **not a production deployment**.
Python's standard-library HTTP server is used for portability and assessment.
It binds only to loopback. For a real portal, use a production server/process
supervisor, TLS reverse proxy, managed secrets, account lifecycle/SSO, backups,
retention, monitoring and security review. Configure the exact HTTPS origin with
`--origin https://your-internal-host --secure-cookie`; neither flag creates TLS.
The reverse proxy must reach the loopback server and preserve same-origin routing.
Do not expose the development server directly to the internet.

API data is not cached; the UI refreshes on demand and after actions. Other open
browser sessions update on their next refresh. There is no live push, distributed
cache, automatic retry queue or benchmark-backed scale/SLA claim.

## Assessment deliverables

Submit the public repository URL and `SPECIFICATION.md`. This source repository
is the deliverable; GitHub Pages cannot host the Python/SQLite backend. The public
repository should contain only the files listed above plus documentation and
`.gitignore`, never `data/`, `.env`, passwords or personal account information.
