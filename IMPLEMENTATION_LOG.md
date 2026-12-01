# Implementation and verification log

## Specification-first workflow

Date: 1 December 2026 (Europe/Berlin).

The initial exercise described colleague selection, an appreciation message and
a dashboard feed. Before implementation, the specification was expanded to
include administrator moderation, `is_visible DEFAULT 1`, moderation metadata,
an audit trail, authentication, authorization, duplicate/spam controls, validation,
pagination, accessibility and deployment considerations.

The final specification was delivered for review before source code was written.
The user explicitly approved implementation with **“ja, umsetzen”**. The approval
is recorded in `SPECIFICATION.md`. An earlier message about installing GitHub was
not treated as specification approval.

## Implementation decisions

1. Implemented the approved Python 3.12 / SQLite / browser architecture with no
   third-party dependencies. This is a local learning application rather than a
   publicly deployed internal portal.
2. Used a separate connection per operation and `BEGIN IMMEDIATE` for validation
   plus writes. Duplicate and rate checks remain atomic under concurrent requests.
3. Implemented salted scrypt passwords, hashed opaque session tokens, eight-hour
   expiry, revocation on logout and active-user/current-role checks per request.
4. Used a fixed configured Origin, SameSite/HttpOnly cookies and session-bound CSRF
   tokens. Enabled Secure cookies via deployment configuration. Password and secret
   entry is not embedded in source or committed configuration.
5. Made visible-only feed filtering a server rule. Administrators can hide,
   restore and delete; mutation and audit insertion commit together. Deletion
   retains no copy of message text in the audit table. HMAC submission metadata
   temporarily preserves duplicate/rate protection after deletion.
6. Rendered all user content through `textContent` and used SQL parameters. Added
   JSON/type/size/Unicode validation and rejected IDs outside SQLite's integer
   range instead of letting them become internal errors.
7. Built responsive login, compose, feed, moderation and audit views with labeled
   controls, keyboard-visible focus, live feedback and cursor pagination.

Minor validation details made concrete during implementation: NUL/unpaired
surrogates are invalid text; login allows 10 attempts per account and 50 per direct
client address over 15 minutes; JSON bodies are limited to 16 KiB. These implement
the specification's validation and rate-limiting requirements without removing
any approved functionality.

## Actual automated verification

Environment: Windows, bundled Python 3.12.14. Command: `python test_app.py`.

**Final result: 21 tests passed in 26.470 seconds.** See the complete captured
output in `TEST_RESULTS.txt`. No tests were skipped or marked expected failures.

The first execution could not connect to its own loopback test servers due to
the execution environment's network restriction (WinError 10013); 16 test methods
errored before their HTTP assertions. This was not reported as an application
failure or a passing test run. The same suite was then run with local networking
permitted, and all 21 tests passed. The larger-ID validation was included in the
passing run. Python compilation and JavaScript syntax checking also passed.

Coverage includes:

- Salted password hashes, valid/invalid login, generic errors, cookie attributes,
  session-token hashing, expiry, logout and inactive users.
- Account/IP throttling, current-role enforcement and every administrator route.
- Colleague filtering, self/inactive/missing recipients and type/range validation.
- Persistence, server-controlled sender/time/visibility, trimmed Unicode text,
  500/501 boundaries and attempted sender forgery.
- Duplicate and rate windows, six concurrent duplicate attempts (one accepted),
  six concurrent distinct submissions (five accepted), and limits after deletion.
- Stable newest-first cursor pagination and malformed query parameters.
- Hide/restore/delete, visibility filtering, invalid transitions, required reasons,
  audit retention and atomic rollback when audit insertion is deliberately failed.
- CSRF/origin enforcement, malformed/oversized/non-JSON bodies, unsupported routes
  and methods, static-file allowlisting, literal SQL/HTML-like text and headers.

## Actual browser verification

Used a temporary preview database with three fictional accounts. The preview
accounts and their credentials are **not** application defaults or repository
fixtures. Checked through the browser UI:

- Administrator login and the populated team dashboard.
- Selecting a colleague, sending a new message and seeing success/feed update.
- Opening moderation, supplying a reason and hiding the new message.
- Returning to the team feed and confirming the hidden message was absent.
- Restoring the message with a new reason and seeing it visible again.
- Desktop viewport 1280 × 900: content width 1265, no horizontal overflow.
- Mobile viewport 375 × 812: content width 360, no horizontal overflow.

The browser viewport override was reset afterwards. Automated HTTP tests, rather
than a UI click, verified permanent deletion and its retained audit event. Browser
verification was a targeted smoke test, not an exhaustive cross-browser or
screen-reader accessibility certification. No performance/SLA claim is made.

## Repository publication history

Source and documentation are prepared in a dedicated local Git repository.
Runtime data, secrets, caches and test preview accounts are excluded. The initial
commit contains the complete reviewed source, specification and verification log.

During the initial publication attempt, Windows browser control stopped because it could not
reliably determine the current browser URL. No public repository creation was
confirmed at that point. The connected GitHub tools can write to an existing
repository but do not provide a create-repository action in this session.

The user subsequently created and supplied
`https://github.com/Thilore227/datacom-kudos-system.git`. Repository metadata
confirmed that it was public, empty, and writable by the connected account.
The prepared source is delivered there using the authenticated GitHub integration.
No browser credentials or access tokens are stored in the repository.

## Reflection

**How did specification-first work change the process?** It separated policy
decisions from implementation. “Public feed” was defined as employee-only and
moderation was modeled before routes or UI code were written. Acceptance criteria
then supplied a concrete test checklist instead of relying on a convincing demo.

**What was hardest to refine?** Moderation had consequences beyond a visibility
flag: role enforcement, deletion semantics, audit retention, duplicate protection
after deletion, and stale browser views all needed explicit decisions.

**How did the complete specification affect quality?** It connected schema,
endpoints, user interface and tests. For example, hidden content is excluded by
the server and confirmed through both API tests and a browser workflow. A complete
specification did not guarantee correctness; execution and verification were still
necessary, and production limitations remain explicit.
