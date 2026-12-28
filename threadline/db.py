"""SQLite storage: users, sessions, and scan history.

Single-file database. ``REPORTIT_DB_PATH`` selects where it lives (default
``threadline.db``); ``THREADLINE_DB`` is still honoured for older setups.
Sign-in is through Google, a one-time email link, or Microsoft: no passwords
are stored, just the verified identity and a session token. A Google account is
the verified email (plus name and subject id). An email-link account is the
address it proved it can read (provider 'email'); the same address signing in
with Google lands on the same account. A Microsoft account is its tenant and
object ids, never its email, which Microsoft does not always verify.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Lock

from . import outcome, senders

logger = logging.getLogger(__name__)

SESSION_DAYS = 30

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    pw_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS support_requests (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    topic TEXT NOT NULL CHECK(topic IN ('support', 'deletion')),
    created_at TEXT NOT NULL,
    PRIMARY KEY (user_id, topic)
);
CREATE TABLE IF NOT EXISTS support_tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    topic TEXT NOT NULL CHECK(topic IN ('support', 'deletion')),
    category TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    emailed_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    expires_at TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'web'
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id),
    case_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    confidence TEXT NOT NULL,
    score INTEGER NOT NULL,
    from_addr TEXT,
    subject TEXT,
    top_domain TEXT,
    bad_findings INTEGER NOT NULL DEFAULT 0,
    kind TEXT NOT NULL DEFAULT 'email',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_scans_sender ON scans(from_addr);
CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans(top_domain);
CREATE TABLE IF NOT EXISTS ai_uses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_uses_user ON ai_uses(user_id, created_at);
-- One guest review can count toward an account's allowance. It isn't
-- another paid call and must not unlock signed-in AI retries.
CREATE TABLE IF NOT EXISTS guest_ai_debits (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    day TEXT NOT NULL
);
-- Deep investigations are counted apart from scans: one costs several
-- times as much, so it gets its own, smaller daily allowance.
CREATE TABLE IF NOT EXISTS deep_uses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_deep_uses_user ON deep_uses(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_ai_uses_created ON ai_uses(created_at);
CREATE INDEX IF NOT EXISTS idx_deep_uses_created ON deep_uses(created_at);
CREATE TABLE IF NOT EXISTS ai_retries (
    user_id INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_retries_created ON ai_retries(created_at);
-- What erased accounts used of the shared daily AI budgets: which table it was
-- counted in and when, never whose. Kept for the day the budget covers.
CREATE TABLE IF NOT EXISTS erased_uses (
    counted_in TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_states (
    state TEXT PRIMARY KEY,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS anon_uses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_anon_uses_ip ON anon_uses(ip_hash, created_at);
CREATE TABLE IF NOT EXISTS anon_refunds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_anon_refunds_ip ON anon_refunds(ip_hash, created_at);
CREATE TABLE IF NOT EXISTS metrics (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    kind TEXT NOT NULL,
    rating TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    tier TEXT NOT NULL DEFAULT 'signed_in',
    ip_hash TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_feedback_ip ON feedback(ip_hash, created_at);
-- The senders a person trusts or blocks (senders.py). One line for each
-- sender, so nobody can be on both lists. Goes with the account.
CREATE TABLE IF NOT EXISTS sender_lists (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sender TEXT NOT NULL,
    list TEXT NOT NULL CHECK(list IN ('trusted', 'blocked')),
    created_at TEXT NOT NULL,
    PRIMARY KEY (user_id, sender)
);
-- The server's own notes: the key that scrambles IP addresses when the
-- settings give none, and what the owner was last emailed about.
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

OAUTH_STATE_MINUTES = 10
# An extension sign-in can finish through an email link, so it stays open as
# long as that link works (email_signin.LINK_MINUTES).
EXTENSION_START_MINUTES = 15
_ADDRESS_PART = r"[^@\s<>\"',;\x00-\x1f\x7f]+"
_ADDRESS = re.compile(rf"{_ADDRESS_PART}@{_ADDRESS_PART}\.{_ADDRESS_PART}")
_OAUTH_STATE_MAX_AGE = timedelta(minutes=OAUTH_STATE_MINUTES)


def _db_path() -> Path:
    """Resolve the database file at call time so environment changes (and
    per-test overrides) take effect without re-importing the module."""
    return Path(os.environ.get("REPORTIT_DB_PATH")
                or os.environ.get("THREADLINE_DB")
                or "threadline.db")


def _ensure_parent(path: Path) -> None:
    """Create the directory a configured database path needs, if any."""
    path.parent.mkdir(parents=True, exist_ok=True)


# Without this, what somebody erases stays readable in the file until its place
# is used again.
_WIPE = "PRAGMA secure_delete = ON"


def _connect(timeout: float = 15.0) -> sqlite3.Connection:
    path = _db_path()
    _ensure_parent(path)
    conn = sqlite3.connect(path, timeout=timeout)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(_WIPE)
    return conn


def check_writable(seconds: float = 2.0) -> None:
    """Write one row and take it back. Raises sqlite3.Error when the database
    can't be written within `seconds`."""
    conn = sqlite3.connect(_db_path(), timeout=seconds, isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("INSERT INTO metrics (key, value) VALUES ('ready-check', 0)")
        conn.execute("ROLLBACK")
    finally:
        conn.close()


def init_db() -> None:
    with _connect() as conn:
        try:
            conn.execute("PRAGMA journal_mode = WAL")
        except sqlite3.OperationalError:
            pass
        conn.executescript(_SCHEMA)
        # migration for databases created before SMS support
        try:
            conn.execute("ALTER TABLE scans ADD COLUMN kind TEXT NOT NULL"
                         " DEFAULT 'email'")
        except sqlite3.OperationalError:
            pass  # column already exists
        # The result the person saw, when the verdict alone can't say it. Rows
        # from before 1.7 keep '' and read as their verdict does.
        try:
            conn.execute("ALTER TABLE scans ADD COLUMN outcome TEXT NOT NULL"
                         " DEFAULT ''")
        except sqlite3.OperationalError:
            pass  # column already exists
        # How many skipped links the person opened after this scan, so a page
        # that missed one can't overwrite what it found.
        try:
            conn.execute("ALTER TABLE scans ADD COLUMN opened INTEGER NOT NULL DEFAULT 0")
        except sqlite3.OperationalError:
            pass  # column already exists
        # A quick rescan of the same message (record_scan): the line it
        # replaced, the most serious result seen so far, and whether this
        # "Nothing found" came from our checks alone.
        for column in ("replaced_by INTEGER NOT NULL DEFAULT 0",
                       "floor_score INTEGER NOT NULL DEFAULT 0",
                       "floor_outcome TEXT NOT NULL DEFAULT ''",
                       "checks_only INTEGER NOT NULL DEFAULT 0"):
            try:
                conn.execute("ALTER TABLE scans ADD COLUMN " + column)
            except sqlite3.OperationalError:
                pass  # column already exists
        # What the person's own trusted and blocked senders did to this scan
        # (senders.py). The columns above keep the scan's own result, so the
        # lists never reach a count or another account, and user_scans works
        # out the result that was shown.
        for column in ("list_mark TEXT NOT NULL DEFAULT ''",
                       "sender_check TEXT NOT NULL DEFAULT ''",
                       "minor_only INTEGER NOT NULL DEFAULT 0",
                       "floor_minor INTEGER NOT NULL DEFAULT 0"):
            try:
                conn.execute("ALTER TABLE scans ADD COLUMN " + column)
            except sqlite3.OperationalError:
                pass  # column already exists
        # Which client a session belongs to: the website ('web') or the
        # browser extension ('extension'). Each works only for its own client.
        try:
            conn.execute("ALTER TABLE sessions ADD COLUMN kind TEXT NOT NULL DEFAULT 'web'")
        except sqlite3.OperationalError:
            pass  # column already exists
        # migration for databases created before Google-only sign-in
        try:
            conn.execute("ALTER TABLE users ADD COLUMN google_sub TEXT")
        except sqlite3.OperationalError:
            pass  # column already exists
        # Microsoft sign-in. A Microsoft account is (tenant id, object id) and
        # nothing else; its email is shown, never matched. 'email' holds a
        # placeholder that can't be an address, so it can never meet a Google
        # account's email or an owner address.
        for column in ("provider TEXT NOT NULL DEFAULT 'google'",
                       "ms_tid TEXT", "ms_oid TEXT",
                       "contact_email TEXT NOT NULL DEFAULT ''"):
            try:
                conn.execute(f"ALTER TABLE users ADD COLUMN {column}")
            except sqlite3.OperationalError:
                pass  # column already exists
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_microsoft"
                     " ON users(ms_tid, ms_oid) WHERE ms_oid IS NOT NULL")
        # What a sign-in needs to finish: which provider it was for and, for
        # Microsoft, the PKCE verifier and the nonce. Where to go afterwards
        # and the extension sign-in it belongs to, if any. Never sent to the
        # browser.
        for column in ("provider TEXT NOT NULL DEFAULT 'google'",
                       "verifier TEXT NOT NULL DEFAULT ''",
                       "nonce TEXT NOT NULL DEFAULT ''",
                       "next TEXT NOT NULL DEFAULT ''",
                       "link TEXT NOT NULL DEFAULT ''"):
            try:
                conn.execute(f"ALTER TABLE oauth_states ADD COLUMN {column}")
            except sqlite3.OperationalError:
                pass  # column already exists
        # Feedback that can teach the scanner: which account rated the case
        # (so it can be matched to that account's scan) and what the message
        # really was. Guest feedback keeps user_id NULL and never counts.
        for column in ("user_id INTEGER REFERENCES users(id)",
                       "confirmed_label TEXT NOT NULL DEFAULT ''"):
            try:
                conn.execute(f"ALTER TABLE feedback ADD COLUMN {column}")
            except sqlite3.OperationalError:
                pass  # column already exists
        conn.execute("CREATE INDEX IF NOT EXISTS idx_feedback_case"
                     " ON feedback(user_id, case_id)")
        # Requests made before tickets existed had no message. Move them over
        # once, so they are numbered and emailed like the rest.
        conn.execute("INSERT INTO support_tickets (user_id, topic, created_at)"
                     " SELECT user_id, topic, created_at FROM support_requests"
                     " ORDER BY created_at")
        conn.execute("DELETE FROM support_requests")
    purge_stale()
    _key_old_ip_hashes()
    case_key()    # made before any scan needs it
    # Only answers from now on are news to the owner (mailer.report_wrong).
    with _connect() as conn:
        conn.execute("INSERT OR IGNORE INTO settings (key, value) SELECT 'wrong_reported',"
                     " COALESCE(MAX(id), 0) FROM feedback")
    _erase_again()
    _wipe_what_was_erased()


def _wipe_what_was_erased() -> None:
    """Once: clear what was erased before deleting also wiped it (_WIPE)."""
    with closing(_connect(timeout=2.0)) as conn:
        try:
            if conn.execute("SELECT 1 FROM settings WHERE key = 'wiped'").fetchone():
                return
            conn.execute("VACUUM")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('wiped', ?)", (_now(),))
            conn.commit()
        except sqlite3.OperationalError as e:
            logger.warning("old deletions weren't wiped, trying again at the next start: %s", e)


# --------------------------------------------------------------------------
# Scrambled IP addresses
#
# The limits need to recognise a network for a day or two, never to know its
# address, so only a form scrambled with this server's own key is kept.
# --------------------------------------------------------------------------

_kept_keys: dict[tuple[str, str], bytes] = {}    # (database path, name) -> the key kept in it


def _kept_key(name: str) -> bytes:
    """A key of this server's own, made once and kept in the database."""
    path = str(_db_path())
    if (path, name) not in _kept_keys:
        with _connect() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS settings"
                         " (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                         (name, secrets.token_hex(32)))
            _kept_keys[path, name] = conn.execute(
                "SELECT value FROM settings WHERE key = ?", (name,)).fetchone()[0].encode()
    return _kept_keys[path, name]


def _ip_key() -> bytes:
    """REPORTIT_IP_KEY, or else a key made once and kept in the database."""
    if given := os.environ.get("REPORTIT_IP_KEY", "").strip():
        return given.encode()
    return _kept_key("ip_key")


def case_key() -> bytes:
    """What the website's results are signed with (app._case_ticket). Kept, so a
    page that is still open can go on after a restart."""
    return _kept_key("case_key")


def scramble(digest: str) -> str:
    """The keyed form of an address digest. This is what gets stored."""
    return hmac.new(_ip_key(), digest.encode(), hashlib.sha256).hexdigest()[:32]


def _key_old_ip_hashes() -> None:
    """Rows from before the key: scramble them once, so today's limits carry on."""
    key = _ip_key()
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute("INSERT OR IGNORE INTO settings (key, value)"
                            " VALUES ('ip_hashes_keyed', '1')").rowcount:
            return
        conn.create_function("keyed", 1, lambda digest: hmac.new(
            key, digest.encode(), hashlib.sha256).hexdigest()[:32], deterministic=True)
        for table in ("anon_uses", "anon_refunds", "feedback", "email_signin_sends"):
            conn.execute(f"UPDATE {table} SET ip_hash = keyed(ip_hash) WHERE ip_hash != ''")


# --------------------------------------------------------------------------
# What the owner was last emailed about (mailer.py)
# --------------------------------------------------------------------------

def claim_notice(kind: str) -> bool:
    """True for the first caller today, across every process."""
    with _connect() as conn:
        return conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value WHERE value != excluded.value",
            ("notice:" + kind, utc_day())).rowcount > 0


def release_notice(kind: str) -> None:
    """The email never left, so today's place is free again."""
    with _connect() as conn:
        conn.execute("DELETE FROM settings WHERE key = ?", ("notice:" + kind,))


def wrong_since_report() -> tuple[int, int]:
    """(how many new "this was wrong" answers, the newest one's number)."""
    with _connect() as conn:
        row = conn.execute(
            "SELECT COUNT(*), COALESCE(MAX(id), 0) FROM feedback WHERE rating = 'wrong' AND id >"
            " CAST(COALESCE((SELECT value FROM settings WHERE key = 'wrong_reported'), '0')"
            " AS INTEGER)").fetchone()
    return row[0], row[1]


def mark_wrong_reported(newest: int) -> None:
    with _connect() as conn:
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('wrong_reported', ?)",
                     (str(newest),))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _purge_oauth_states(conn: sqlite3.Connection) -> None:
    """Drop sign-in states past their lifetime."""
    now = datetime.now(timezone.utc)
    cutoff = (now - _OAUTH_STATE_MAX_AGE).isoformat()
    extension_cutoff = (now - timedelta(minutes=EXTENSION_START_MINUTES)).isoformat()
    conn.execute("DELETE FROM oauth_states WHERE created_at < ? AND provider != 'extension-start'",
                 (cutoff,))
    conn.execute("DELETE FROM oauth_states WHERE created_at < ? AND provider = 'extension-start'",
                 (extension_cutoff,))


def purge_stale() -> None:
    """Credential hygiene: expired sessions and dead OAuth states are
    useless the moment they lapse, so don't let them accumulate. Runs at
    startup and on every login, cheap enough to never need a scheduler."""
    anon_cutoff = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()
    with _connect() as conn:
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (_now(),))
        _purge_oauth_states(conn)
        conn.execute("DELETE FROM anon_uses WHERE created_at < ?", (anon_cutoff,))
        conn.execute("DELETE FROM anon_refunds WHERE created_at < ?", (anon_cutoff,))
        conn.execute("DELETE FROM guest_ai_debits WHERE day < ?", (utc_day(),))
        # What each account used of the AI. The limits look back one day.
        for table in _SHARED_BUDGETS:
            conn.execute(f"DELETE FROM {table} WHERE created_at < ?", (anon_cutoff,))
        conn.execute("DELETE FROM erased_uses WHERE created_at < ?", (anon_cutoff,))
        # The rating is worth keeping; whose network it came from is only
        # needed for the daily limit.
        conn.execute("UPDATE feedback SET ip_hash = '' WHERE created_at < ?"
                     " AND ip_hash != ''", (anon_cutoff,))
    # Email sign-in codes past their 15 minutes, and its day of send counts.
    from . import email_signin
    email_signin.purge()


# --------------------------------------------------------------------------
# Users & sessions
# --------------------------------------------------------------------------

def upsert_google_user(email: str, name: str, google_sub: str, _retry: bool = True) -> dict:
    """Create or link an account from a verified Google identity.

    Accounts that existed before the Google-only switch are linked by email,
    so they keep their scan history. New accounts have no admin rights.
    """
    email = email.strip().lower()
    with _connect() as conn:
        # Never a Microsoft row: their 'email' can't hold an address anyway,
        # but say it twice. An email-link account with this address is the
        # same person (both prove the address), so it becomes a Google one.
        row = conn.execute("SELECT * FROM users WHERE email = ?"
                           " AND provider IN ('google', 'email')", (email,)).fetchone()
        if row:
            conn.execute(
                "UPDATE users SET google_sub = ?, name = ?, provider = 'google' WHERE id = ?",
                (google_sub, name.strip() or row["name"], row["id"]))
            user_id = row["id"]
        else:
            # Never grant admin here. "First sign-up becomes admin" let
            # whoever signed in first on a fresh server own it; admins
            # come only from REPORTIT_ADMIN_EMAILS (see app._is_owner).
            try:
                cur = conn.execute(
                    "INSERT INTO users (email, name, pw_hash, salt, is_admin,"
                    " google_sub, created_at) VALUES (?, ?, '', '', ?, ?, ?)",
                    (email, name.strip() or email.split("@")[0],
                     0, google_sub, _now()))
                user_id = cur.lastrowid
            except sqlite3.IntegrityError:
                if not _retry:
                    raise
                user_id = None  # an email-link sign-in made it a moment ago
    if user_id is None:
        return upsert_google_user(email, name, google_sub, _retry=False)
    # look up outside the with-block so the write is committed first
    return get_user(user_id)


def email_user_id(conn: sqlite3.Connection, email: str) -> int:
    """Find or create the account for an address proved by a one-time email
    link (see email_signin.py), inside the caller's write transaction. The
    address must already be normalized.

    A Google account with the same address is the same person: Google verified
    that address and the link proved it again, so they share one account and
    one history. Otherwise the account is provider 'email', made on first use.
    """
    email = email.strip().lower()
    if "@" not in email:
        raise ValueError("not an address")
    row = conn.execute("SELECT id FROM users WHERE email = ?"
                       " AND provider IN ('google', 'email')", (email,)).fetchone()
    return row["id"] if row else conn.execute(
        "INSERT INTO users (email, name, pw_hash, salt, is_admin, provider,"
        " created_at) VALUES (?, ?, '', '', 0, 'email', ?)",
        (email, email.split("@")[0][:200], _now())).lastrowid


def upsert_email_user(email: str) -> dict:
    """email_user_id() on its own."""
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        user_id = email_user_id(conn, email)
    return get_user(user_id)


def microsoft_placeholder(tid: str, oid: str) -> str:
    """What a Microsoft row keeps in users.email. No '@', so it is never an
    address: no Google email, owner address or mail server can match it."""
    return f"microsoft:{tid}:{oid}"


def upsert_microsoft_user(tid: str, oid: str, name: str, contact_email: str) -> dict:
    """Create or update an account from a verified Microsoft identity.

    The account is found by (tid, oid) only. Microsoft's email claim can be
    unverified or changed by a tenant admin (the "nOAuth" flaw), so it is
    kept for display and support replies and never used to find, link or
    authorize an account. The same person signing in with Google and with
    Microsoft gets two separate accounts.
    """
    contact_email = contact_email.strip()
    # Only something shaped like one address reaches pages and mail headers.
    if len(contact_email) > 254 or not _ADDRESS.fullmatch(contact_email):
        contact_email = ""
    name = name.strip()[:200]
    with _connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE provider = 'microsoft'"
                           " AND ms_tid = ? AND ms_oid = ?", (tid, oid)).fetchone()
        if row:
            conn.execute("UPDATE users SET name = ?, contact_email = ? WHERE id = ?",
                         (name or row["name"], contact_email, row["id"]))
            user_id = row["id"]
        else:
            cur = conn.execute(
                "INSERT INTO users (email, name, pw_hash, salt, is_admin, provider,"
                " ms_tid, ms_oid, contact_email, created_at)"
                " VALUES (?, ?, '', '', 0, 'microsoft', ?, ?, ?, ?)",
                (microsoft_placeholder(tid, oid),
                 name or contact_email.split("@")[0] or "Microsoft user",
                 tid, oid, contact_email, _now()))
            user_id = cur.lastrowid
    return get_user(user_id)


def get_user(user_id: int) -> dict | None:
    with _connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return _public_user(row) if row else None


def local_person() -> dict:
    """The one person of a copy on their own computer (threadline/local.py). The
    row keeps a word where an address would be, and shows none."""
    with _connect() as conn:
        conn.execute("INSERT OR IGNORE INTO users (email, name, pw_hash, salt, is_admin, provider, created_at)"
                     " VALUES ('local', '', '', '', 0, 'local', ?)", (_now(),))
        row = conn.execute("SELECT * FROM users WHERE email = 'local' AND provider = 'local'").fetchone()
    return {**_public_user(row), "email": ""}


def note(name: str) -> str:
    """One of this copy's own notes in the settings table, or ""."""
    with _connect() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (name,)).fetchone()
    return row["value"] if row else ""


def write_note(name: str, value: str) -> None:
    with _connect() as conn:
        conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)"
                     " ON CONFLICT(key) DO UPDATE SET value = excluded.value", (name, value))


def _public_user(row: sqlite3.Row) -> dict:
    # A Microsoft account shows the email Microsoft sent. It is display only:
    # app._is_owner checks the provider before it looks at an email.
    microsoft = row["provider"] == "microsoft"
    return {"id": row["id"],
            "email": row["contact_email"] if microsoft else row["email"],
            "name": row["name"], "provider": row["provider"],
            "is_admin": bool(row["is_admin"]), "created_at": row["created_at"]}


SESSION_KINDS = ("web", "extension")


def create_session(user_id: int, kind: str = "web") -> str:
    if kind not in SESSION_KINDS:
        raise ValueError(kind)
    purge_stale()
    token = secrets.token_urlsafe(32)
    expires = (datetime.now(timezone.utc) + timedelta(days=SESSION_DAYS)).isoformat()
    with _connect() as conn:
        conn.execute("INSERT INTO sessions (token, user_id, expires_at, kind) VALUES (?,?,?,?)",
                     (token, user_id, expires, kind))
    return token


def user_for_session(token: str, kind: str = "web") -> dict | None:
    """The signed-in user for a session of this kind, or None."""
    if not token:
        return None
    with _connect() as conn:
        row = conn.execute(
            "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id"
            " WHERE s.token = ? AND s.kind = ? AND s.expires_at > ?",
            (token, kind, _now())).fetchone()
    return _public_user(row) if row else None


def delete_session(token: str, kind: str = "web") -> None:
    with _connect() as conn:
        conn.execute("DELETE FROM sessions WHERE token = ? AND kind = ?", (token, kind))


# --------------------------------------------------------------------------
# OAuth CSRF state
#
# Kept here so each one expires and works once. app.py also puts it in a cookie,
# which is what ties it to one browser: a row here only proves that somebody
# started a sign-in.
# --------------------------------------------------------------------------

def create_oauth_state(provider: str = "google", verifier: str = "",
                       nonce: str = "", next_path: str = "", link: str = "") -> str:
    state = secrets.token_urlsafe(24)
    with _connect() as conn:
        conn.execute("INSERT INTO oauth_states (state, created_at, provider, verifier, nonce,"
                     " next, link) VALUES (?,?,?,?,?,?,?)",
                     (state, _now(), provider, verifier, nonce, next_path, link))
    return state


def consume_oauth_state(state: str, provider: str = "google") -> dict | None:
    """Single-use: valid only once, within 10 minutes of creation (15 for an
    extension sign-in), and only for the provider it was made for. Returns what the sign-in stored."""
    if not state:
        return None
    with _connect() as conn:
        _purge_oauth_states(conn)
        row = conn.execute("SELECT verifier, nonce, next, link FROM oauth_states"
                           " WHERE state = ? AND provider = ?",
                           (state, provider)).fetchone()
        if not row:
            return None
        conn.execute("DELETE FROM oauth_states WHERE state = ?", (state,))
    return {"verifier": row["verifier"], "nonce": row["nonce"], "next": row["next"],
            "link": row["link"]}


# --------------------------------------------------------------------------
# Scans
# --------------------------------------------------------------------------

# A scan of the same message by the same person within this time is a retry
# (after a dropped connection, or "Scan again"), so it replaces the earlier
# line instead of adding a second one with the same case number. What the
# earlier one found still counts, for this long after that scan. Something found
# later, by a closer look at the same scan, doesn't start the time again.
RESCAN_MINUTES = 30


def _checks_only(case: dict) -> int:
    """0, or which grey label the person saw (outcome.grey)."""
    return outcome.grey(case.get("outcome"))


def _all_minor(*results) -> int:
    """1 if every warning among these (result, only minor signs) is minor."""
    warned = [minor for key, minor in results if key and key != outcome.NOTHING_FOUND]
    return int(bool(warned) and all(warned))


def _earlier(conn, user_id: int, case: dict, now: datetime):
    """The line of a recent scan of the same message, which a new one replaces.
    What it says counts for RESCAN_MINUTES from the first scan that said so, so
    checking again and again doesn't keep an old result alive."""
    since = (now - timedelta(minutes=RESCAN_MINUTES)).isoformat()
    same = (user_id, case["case_id"], case.get("kind", "email"))
    line = conn.execute(
        "SELECT * FROM scans WHERE user_id = ? AND case_id = ? AND kind = ? AND created_at >= ?"
        " AND replaced_by = 0 ORDER BY id DESC LIMIT 1", (*same, since)).fetchone()
    if line is None:
        return None
    first = conn.execute(
        "SELECT MIN(created_at) AS at FROM scans WHERE user_id = ? AND case_id = ? AND kind = ?"
        " AND outcome = ? AND ? IN (id, replaced_by)",
        (*same, line["outcome"], line["id"])).fetchone()["at"]
    return line if first >= since else None


def record_scan(user_id: int | None, case: dict, view: senders.View | None = None) -> int:
    """Save one line about a scan, or replace the line of a recent scan of the
    same message. Returns its row number.

    A replacement never loses a serious result: it keeps the higher score and
    the more serious outcome of the two, and remembers them as a floor that a
    later AI retry of this line can't go below. The earlier line gets a new
    number to point at (replaced_by), so a page still showing it can only
    ever raise this line (raise_scan_result), never rewrite it.

    `view` holds the scan's own result and what the person's lists say about
    the sender. Without one, the lists had no part in it."""
    # A text has no subject. Its case carries the first words of the message
    # there, for the result on screen, and history never keeps message text.
    subject = "Text message" if case.get("kind") == "sms" else case["headers"]["subject"][:200]
    top_domain = next((u["domain"] for u in case["urls"] if u["domain"]), "")
    bad = sum(1 for f in case["findings"] if f["severity"] == "bad")
    now = datetime.now(timezone.utc)
    verdict, confidence, score = case["verdict"], case["confidence"], case["score"]
    key = outcome.clean((case.get("outcome") or {}).get("key"))
    checks_only = _checks_only(case)
    view = view or senders.View(key=key, score=score, grey=checks_only)
    key, score = view.key, view.score
    checks_only = view.grey or checks_only
    floor_score, floor_outcome, floor_minor, minor = 0, "", 0, int(view.minor)
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        earlier = _earlier(conn, user_id, case, now) if user_id is not None else None
        if earlier:
            old_key = earlier["outcome"] or outcome.from_verdict(earlier["verdict"])
            floor_score = max(earlier["score"], earlier["floor_score"])
            floor_outcome = outcome.more_serious(old_key, earlier["floor_outcome"])
            floor_minor = _all_minor((old_key, earlier["minor_only"]),
                                     (earlier["floor_outcome"], earlier["floor_minor"]))
            minor = _all_minor((key, view.minor), (floor_outcome, floor_minor))
            if earlier["score"] > score:
                verdict, confidence, score = (earlier["verdict"], earlier["confidence"],
                                              earlier["score"])
            key = outcome.more_serious(key or outcome.from_verdict(case["verdict"]), floor_outcome)
        score, key = _agreeing(score, key, verdict)
        if not _reads_clean(key, view.mark, view.check, minor):
            checks_only = 0
        row = conn.execute(
            "INSERT INTO scans (user_id, case_id, verdict, confidence, score,"
            " from_addr, subject, top_domain, bad_findings, kind, created_at, outcome,"
            " floor_score, floor_outcome, checks_only,"
            " list_mark, sender_check, minor_only, floor_minor)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (user_id, case["case_id"], verdict, confidence, score,
             case["headers"]["from_addr"], subject, top_domain, bad,
             case.get("kind", "email"), now.isoformat(), key,
             floor_score, floor_outcome, checks_only,
             view.mark, view.check, minor, floor_minor)).lastrowid
        if earlier:
            # Every line before it points straight at the new one.
            conn.execute("UPDATE scans SET replaced_by = ? WHERE user_id = ? AND case_id = ?"
                         " AND ? IN (id, replaced_by)", (row, user_id, case["case_id"], earlier["id"]))
        return row


def update_scan_result(user_id: int, row, case_id: str, verdict: str,
                       confidence: str, score: int, result: str = "",
                       opened=0, checks_only: int = 0,
                       view: senders.View | None = None, seen: tuple[str, int] = ("", 0)) -> None:
    """Rewrite the verdict of one saved scan.

    Used when the AI retry changes the score, so Case History and the
    dashboard show what the person saw, not the pre-AI number. `row` comes
    from the page, so the user_id and case_id filters make sure a retry can
    only touch the caller's own scan of that message. A line a quicker rescan
    replaced changes nothing, and a rescan's line never goes below the most
    serious result of the scans it replaced (see record_scan).
    `opened` is how many opened links the page knew about: see missed_a_link().
    `view` is as in record_scan. `seen` is the (result, score) this review
    started from. When the line now has a more serious result or a higher score,
    another review of the same scan found something, and this one can't take it
    back.
    """
    if not _is_row(row):
        return
    result = view.key if view else outcome.clean(result)
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        saved = conn.execute(
            "SELECT * FROM scans WHERE id = ? AND user_id = ?"
            " AND case_id = ? AND opened <= ? AND replaced_by = 0",
            (row, user_id, case_id, count(opened))).fetchone()
        if saved is None:
            return
        floor_score, floor_outcome, floor_minor = _floor(saved, seen)
        if floor_score > score:
            score = floor_score
            verdict, confidence = _verdict_for(score), "MEDIUM"
        kept = outcome.more_serious(result or outcome.from_verdict(verdict), floor_outcome)
        score, kept = _agreeing(score, kept, verdict)
        mark = _mark_to_keep(view, saved["list_mark"])
        minor = _all_minor((kept, view.minor if view else False), (floor_outcome, floor_minor))
        clean = _reads_clean(kept, mark, saved["sender_check"], minor)
        conn.execute(
            "UPDATE scans SET verdict = ?, confidence = ?, score = ?, outcome = ?, checks_only = ?,"
            " list_mark = ?, minor_only = ? WHERE id = ?",
            (verdict, confidence, score, kept, int(checks_only) if clean else 0, mark, minor, row))


def _floor(line, seen: tuple[str, int]) -> tuple[int, str, int]:
    """(score, result, only minor signs) that a review which started from
    `seen` can't take a saved line below. When the line says something more
    serious than that, another review of the same scan found it."""
    floor = line["floor_score"], line["floor_outcome"], line["floor_minor"]
    listed, listed_score = _as_listed(line)
    if outcome.more_serious(seen[0], listed) == seen[0] and listed_score <= seen[1]:
        return floor
    score, key = _agreeing(line["score"], line["outcome"], line["verdict"])
    return (max(score, floor[0]), outcome.more_serious(key, floor[1]),
            _all_minor((key, line["minor_only"]), (floor[1], floor[2])))


def _verdict_for(score: int) -> str:
    """The stored verdict for a score, with the scanner's own lines."""
    return outcome.verdict_for(score)


def _agreeing(score: int, key: str, verdict: str) -> tuple[int, str]:
    """(score, result) for a saved line, kept in agreement. A saved line
    never loses its more serious side."""
    key = outcome.more_serious(outcome.clean(key) or outcome.from_verdict(verdict), outcome.for_score(score))
    return outcome.fit(score, key), key


def _mark_to_keep(view: senders.View | None, saved: str) -> str:
    """The list mark for a saved line. A sender who was blocked when an earlier
    step was saved stays blocked for it, whatever this step read before that."""
    return view.mark if view and saved != senders.BLOCKED else saved


def _reads_clean(key: str, mark: str, check: str, minor) -> bool:
    """True if this line reads "Nothing found", before or after the lists."""
    return outcome.NOTHING_FOUND in (key, senders.result_for(mark, check, key, bool(minor)))


def _current(conn, user_id: int, row: int) -> int:
    """The line that now stands for `row`, after any quick rescans."""
    for _ in range(50):
        found = conn.execute("SELECT replaced_by FROM scans WHERE id = ? AND user_id = ?",
                             (row, user_id)).fetchone()
        if not found or not found["replaced_by"]:
            return row
        row = found["replaced_by"]
    return row


def _is_row(value) -> bool:
    return type(value) is int and 0 < value < 2 ** 63


def count(value) -> int:
    """How many links were opened, from a number a page sent."""
    return value if type(value) is int and 0 <= value < 2 ** 63 else 0


def saved_sender(user_id: int, row, case_id: str = "") -> dict | None:
    """What a saved scan knows about its sender, for a later step of it."""
    if not _is_row(row):
        return None
    with _connect() as conn:
        saved = conn.execute(
            "SELECT from_addr, kind, list_mark, sender_check FROM scans"
            " WHERE id = ? AND user_id = ? AND ? IN ('', case_id)",
            (row, user_id, case_id)).fetchone()
    return dict(saved) if saved else None


def _as_listed(line) -> tuple[str, int]:
    """(result, score) of a saved line the way Case History shows it, with what
    the person's lists say about the sender. Lines saved before scores and
    results always agreed are shown agreeing."""
    score, key = _agreeing(line["score"], line["outcome"], line["verdict"])
    key = senders.result_for(line["list_mark"], line["sender_check"], key, bool(line["minor_only"]))
    return key, outcome.fit(score, key)


def standing(user_id: int, row, case_id: str) -> tuple[str, int]:
    """(result, score) that Case History shows for this scan right now, or
    ("", 0) when it has no such line. Another check of the same message may
    have replaced the line, or left a more serious result in it."""
    if not _is_row(row):
        return "", 0
    with _connect() as conn:
        line = conn.execute(
            "SELECT score, outcome, verdict, list_mark, sender_check, minor_only FROM scans"
            " WHERE id = ? AND user_id = ? AND case_id = ?",
            (_current(conn, user_id, row), user_id, case_id)).fetchone()
    return _as_listed(line) if line else ("", 0)


def missed_a_link(user_id: int, row, opened) -> bool:
    """True when a link was opened for this scan and the page never heard what
    was found, so an AI review of what the page has would undo a warning."""
    if not _is_row(row):
        return False
    with _connect() as conn:
        saved = conn.execute("SELECT opened FROM scans WHERE id = ? AND user_id = ?",
                             (row, user_id)).fetchone()
    return saved is not None and saved["opened"] > count(opened)


def raise_scan_result(user_id: int, row: int, verdict: str, confidence: str,
                      score: int, result: str, opened: int,
                      view: senders.View | None = None, case_id: str = "",
                      seen: tuple[str, int] | None = None) -> None:
    """Make one saved scan more serious, never milder, after its `opened`th link.
    The score and the result are each raised, then kept in agreement. `view` is
    as in record_scan. `case_id` is for a `row` that a page sent: then it has to
    be the caller's own scan of that message. `seen` is as in
    update_scan_result, for a review that goes on after this. What another one
    found is kept as the line's floor now, because the raise covers it up."""
    if not _is_row(row):
        return
    asked = row
    milder = outcome.milder_than(result)
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute("SELECT 1 FROM scans WHERE id = ? AND user_id = ? AND ? IN ('', case_id)",
                            (row, user_id, case_id)).fetchone():
            return
        conn.execute("UPDATE scans SET opened = MAX(opened, ?) WHERE id = ? AND user_id = ?",
                     (opened, row, user_id))
        # A page still showing a scan a rescan replaced raises the line that
        # replaced it, so what its opened link found is never lost.
        row = _current(conn, user_id, row)
        # The line that stands for it now learns a link was opened too, so an
        # AI retry from a newer page that never saw the link can't undo it.
        conn.execute("UPDATE scans SET opened = MAX(opened, ?) WHERE id = ? AND user_id = ?",
                     (opened, row, user_id))
        before = conn.execute("SELECT * FROM scans WHERE id = ? AND user_id = ?",
                              (row, user_id)).fetchone()
        if seen is not None and row == asked:
            conn.execute("UPDATE scans SET floor_score = ?, floor_outcome = ?, floor_minor = ?"
                         " WHERE id = ? AND user_id = ?", (*_floor(before, seen), row, user_id))
        conn.execute("UPDATE scans SET verdict = ?, confidence = ?, score = ?"
                     " WHERE id = ? AND user_id = ? AND score < ?",
                     (verdict, confidence, score, row, user_id, score))
        conn.execute("UPDATE scans SET outcome = ?, checks_only = 0 WHERE id = ? AND user_id = ?"
                     f" AND outcome IN ({','.join('?' * len(milder))})",
                     (result, row, user_id, *milder))
        # The score and the result were raised on their own: make them agree.
        now = conn.execute("SELECT score, verdict, outcome FROM scans WHERE id = ? AND user_id = ?",
                           (row, user_id)).fetchone()
        if now is not None:
            score, key = _agreeing(now["score"], now["outcome"], now["verdict"])
            mark = _mark_to_keep(view if row == asked or view and view.mark == senders.BLOCKED else None,
                                 before["list_mark"])
            minor = _all_minor((before["outcome"] or outcome.from_verdict(before["verdict"]),
                                before["minor_only"]), (result, bool(view and view.minor)))
            clean = _reads_clean(key, mark, before["sender_check"], minor)
            conn.execute("UPDATE scans SET score = ?, outcome = ?, checks_only = checks_only * ?,"
                         " list_mark = ?, minor_only = ? WHERE id = ? AND user_id = ?",
                         (score, key, clean, mark, minor, row, user_id))


def prior_sightings(from_addr: str, domain: str) -> dict:
    """Earlier cases on this instance for the same sender/domain: how many
    there were, and how many signed-in accounts confirmed one was a phish.

    "bad" counts DISTINCT ACCOUNTS that confirmed a phish on their own scan
    of this sender/domain, never the scanner's own verdicts. Counting its
    own MALICIOUS/SUSPICIOUS results made it feed on itself: one false
    alarm raised the next scan of that sender, which recorded another flag.
    Guest feedback never counts (it has no account to match a scan to), and
    one account can only ever count once.

    Raw appearance count is not a warning sign either: a sender seen only
    in clean cases is a high-volume real sender (a bank, a delivery
    service) whose mail keeps getting scanned by cautious users.
    """
    def _counts(column: str, value: str) -> tuple[int, int]:
        if not value:
            return 0, 0
        with _connect() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) c FROM scans WHERE {column} = ?"
                f" AND {column} != '' AND replaced_by = 0", (value,)).fetchone()["c"]
            bad = conn.execute(
                "SELECT COUNT(DISTINCT f.user_id) c FROM scans s"
                " JOIN feedback f ON f.user_id = s.user_id"
                " AND f.case_id = s.case_id"
                f" WHERE s.{column} = ? AND s.{column} != ''"
                " AND f.tier = 'signed_in' AND f.confirmed_label = 'phish'",
                (value,)).fetchone()["c"]
        return total, bad or 0

    sender_total, sender_bad = _counts("from_addr", from_addr)
    domain_total, domain_bad = _counts("top_domain", domain)
    return {"sender_total": sender_total, "sender_bad": sender_bad,
            "domain_total": domain_total, "domain_bad": domain_bad}


def utc_day() -> str:
    return _now()[:10]


def _reset_at(day: str) -> str:
    return (datetime.fromisoformat(day).replace(tzinfo=timezone.utc)
            + timedelta(days=1)).isoformat()


def next_reset() -> str:
    """When today's allowances come back: the next midnight UTC."""
    return _reset_at(utc_day())


def carry_guest_ai(user_id: int, day: str) -> None:
    """Idempotent even across concurrent logins or multiple browsers."""
    if day != utc_day():
        return
    with _connect() as conn:
        changed = conn.execute(
            # Nothing at all if the account was erased while this sign-in finished.
            "INSERT INTO guest_ai_debits (user_id, day) SELECT id, ? FROM users WHERE id = ?"
            " ON CONFLICT(user_id) DO UPDATE SET day = excluded.day"
            " WHERE day < excluded.day", (day, user_id))
        if changed.rowcount:
            _bump_metric(conn, "guest_signins")


def _scan_count(conn, user_id: int, day: str) -> int:
    return conn.execute(
        "SELECT (SELECT count(*) FROM ai_uses WHERE user_id = ? AND created_at >= ?)"
        " + EXISTS(SELECT 1 FROM guest_ai_debits WHERE user_id = ? AND day = ?)",
        (user_id, day, user_id, day)).fetchone()[0]


def shared_uses(conn, table: str, since: str) -> int:
    """How much of a shared AI budget is used, erased accounts included."""
    return conn.execute(
        f"SELECT (SELECT count(*) FROM {table} WHERE created_at >= ?)"
        " + (SELECT count(*) FROM erased_uses WHERE counted_in = ? AND created_at >= ?)",
        (since, table, since)).fetchone()[0]


def reserve_paid_use(user_id: int, kind: str, account_limit: int,
                     server_limit: int) -> str | None:
    """Claim one billable job, or return the scope whose budget is exhausted.

    Retries have their own account allowance but share the server's scan
    budget. A single write transaction covers both checks and the reservation,
    including if two processes share the same database. Charge attempts, even
    if the provider fails. Skipped analysis and user-paid jobs never enter here.
    """
    table = {"scan": "ai_uses", "retry": "ai_retries", "deep": "deep_uses"}[kind]
    shared = ("deep_uses",) if kind == "deep" else ("ai_uses", "ai_retries")
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        now = datetime.now(timezone.utc)
        cutoff = (now - timedelta(days=1)).isoformat()
        if kind == "scan":
            used = _scan_count(conn, user_id, now.date().isoformat())
        else:
            used = conn.execute(
                f"SELECT count(*) FROM {table} WHERE user_id = ? AND created_at >= ?",
                (user_id, cutoff)).fetchone()[0]
        if used >= account_limit:
            return "account"
        total = sum(shared_uses(conn, name, cutoff) for name in shared)
        if total >= server_limit:
            return "server"
        conn.execute(f"INSERT INTO {table} (user_id, created_at) VALUES (?, ?)",
                     (user_id, now.isoformat()))
    return None


def ai_usage(user_id: int) -> tuple[int, str | None]:
    """Account scan allowance resets at midnight UTC, including any guest debit."""
    day = utc_day()
    with _connect() as conn:
        used = _scan_count(conn, user_id, day)
    return used, _reset_at(day) if used else None


def has_retryable_scan(user_id: int) -> bool:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    with _connect() as conn:
        return conn.execute(
            "SELECT 1 FROM ai_uses WHERE user_id = ? AND created_at >= ? LIMIT 1",
            (user_id, cutoff)).fetchone() is not None


def record_ai_use(user_id: int) -> None:
    with _connect() as conn:
        conn.execute("INSERT INTO ai_uses (user_id, created_at) VALUES (?, ?)",
                     (user_id, _now()))


def deep_usage(user_id: int) -> tuple[int, str | None]:
    """Same rolling 24-hour window as ai_usage, for deep investigations."""
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    with _connect() as conn:
        rows = conn.execute(
            "SELECT created_at FROM deep_uses WHERE user_id = ? AND"
            " created_at >= ? ORDER BY created_at", (user_id, cutoff)).fetchall()
    if not rows:
        return 0, None
    oldest = datetime.fromisoformat(rows[0]["created_at"])
    return len(rows), (oldest + timedelta(hours=24)).isoformat()


def record_deep_use(user_id: int) -> None:
    with _connect() as conn:
        conn.execute("INSERT INTO deep_uses (user_id, created_at) VALUES (?, ?)",
                     (user_id, _now()))


def _anon_count(conn, ip_hash: str, day: str) -> int:
    return conn.execute(
        "SELECT count(*) FROM anon_uses WHERE ip_hash = ? AND created_at >= ?",
        (ip_hash, day)).fetchone()[0]


def anon_usage(ip_hash: str) -> tuple[int, str | None]:
    day = utc_day()
    with _connect() as conn:
        used = _anon_count(conn, ip_hash, day)
    return used, _reset_at(day) if used else None


def _bump_metric(conn, key: str) -> None:
    conn.execute(
        "INSERT INTO metrics (key, value) VALUES (?, 1)"
        " ON CONFLICT(key) DO UPDATE SET value = value + 1", (key,))


def bump_metric(*keys: str, timeout: float = 15.0) -> None:
    """Add one to aggregate counters in `metrics` (no user or IP stored)."""
    with _connect(timeout) as conn:
        for key in keys:
            _bump_metric(conn, key)


def consume_anon_quota(ip_hash: str, limit: int) -> tuple[bool, int, str, int | None]:
    """The remaining count identifies the first scan atomically across workers.
    The last value is the use's row, for refund_anon_use."""
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        now = datetime.now(timezone.utc)
        day = now.date().isoformat()
        conn.execute("DELETE FROM anon_uses WHERE created_at < ?",
                     ((now - timedelta(hours=48)).isoformat(),))
        conn.execute("DELETE FROM anon_refunds WHERE created_at < ?",
                     ((now - timedelta(hours=48)).isoformat(),))
        used = _anon_count(conn, ip_hash, day)
        if used >= limit:
            return False, 0, _reset_at(day), None
        row = conn.execute("INSERT INTO anon_uses (ip_hash, created_at) VALUES (?, ?)",
                           (ip_hash, now.isoformat())).lastrowid
        _bump_metric(conn, "anon_scans")
        return True, limit - used - 1, _reset_at(day), row


def refund_anon_use(row) -> bool:
    """Give back a guest scan our server failed. At most one a network a day,
    so failures can never become a way around the daily limit. True when the
    scan was given back."""
    if not _is_row(row):
        return False
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        use = conn.execute("SELECT ip_hash FROM anon_uses WHERE id = ?", (row,)).fetchone()
        if use is None:
            return False
        now = datetime.now(timezone.utc)
        if conn.execute("SELECT count(*) FROM anon_refunds WHERE ip_hash = ? AND created_at >= ?",
                        (use[0], now.date().isoformat())).fetchone()[0]:
            return False
        conn.execute("DELETE FROM anon_uses WHERE id = ?", (row,))
        conn.execute("INSERT INTO anon_refunds (ip_hash, created_at) VALUES (?, ?)",
                     (use[0], now.isoformat()))
        _bump_metric(conn, "anon_scans_refunded")
        return True


def guest_ai_available(cap: int) -> bool:
    """Advisory only, for the pre-scan notice."""
    with _connect() as conn:
        row = conn.execute("SELECT value FROM metrics WHERE key = ?",
                           ("guest_ai_calls:" + utc_day(),)).fetchone()
    return (row[0] if row else 0) < cap


def reserve_guest_ai(cap: int, timeout: float = 15.0) -> str | None:
    """Charge attempts, including provider failures, separately from accounts."""
    with _connect(timeout) as conn:
        conn.execute("BEGIN IMMEDIATE")
        day = utc_day()
        key = "guest_ai_calls:" + day
        row = conn.execute("SELECT value FROM metrics WHERE key = ?", (key,)).fetchone()
        if (row[0] if row else 0) >= cap:
            _bump_metric(conn, "guest_ai_cap_hits")
            return None
        _bump_metric(conn, key)
        return day


def feedback_usage(ip_hash: str) -> int:
    """Rolling 24-hour feedback count per hashed client IP."""
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    with _connect() as conn:
        row = conn.execute(
            "SELECT COUNT(*) c FROM feedback WHERE ip_hash = ? AND created_at >= ?",
            (ip_hash, cutoff)).fetchone()
    return row["c"] if row else 0


def confirmed_label(verdict: str, rating: str, correct_label: str = "",
                    result: str = "") -> str:
    """What a rating says the message really was: phish, legit, or ''.

    "Yes, right" on MALICIOUS confirms a phish and on LIKELY CLEAN confirms
    a legit message. "Right" on SUSPICIOUS, "not sure" and a bare "wrong"
    confirm nothing: SUSPICIOUS is not an answer, and "wrong" could mean
    either direction. "Wrong" with the person's own answer is used as given.
    `result` is the outcome key the person saw: agreeing with "Be careful"
    confirms nothing, whatever verdict is stored underneath."""
    if rating == "accurate":
        if result == outcome.CANT_CONFIRM:
            return ""
        return {"MALICIOUS": "phish", "LIKELY CLEAN": "legit"}.get(verdict, "")
    if rating == "wrong" and correct_label in ("phish", "legit"):
        return correct_label
    return ""


def record_feedback(case_id: str, verdict: str, kind: str, rating: str,
                    note: str, tier: str, ip_hash: str,
                    user_id: int | None = None, label: str = "") -> None:
    """Persist structured verdict feedback without any raw message text."""
    with _connect() as conn:
        conn.execute(
            "INSERT INTO feedback (case_id, verdict, kind, rating, note, tier,"
            " ip_hash, created_at, user_id, confirmed_label)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (case_id[:64], verdict[:32], kind[:16], rating[:16],
             note[:500], tier[:16], ip_hash[:64], _now(), user_id, label[:8]))


def record_feedback_if_allowed(case_id: str, verdict: str, kind: str,
                               rating: str, note: str, tier: str,
                               ip_hash: str, limit: int,
                               user_id: int | None = None,
                               label: str = "") -> bool:
    """Atomically check feedback quota and persist one entry inside BEGIN IMMEDIATE."""
    if limit <= 0:
        return False
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    now = _now()
    path = _db_path()
    _ensure_parent(path)
    conn = sqlite3.connect(path, timeout=15.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT COUNT(*) c FROM feedback WHERE ip_hash = ? AND created_at >= ?",
            (ip_hash, cutoff),
        ).fetchone()
        if (row["c"] if row else 0) >= limit:
            conn.execute("COMMIT")
            return False
        conn.execute(
            "INSERT INTO feedback (case_id, verdict, kind, rating, note, tier,"
            " ip_hash, created_at, user_id, confirmed_label)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (case_id[:64], verdict[:32], kind[:16], rating[:16],
             note[:500], tier[:16], ip_hash[:64], now, user_id, label[:8]),
        )
        conn.execute("COMMIT")
        return True
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()


def user_scans(user_id: int, limit: int = 50) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT case_id, verdict, confidence, score, from_addr, subject,"
            " top_domain, kind, created_at, outcome, checks_only, list_mark, sender_check,"
            " minor_only FROM scans WHERE user_id = ?"
            " AND replaced_by = 0 ORDER BY id DESC LIMIT ?", (user_id, limit)).fetchall()
    scans = []
    for row in rows:
        scan = dict(row)
        key, scan["score"] = _as_listed(scan)
        for private in ("list_mark", "sender_check", "minor_only"):
            del scan[private]
        grey = scan.pop("checks_only") if key == outcome.NOTHING_FOUND else 0
        scan["outcome"] = key
        scan["verdict_label"] = outcome.grey_label(grey) if grey else outcome.LABELS[key]
        scan["tone"] = "neutral" if grey else outcome.TONES[key]
        scans.append(scan)
    return scans


# --------------------------------------------------------------------------
# Trusted and blocked senders (rules in senders.py)
# --------------------------------------------------------------------------

def delete_history(user_id: int) -> int:
    """Delete every saved scan of one person and what they said about them, also
    from the file on disk. Their trusted and blocked senders stay. Returns how
    many scans there were."""
    with closing(_connect()) as conn:
        with conn:
            conn.execute("DELETE FROM feedback WHERE user_id = ?", (user_id,))
            gone = conn.execute("DELETE FROM scans WHERE user_id = ?", (user_id,)).rowcount
        # What was written before still sits in the file beside the database.
        busy = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
    if busy:
        logger.warning("deleted scans leave the disk at the next write")
    return gone


def sender_list(user_id: int) -> list[dict]:
    """This account's lists, newest first."""
    with _connect() as conn:
        return [dict(row) for row in conn.execute(
            "SELECT sender, list, created_at FROM sender_lists WHERE user_id = ?"
            " ORDER BY created_at DESC, sender", (user_id,))]


def sender_mark(user_id: int, sender: str) -> str:
    """"trusted", "blocked", or "" for a sender on neither list."""
    if not sender:
        return ""
    with _connect() as conn:
        row = conn.execute("SELECT list FROM sender_lists WHERE user_id = ? AND sender = ?",
                           (user_id, sender)).fetchone()
    return row["list"] if row else ""


def mark_sender(user_id: int, sender: str, to: str) -> tuple[bool, str]:
    """Put a sender on a list, move it to the other one, or take it off (to "").
    Returns (whether it fits, the list it was on)."""
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT list FROM sender_lists WHERE user_id = ? AND sender = ?",
                           (user_id, sender)).fetchone()
        was = row["list"] if row else ""
        if to == was:
            return True, was
        if not to:
            conn.execute("DELETE FROM sender_lists WHERE user_id = ? AND sender = ?",
                         (user_id, sender))
            return True, was
        if conn.execute("SELECT COUNT(*) FROM sender_lists WHERE user_id = ? AND list = ?",
                        (user_id, to)).fetchone()[0] >= senders.LIMIT:
            return False, was
        conn.execute("INSERT INTO sender_lists (user_id, sender, list, created_at)"
                     " VALUES (?, ?, ?, ?) ON CONFLICT(user_id, sender)"
                     " DO UPDATE SET list = excluded.list, created_at = excluded.created_at",
                     (user_id, sender, to, _now()))
    return True, was


# --------------------------------------------------------------------------
# Stats
# --------------------------------------------------------------------------

def public_stats() -> dict:
    with _connect() as conn:
        row = conn.execute(
            "SELECT value FROM metrics WHERE key = 'anon_scans'").fetchone()
        anon_scans = row["value"] if row else 0
        return {
            "scans": conn.execute("SELECT COUNT(*) c FROM scans").fetchone()["c"],
            "anon_scans": anon_scans,
            "users": conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"],
            "threats": conn.execute(
                "SELECT COUNT(*) c FROM scans WHERE verdict IN"
                " ('MALICIOUS', 'SUSPICIOUS')").fetchone()["c"],
            "indicators": conn.execute(
                "SELECT COALESCE(SUM(bad_findings),0) c FROM scans").fetchone()["c"],
            "feedback": conn.execute("SELECT COUNT(*) c FROM feedback").fetchone()["c"],
        }


def user_stats(user_id: int) -> dict:
    """Personal dashboard numbers for one signed-in user."""
    with _connect() as conn:
        verdicts: dict = {}
        results = dict.fromkeys(outcome.LABELS, 0)
        for r in conn.execute(
                "SELECT verdict, outcome, list_mark, sender_check, minor_only, COUNT(*) c"
                " FROM scans WHERE user_id = ? AND replaced_by = 0"
                " GROUP BY verdict, outcome, list_mark, sender_check, minor_only", (user_id,)):
            verdicts[r["verdict"]] = verdicts.get(r["verdict"], 0) + r["c"]
            results[senders.result_for(r["list_mark"], r["sender_check"],
                                       r["outcome"] or outcome.from_verdict(r["verdict"]),
                                       bool(r["minor_only"]))] += r["c"]
        kinds = {r["kind"]: r["c"] for r in conn.execute(
            "SELECT kind, COUNT(*) c FROM scans WHERE user_id = ?"
            " AND replaced_by = 0 GROUP BY kind", (user_id,))}
        last = conn.execute(
            "SELECT created_at FROM scans WHERE user_id = ?"
            " ORDER BY id DESC LIMIT 1", (user_id,)).fetchone()
    return {
        "scans": sum(verdicts.values()),
        "malicious": verdicts.get("MALICIOUS", 0),
        "suspicious": verdicts.get("SUSPICIOUS", 0),
        "clean": verdicts.get("LIKELY CLEAN", 0),
        **results,
        "email": kinds.get("email", 0),
        "sms": kinds.get("sms", 0),
        "last_scan_at": last["created_at"] if last else None,
    }

TICKETS_PER_DAY = 3


def open_ticket(user_id: int, topic: str, category: str = "", message: str = "") -> int | None:
    """Save a help ticket or deletion request and return its number.

    Asking for deletion twice returns the request that is already open. Help
    tickets are limited per account per day, and None means that limit is hit.
    """
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if topic == "deletion":
            row = conn.execute("SELECT id FROM support_tickets WHERE user_id = ? AND topic = ?",
                               (user_id, topic)).fetchone()
            if row:
                return row["id"]
        else:
            cutoff = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
            recent = conn.execute(
                "SELECT COUNT(*) c FROM support_tickets"
                " WHERE user_id = ? AND topic = ? AND created_at >= ?",
                (user_id, topic, cutoff)).fetchone()["c"]
            if recent >= TICKETS_PER_DAY:
                return None
        return conn.execute(
            "INSERT INTO support_tickets (user_id, topic, category, message, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (user_id, topic, category, message, _now())).lastrowid


def _tickets(where: str = "", args: tuple = ()) -> list[dict]:
    with _connect() as conn:
        return [dict(row) for row in conn.execute(
            # A Microsoft account's address is the one Microsoft sent, unverified.
            "SELECT t.id, CASE WHEN provider = 'microsoft' THEN contact_email"
            " ELSE email END AS email, provider, topic, category, message, emailed_at,"
            " t.created_at AS requested"
            f" FROM support_tickets t JOIN users ON users.id = t.user_id {where}"
            " ORDER BY t.id LIMIT 100", args)]


def support_queue() -> list[dict]:
    return _tickets()


def unsent_tickets() -> list[dict]:
    return _tickets("WHERE emailed_at IS NULL")


def unsent_ticket(ticket_id: int) -> dict | None:
    """One of them, if it is still there and still unsent."""
    return next(iter(_tickets("WHERE emailed_at IS NULL AND t.id = ?", (ticket_id,))), None)


def mark_ticket_emailed(ticket_id: int) -> None:
    with _connect() as conn:
        conn.execute("UPDATE support_tickets SET emailed_at = ? WHERE id = ?",
                     (_now(), ticket_id))


def _account_columns(conn) -> list[tuple[str, str]]:
    """Every (table, column) that names an account, read from the database
    itself, so a table added later is never forgotten."""
    found = []
    for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall():
        columns = {r["name"] for r in conn.execute(f'PRAGMA table_info("{table}")')
                   if r["name"] == "user_id"}
        columns |= {r["from"] for r in conn.execute(f'PRAGMA foreign_key_list("{table}")')
                    if r["table"] == "users"}
        found += [(table, column) for column in sorted(columns)]
    return found


_SHARED_BUDGETS = ("ai_uses", "ai_retries", "deep_uses")
_erasing = Lock()    # one at a time, for the list below


def _erased_list() -> Path:
    """Which accounts were erased: one "number creation-time" a line and nothing
    else. Beside the database, so it is still there after an older backup is
    put back."""
    path = _db_path()
    return path.with_name(path.name + ".erased")


def _erase(conn, who: sqlite3.Row) -> None:
    """Everything stored about one person, in the caller's transaction."""
    for table in _SHARED_BUDGETS:
        conn.execute(f"INSERT INTO erased_uses SELECT '{table}', created_at FROM {table}"
                     " WHERE user_id = ?", (who["id"],))
    for table, column in _account_columns(conn):
        conn.execute(f'DELETE FROM "{table}" WHERE "{column}" = ?', (who["id"],))
    # Its send counts stay for their day. They name nobody (email_signin._inbox).
    conn.execute("DELETE FROM email_signin_links WHERE email = ?", (who["email"],))
    conn.execute("DELETE FROM users WHERE id = ?", (who["id"],))


def _erase_and_list(which) -> bool:
    """Erase the account `which(conn)` names, or nothing at all. It is asked
    inside the transaction that erases, so its answer can't go stale."""
    from . import email_signin
    with _erasing, closing(email_signin._connect()) as conn:
        file, size = None, 0
        try:
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                who = conn.execute("SELECT id, email, created_at FROM users WHERE id = ?",
                                   (which(conn),)).fetchone()
                if who is None:
                    return False
                _erase(conn, who)
                file = os.open(_erased_list(), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                size = os.fstat(file).st_size
                line = f"{who['id']} {who['created_at']}\n".encode()
                if os.write(file, line) != len(line):
                    raise OSError("the list of erased accounts could not be written")
                os.fsync(file)
        except BaseException:
            if file is not None:
                os.ftruncate(file, size)    # not erased after all
            raise
        finally:
            if file is not None:
                os.close(file)
    return True


def _erase_again() -> None:
    """At startup: an older backup may have brought erased accounts back."""
    from . import email_signin
    try:
        lines = _erased_list().read_text(errors="replace").splitlines()
    except FileNotFoundError:
        return
    with closing(email_signin._connect()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        for line in lines:
            number, _, created = line.partition(" ")
            if not number.isdecimal():
                continue    # a damaged line must not keep CatPhish from starting
            who = conn.execute("SELECT id, email FROM users WHERE id = ? AND created_at = ?",
                               (number, created)).fetchone()
            if who:
                _erase(conn, who)


def delete_account(user_id: int) -> bool:
    """Erase one person and everything stored about them, or nothing at all."""
    return _erase_and_list(lambda conn: user_id)


class OwnAccount(Exception):
    """The owner's own deletion request. Not erased from the /stats page."""


def erase_requested(ticket_id: int, requested: str, owner_id: int) -> bool:
    """Erase the account an open deletion request is about. False when there is
    no such request any more. Its time counts too: after an older backup is put
    back, a new request can get the number of one that an open page still shows."""
    def which(conn):
        row = conn.execute("SELECT user_id FROM support_tickets"
                           " WHERE id = ? AND created_at = ? AND topic = 'deletion'",
                           (ticket_id, requested)).fetchone()
        if row and row["user_id"] == owner_id:
            raise OwnAccount
        return row and row["user_id"]

    return _erase_and_list(which)


def resolve_ticket(ticket_id: int) -> None:
    """Resolving removes the ticket and what the person wrote in it."""
    with _connect() as conn:
        conn.execute("DELETE FROM support_tickets WHERE id = ?", (ticket_id,))
