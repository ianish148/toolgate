"""OWNER: Person B (Anish) - SQLite storage, sessions, roles, task approvals, audit log."""
import hashlib
import hmac
import secrets
import sqlite3
import time
from functools import wraps
from threading import RLock
from .contract import FILES, RECIPIENTS

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, task_id INTEGER,
                                    source TEXT, category TEXT, severity TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS idx_findings_task ON findings(task_id);
CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, role TEXT NOT NULL, pw_salt TEXT, pw_hash TEXT);
CREATE TABLE IF NOT EXISTS contacts(id TEXT PRIMARY KEY,owner TEXT NOT NULL,email TEXT NOT NULL,UNIQUE(owner,email));
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, username TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS login_failures(username TEXT PRIMARY KEY, attempts INTEGER, since REAL);
CREATE TABLE IF NOT EXISTS confirmations(task_id INTEGER PRIMARY KEY, recipient_id TEXT, email TEXT, confirmed_at REAL);
CREATE TABLE IF NOT EXISTS allowed(kind TEXT NOT NULL, target_id TEXT NOT NULL, PRIMARY KEY(kind,target_id));
CREATE TABLE IF NOT EXISTS scopes(task_id INTEGER PRIMARY KEY, expires REAL, can_read INTEGER, can_send INTEGER, review INTEGER, restricted INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS approval_risks(approval_id INTEGER PRIMARY KEY, level TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS pending(id INTEGER PRIMARY KEY, task_id INTEGER, owner TEXT, tool TEXT, args TEXT, target TEXT, expires REAL, status TEXT);
CREATE TABLE IF NOT EXISTS disabled(tool TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, task_id INTEGER, event TEXT, tool TEXT);
CREATE TABLE IF NOT EXISTS documents(id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approvals(task_id INTEGER NOT NULL, kind TEXT NOT NULL, target_id TEXT NOT NULL,
                                     PRIMARY KEY(task_id,kind,target_id));
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, task_id INTEGER,
                                 tool TEXT, target TEXT, decision TEXT, reason TEXT);
CREATE INDEX IF NOT EXISTS idx_tasks_owner ON tasks(owner);
CREATE INDEX IF NOT EXISTS idx_audit_task ON audit(task_id);
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, task_id INTEGER,
                                    source TEXT, category TEXT, severity TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS idx_findings_task ON findings(task_id);
"""
SESSION_TTL = 8 * 3600
# Demo-only accounts. Two roles; the role is always looked up on the server.
DEMO_ACCOUNTS = [("alice", "Employee", "alice123"), ("bob", "Employee", "bob123"), ("root", "Admin", "root123")]


class _Connection(sqlite3.Connection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.lock = RLock()


def _serialized(operation):
    """FastAPI shares one connection. Keep each operation within one request."""
    @wraps(operation)
    def wrapped(con, *args, **kwargs):
        with con.lock:
            return operation(con, *args, **kwargs)
    return wrapped


def connect(path=":memory:"):
    if path != ":memory:":
        import os
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        os.chmod(path, 0o600)
    con = sqlite3.connect(path, check_same_thread=False, factory=_Connection)
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    # Earlier personal workspaces stored extracted text, including text from PDFs.
    if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='uploads'").fetchone():
        with con:
            con.execute("""INSERT OR IGNORE INTO documents(id,owner,name,data)
                           SELECT id,owner,label,CAST(content AS BLOB) FROM uploads""")
    if "finding" not in {r["name"] for r in con.execute("PRAGMA table_info(audit)") }:
        con.execute("ALTER TABLE audit ADD COLUMN finding TEXT")
    with con:
        con.execute("""INSERT OR IGNORE INTO scopes(task_id,expires,can_read,can_send,review)
            SELECT id, ?, EXISTS(SELECT 1 FROM approvals WHERE task_id=tasks.id AND kind='file'),
            EXISTS(SELECT 1 FROM approvals WHERE task_id=tasks.id AND kind='recipient'), 0 FROM tasks""", (time.time()+3600,))
    with con:
        con.execute("BEGIN IMMEDIATE")
        if "actor" not in {r["name"] for r in con.execute("PRAGMA table_info(audit)")}:
            con.execute("ALTER TABLE audit ADD COLUMN actor TEXT")
    return con


def _hash(pw, salt_hex):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt_hex), 100_000).hex()


@_serialized
def seed(con):
    with con:
        con.execute("BEGIN IMMEDIATE")
        if con.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            return
        for user, role, pw in DEMO_ACCOUNTS:
            salt = secrets.token_hex(16)
            con.execute("INSERT INTO users VALUES(?,?,?,?)", (user, role, salt, _hash(pw, salt)))
        con.executemany("INSERT INTO allowed VALUES(?,?)",
                        [("file", "client_feedback"), ("file", "team_notes"),
                         ("recipient", "colleague"), ("recipient", "other_colleague")])


@_serialized
def create_user(con, username, password, role):
    """Insert once so a duplicate signup cannot change an existing account."""
    salt = secrets.token_hex(16)
    with con:
        row = con.execute(
            "INSERT INTO users(username, role, pw_salt, pw_hash) VALUES(?,?,?,?) "
            "ON CONFLICT(username) DO NOTHING",
            (username, role, salt, _hash(password, salt)),
        )
    return row.rowcount == 1


class LoginLimited(Exception):
    """Five failed attempts for an account within one minute."""


@_serialized
def logout(con, token):
    with con:
        con.execute("DELETE FROM sessions WHERE token=?", (token,))


# ---------- identity ----------
@_serialized
def login(con, username, password):
    """Returns (token, role) or None. Identity then comes from the token, never from the client."""
    now = time.time()
    with con:
        con.execute("BEGIN IMMEDIATE")
        con.execute("DELETE FROM sessions WHERE created <= ?", (now - SESSION_TTL,))
        con.execute("DELETE FROM login_failures WHERE since <= ?", (now - 60,))
        failure = con.execute("SELECT attempts FROM login_failures WHERE username=?", (username,)).fetchone()
        if failure and failure["attempts"] >= 5:
            raise LoginLimited()
        r = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not r or not hmac.compare_digest(r["pw_hash"], _hash(password, r["pw_salt"])):
            if r:
                con.execute("INSERT INTO login_failures VALUES(?,1,?) ON CONFLICT(username) "
                            "DO UPDATE SET attempts=attempts+1", (username, now))
            return None
        con.execute("DELETE FROM login_failures WHERE username=?", (username,))
        token = secrets.token_urlsafe(24)
        con.execute("INSERT INTO sessions VALUES(?,?,?)", (token, username, now))
        return token, r["role"]


@_serialized
def user_for_token(con, token):
    r = con.execute("SELECT username, created FROM sessions WHERE token=?", (token,)).fetchone()
    if not r or time.time() - r["created"] > SESSION_TTL:
        return None
    return r["username"]


@_serialized
def role_of(con, user):
    r = con.execute("SELECT role FROM users WHERE username=?", (user,)).fetchone()
    return r["role"] if r else None


# ---------- allowed lists (Admin) ----------
@_serialized
def allowed_ids(con, kind):
    return [r["target_id"] for r in con.execute("SELECT target_id FROM allowed WHERE kind=?", (kind,))]


@_serialized
def is_allowlisted(con, kind, target_id):
    return con.execute("SELECT 1 FROM allowed WHERE kind=? AND target_id=?", (kind, target_id)).fetchone() is not None


@_serialized
def set_allowed(con, actor, kind, ids):
    """Admin only. Employees get PermissionError."""
    if role_of(con, actor) != "Admin":
        raise PermissionError("only Admin can change allowed lists")
    if kind not in ("file", "recipient"):
        raise ValueError("kind must be file or recipient")
    catalog = set(FILES) | set(documents(con)) if kind == "file" else recipients(con)
    targets = set(ids)
    if kind == "file" and any(FILES.get(i, {}).get("protected") for i in targets):
        raise ValueError("protected files cannot be allowed")
    if targets.difference(catalog):
        raise ValueError("unknown catalog ID")
    with con:
        con.execute("DELETE FROM allowed WHERE kind=?", (kind,))
        con.executemany("INSERT INTO allowed VALUES(?,?)", [(kind, i) for i in sorted(targets)])



# ---------- tasks and approvals ----------
@_serialized
def add_approval(con, task_id, kind, target_id):
    """Raw insert. create_task is the normal path; tests use this to plant a protected file."""
    con.execute("INSERT INTO approvals VALUES(?,?,?) ON CONFLICT DO NOTHING", (task_id, kind, target_id))
    con.commit()


@_serialized
def create_task(con, owner, file_id=None, recipient_id=None, confirmed_email=None, *, review=False, ttl=3600, operations=None):
    """Employee picks from allowed lists only. Approvals come from the user, never the assistant."""
    with con:
        con.execute("BEGIN IMMEDIATE")
        if role_of(con, owner) is None:
            raise PermissionError("unknown user")
        if file_id and file_id not in FILES and file_id not in documents(con, owner):
            raise PermissionError("Unknown document")
        if file_id and FILES.get(file_id, {}).get("protected"):
            raise PermissionError("protected file")
        if recipient_id and (not confirmed_email or confirmed_email != recipients(con, owner).get(recipient_id)):
            raise PermissionError("confirm the exact recipient email for this task")
        if file_id and not is_allowlisted(con, "file", file_id):
            raise PermissionError(f"file {file_id} not in allowed list")
        if recipient_id and not is_allowlisted(con, "recipient", recipient_id):
            raise PermissionError(f"recipient {recipient_id} not in allowed list")
        tid = con.execute("INSERT INTO tasks(owner) VALUES(?) RETURNING id", (owner,)).fetchone()["id"]
        can_read = bool(file_id) and (operations is None or "read_file" in operations)
        can_send = bool(recipient_id) and (operations is None or "send_email" in operations)
        con.execute("INSERT INTO scopes VALUES(?,?,?,?,?,0)", (tid,time.time()+ttl,int(can_read),int(can_send),int(review)))
        if file_id:
            con.execute("INSERT INTO approvals VALUES(?,?,?)", (tid, "file", file_id))
        if recipient_id:
            con.execute("INSERT INTO confirmations VALUES(?,?,?,?)", (tid, recipient_id, confirmed_email, time.time()))
            con.execute("INSERT INTO approvals VALUES(?,?,?)", (tid, "recipient", recipient_id))
    return tid


@_serialized
def revoke_approval(con, actor, task_id, kind, target_id):
    t = get_task(con, task_id)
    if t is None or (t["owner"] != actor and role_of(con, actor) != "Admin"):
        raise PermissionError("not your task")
    con.execute("DELETE FROM approvals WHERE task_id=? AND kind=? AND target_id=?", (task_id, kind, target_id))
    con.commit()


@_serialized
def get_task(con, task_id):
    return con.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()


@_serialized
def tasks_for(con, user):
    if role_of(con, user) == "Admin":
        rows = con.execute("SELECT * FROM tasks ORDER BY id DESC")
    else:
        rows = con.execute("SELECT * FROM tasks WHERE owner=? ORDER BY id DESC", (user,))
    return [dict(row) for row in rows]


@_serialized
def is_approved(con, task_id, kind, target_id):
    if kind == "recipient" and not con.execute(
        "SELECT 1 FROM confirmations WHERE task_id=? AND recipient_id=? AND email=?",
        (task_id, target_id, recipients(con).get(target_id))
    ).fetchone():
        return False
    return con.execute("SELECT 1 FROM approvals WHERE task_id=? AND kind=? AND target_id=?",
                       (task_id, kind, target_id)).fetchone() is not None


@_serialized
def approved_ids(con, task_id, kind):
    return [r["target_id"] for r in con.execute(
        "SELECT target_id FROM approvals WHERE task_id=? AND kind=?", (task_id, kind))]


# ---------- audit (ids + decision only: no document text, no email bodies) ----------
@_serialized
def log_audit(con, task_id, tool, target, allowed, reason, actor=None, finding=None):
    con.execute("INSERT INTO audit(ts,task_id,tool,target,decision,reason,actor,finding) VALUES(?,?,?,?,?,?,?,?)",
                (time.time(), task_id, tool, target, "REQUIRE_APPROVAL" if reason == "REQUIRE_APPROVAL" else "ALLOW" if allowed else "BLOCK", reason, actor, finding))
    con.commit()


@_serialized
def audit_rows(con, user=None, limit=100, decision=None, task_id=None, tool=None, owner=None):
    """user=None -> everything (internal). Otherwise Employees see only rows for their own tasks; Admin sees all.
    Optional filters are applied in SQL BEFORE the limit, so old events are never cut off by newer unrelated ones."""
    scoped = user is not None and role_of(con, user) != "Admin"
    where, args = [], []
    if scoped:
        where.append("t.owner=?"); args.append(user)
    if owner:
        where.append("t.owner=?"); args.append(owner)
    if decision:
        where.append("a.decision=?"); args.append(decision.upper())
    if task_id is not None:
        where.append("a.task_id=?"); args.append(task_id)
    if tool:
        where.append("a.tool=?"); args.append(tool)
    sql = ("SELECT a.* FROM audit a" + (" JOIN tasks t ON t.id=a.task_id" if scoped or owner else "") +
           (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY a.id DESC LIMIT ?")
    return [dict(r) for r in con.execute(sql, (*args, limit))]

@_serialized
def documents(con, user=None):
    query = "SELECT id,name FROM documents"
    rows = con.execute(query) if user is None else con.execute(query + " WHERE owner=?", (user,))
    return {row["id"]: row["name"] for row in rows}


@_serialized
def store_document(con, user, name, data):
    fid = "doc_" + secrets.token_hex(12)
    cloud = getattr(con, "cloud", None)
    if cloud:
        cloud.object("POST", fid, data)
    try:
        with con:
            con.execute("INSERT INTO documents VALUES(?,?,?,?)", (fid, user, name, b"" if cloud else data))
    except Exception:
        if cloud:
            cloud.object("DELETE", fid)
        raise
    return fid


@_serialized
def recipients(con, owner=None):
    sql = "SELECT id,email FROM contacts"
    rows = con.execute(sql) if owner is None else con.execute(sql + " WHERE owner=?", (owner,))
    return RECIPIENTS | {row["id"]: row["email"] for row in rows}


@_serialized
def request_recipient(con, owner, email):
    with con:
        con.execute("INSERT INTO contacts VALUES(?,?,?) ON CONFLICT(owner,email) DO NOTHING",
                    ("contact_" + secrets.token_hex(12), owner, email))
        return con.execute("SELECT id FROM contacts WHERE owner=? AND email=?", (owner,email)).fetchone()["id"]

@_serialized
def log_finding(con, task_id, source, category, severity, detail):
    with con:
        con.execute("INSERT INTO findings(ts,task_id,source,category,severity,detail) VALUES(?,?,?,?,?,?)",
                    (time.time(), task_id, source, category, severity, detail))


@_serialized
def has_findings(con, task_id):
    return con.execute("SELECT 1 FROM findings WHERE task_id=? LIMIT 1", (task_id,)).fetchone() is not None


@_serialized
def incident_trail(con, task_id):
    """Decisions and findings for one task, oldest first. Caller must check task ownership."""
    rows = [dict(r) | {"kind": "decision"} for r in con.execute(
        "SELECT ts,tool,target,decision,reason,actor FROM audit WHERE task_id=?", (task_id,))]
    rows += [dict(r) | {"kind": "finding"} for r in con.execute(
        "SELECT ts,source AS target,category AS reason,severity,detail FROM findings WHERE task_id=?", (task_id,))]
    return sorted(rows, key=lambda r: r["ts"])
