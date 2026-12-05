"""Server-only Supabase Auth, private Storage, and Postgres access."""
import os
import secrets
import time
from threading import RLock
from uuid import UUID

import httpx
from fastapi import HTTPException


class Postgres:
    def __init__(self, dsn):
        import psycopg
        from psycopg.rows import dict_row
        self.conn = psycopg.connect(dsn, autocommit=True, row_factory=dict_row,
                                    prepare_threshold=None, sslmode="require")
        self.conn.execute("SET search_path TO toolgate")
        self.conn.execute("SELECT username FROM users LIMIT 0")
        self.lock = RLock()

    def __enter__(self):
        self.conn.execute("BEGIN")
        return self

    def __exit__(self, exc_type, exc, tb):
        self.conn.execute("ROLLBACK" if exc_type else "COMMIT")

    def execute(self, query, params=()):
        if query == "BEGIN IMMEDIATE":
            return  # __enter__ already began the transaction
        return self.conn.execute(query.replace("?", "%s"), params)

    def executemany(self, query, params):
        with self.conn.cursor() as cursor:
            cursor.executemany(query.replace("?", "%s"), params)

    def commit(self):
        pass  # writes outside an explicit transaction use autocommit


class Supabase:
    def __init__(self):
        required = ("SUPABASE_URL", "SUPABASE_PUBLISHABLE_KEY",
                    "SUPABASE_SERVICE_ROLE_KEY", "SUPABASE_DB_URL")
        missing = [name for name in required if not os.environ.get(name, "").strip()]
        if missing:
            raise ValueError("Missing Supabase settings: " + ", ".join(missing))
        self.url = os.environ["SUPABASE_URL"].rstrip("/")
        if not self.url.startswith("https://"):
            raise ValueError("SUPABASE_URL requires HTTPS")
        self.public = os.environ["SUPABASE_PUBLISHABLE_KEY"]
        self.secret = os.environ["SUPABASE_SERVICE_ROLE_KEY"]
        self.db = Postgres(os.environ["SUPABASE_DB_URL"])

    def authenticate(self, email, password, signup=False):
        path = "signup" if signup else "token?grant_type=password"
        try:
            response = httpx.post(f"{self.url}/auth/v1/{path}", headers={"apikey": self.public},
                                  json={"email": email, "password": password}, timeout=12)
        except httpx.RequestError:
            raise HTTPException(503, "Cannot reach Supabase Auth.") from None
        if not response.is_success:
            raise HTTPException(429 if response.status_code == 429 else 400 if signup else 401,
                                "Account request failed. Check your email, password and confirmation status.")
        data = response.json()
        if signup:
            return {"confirmation_required": not bool(data.get("access_token"))}
        user_id = str(UUID(data["user"]["id"]))
        token = secrets.token_urlsafe(32)
        with self.db.lock, self.db:
            self.db.execute("INSERT INTO users(username,role) VALUES(?, 'Employee') ON CONFLICT DO NOTHING", (user_id,))
            self.db.execute("DELETE FROM sessions WHERE created <= ?", (time.time()-28800,))
            self.db.execute("INSERT INTO sessions VALUES(?,?,?)", (token, user_id, time.time()))
            role = self.db.execute("SELECT role FROM users WHERE username=?", (user_id,)).fetchone()["role"]
        return {"token": token, "role": role, "user": data["user"]["email"]}
        if not response.is_success:
    print("SUPABASE AUTH ERROR:", response.status_code, response.text)   # temporary
    raise HTTPException(...)

    def object(self, method, path, data=None):
        headers = {"apikey": self.secret, "Content-Type": "application/octet-stream"}
        if not self.secret.startswith("sb_secret_"):
            headers["Authorization"] = "Bearer " + self.secret
        try:
            response = httpx.request(method, f"{self.url}/storage/v1/object/toolgate-private/{path}",
                                     content=data, headers=headers, timeout=15)
            response.raise_for_status()
        except httpx.HTTPError:
            raise HTTPException(502, "Private document storage is unavailable.") from None
        return response.content
