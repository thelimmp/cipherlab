"""Storage abstraction supporting MongoDB 7 and an in-memory store for tests/demos."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

import bcrypt
from bson import ObjectId
from bson.errors import InvalidId
from pymongo import DESCENDING, MongoClient

DEMO_EMAIL = "andersson@cipherlab.demo"
DEMO_PASS = "Cipher123!"
DEMO_NAME = "Andersson Cutisaca"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def _safe_iso(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val.isoformat()
    return str(val)


class MongoStore:
    def __init__(self, uri: str, db_name: str = "cipherlab"):
        self.client = MongoClient(uri, serverSelectionTimeoutMS=5000)
        self.db = self.client[db_name]
        self._ensure_indexes()

    def _ensure_indexes(self) -> None:
        self.db.users.create_index("email", unique=True)
        self.db.users.create_index("oauth_id")
        self.db.history.create_index([("user_id", 1), ("created_at", DESCENDING)])
        self.db.login_events.create_index([("user_id", 1), ("logged_at", DESCENDING)])

    def is_healthy(self) -> bool:
        try:
            self.client.admin.command("ping")
            return True
        except Exception:
            return False

    def create_user(
        self,
        email: str,
        name: str,
        password: str | None = None,
        provider: str = "local",
        oauth_id: str | None = None,
        avatar: str | None = None,
    ) -> dict:
        doc = {
            "email": email.strip().lower(),
            "name": name.strip(),
            "password": _hash_password(password) if password else None,
            "provider": provider,
            "oauth_id": oauth_id,
            "avatar": avatar,
            "totp_secret": None,
            "totp_enabled": False,
            "created_at": utc_now(),
            "last_login": None,
        }
        res = self.db.users.insert_one(doc)
        doc["_id"] = str(res.inserted_id)
        return doc

    def find_user_by_email(self, email: str) -> dict | None:
        doc = self.db.users.find_one({"email": email.strip().lower()})
        if doc:
            doc["_id"] = str(doc["_id"])
        return doc

    def find_user_by_oauth(self, provider: str, oauth_id: str) -> dict | None:
        doc = self.db.users.find_one({"provider": provider, "oauth_id": oauth_id})
        if doc:
            doc["_id"] = str(doc["_id"])
        return doc

    def find_user_by_id(self, user_id: str) -> dict | None:
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return None
        doc = self.db.users.find_one({"_id": oid})
        if doc:
            doc["_id"] = str(doc["_id"])
        return doc

    def update_user(self, user_id: str, fields: dict) -> None:
        try:
            oid = ObjectId(user_id)
        except (InvalidId, TypeError):
            return
        self.db.users.update_one({"_id": oid}, {"$set": fields})

    def verify_password(self, user: dict, password: str) -> bool:
        hashed = user.get("password")
        if not hashed or not password:
            return False
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))

    def save_history(self, user_id: str, operation: dict) -> dict:
        record = {"user_id": user_id, "created_at": utc_now(), **operation}
        res = self.db.history.insert_one(record)
        record["_id"] = str(res.inserted_id)
        record["created_at"] = _safe_iso(record["created_at"])
        return record

    def get_user_history(self, user_id: str, limit: int = 50) -> list[dict]:
        cursor = self.db.history.find(
            {"user_id": user_id},
            sort=[("created_at", DESCENDING)],
            limit=limit,
        )
        out = []
        for r in cursor:
            r["_id"] = str(r["_id"])
            r["created_at"] = _safe_iso(r.get("created_at"))
            out.append(r)
        return out

    def save_login_event(self, user_id: str, provider: str, ip: str | None = None) -> None:
        now = utc_now()
        self.db.login_events.insert_one(
            {"user_id": user_id, "provider": provider, "ip": ip, "logged_at": now}
        )
        self.update_user(user_id, {"last_login": now})

    def get_login_events(self, user_id: str, limit: int = 15) -> list[dict]:
        cursor = self.db.login_events.find(
            {"user_id": user_id},
            sort=[("logged_at", DESCENDING)],
            limit=limit,
        )
        out = []
        for e in cursor:
            e["_id"] = str(e["_id"])
            e["logged_at"] = _safe_iso(e.get("logged_at"))
            out.append(e)
        return out

    def ensure_demo_user(self) -> bool:
        if self.find_user_by_email(DEMO_EMAIL):
            return False
        self.create_user(email=DEMO_EMAIL, name=DEMO_NAME, password=DEMO_PASS)
        return True


class MemoryStore:
    def __init__(self, seed_demo: bool = False):
        self._users: dict[str, dict] = {}
        self._history: list[dict] = []
        self._logins: list[dict] = []
        if seed_demo:
            self.ensure_demo_user()

    def is_healthy(self) -> bool:
        return True

    def create_user(
        self,
        email: str,
        name: str,
        password: str | None = None,
        provider: str = "local",
        oauth_id: str | None = None,
        avatar: str | None = None,
    ) -> dict:
        uid = str(uuid.uuid4())
        doc = {
            "_id": uid,
            "email": email.strip().lower(),
            "name": name.strip(),
            "password": _hash_password(password) if password else None,
            "provider": provider,
            "oauth_id": oauth_id,
            "avatar": avatar,
            "totp_secret": None,
            "totp_enabled": False,
            "created_at": utc_now(),
            "last_login": None,
        }
        self._users[uid] = doc
        return dict(doc)

    def find_user_by_email(self, email: str) -> dict | None:
        target = email.strip().lower()
        for doc in self._users.values():
            if doc["email"] == target:
                return dict(doc)
        return None

    def find_user_by_oauth(self, provider: str, oauth_id: str) -> dict | None:
        for doc in self._users.values():
            if doc["provider"] == provider and doc["oauth_id"] == oauth_id:
                return dict(doc)
        return None

    def find_user_by_id(self, user_id: str) -> dict | None:
        doc = self._users.get(str(user_id))
        return dict(doc) if doc else None

    def update_user(self, user_id: str, fields: dict) -> None:
        if user_id in self._users:
            self._users[user_id].update(fields)

    def verify_password(self, user: dict, password: str) -> bool:
        hashed = user.get("password")
        if not hashed or not password:
            return False
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))

    def save_history(self, user_id: str, operation: dict) -> dict:
        record = {
            "_id": str(uuid.uuid4()),
            "user_id": user_id,
            "created_at": utc_now(),
            **operation,
        }
        self._history.insert(0, record)
        out = dict(record)
        out["created_at"] = _safe_iso(out["created_at"])
        return out

    def get_user_history(self, user_id: str, limit: int = 50) -> list[dict]:
        rows = [r for r in self._history if r["user_id"] == user_id][:limit]
        return [{**r, "created_at": _safe_iso(r["created_at"])} for r in rows]

    def save_login_event(self, user_id: str, provider: str, ip: str | None = None) -> None:
        now = utc_now()
        self._logins.insert(
            0,
            {"_id": str(uuid.uuid4()), "user_id": user_id, "provider": provider, "ip": ip, "logged_at": now},
        )
        self.update_user(user_id, {"last_login": now})

    def get_login_events(self, user_id: str, limit: int = 15) -> list[dict]:
        rows = [e for e in self._logins if e["user_id"] == user_id][:limit]
        return [{**e, "logged_at": _safe_iso(e["logged_at"])} for e in rows]

    def ensure_demo_user(self) -> bool:
        if self.find_user_by_email(DEMO_EMAIL):
            return False
        self.create_user(email=DEMO_EMAIL, name=DEMO_NAME, password=DEMO_PASS)
        return True
