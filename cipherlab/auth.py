"""Authentication helpers: JWT, TOTP MFA, and CSRF-protected OAuth2."""
from __future__ import annotations

import base64
import io
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlencode

import jwt
import pyotp
import qrcode
import requests
from flask import jsonify, request

JWT_EXPIRY_HOURS = 24
STATE_TTL_SECONDS = 600


def get_jwt_secret() -> str:
    return os.getenv("JWT_SECRET_KEY", "dev-jwt-secret-change-in-production")


# ─── JWT ──────────────────────────────────────────────────────────────────────

def generate_token(user_id: str, email: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "email": email,
        "iat": now,
        "exp": now + timedelta(hours=JWT_EXPIRY_HOURS),
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm="HS256")


def decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, get_jwt_secret(), algorithms=["HS256"])
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None


def make_require_auth(store):
    def require_auth(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            header = request.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                return jsonify({"error": "Token requerido"}), 401
            token = header.split(" ", 1)[1].strip()
            payload = decode_token(token)
            if not payload:
                return jsonify({"error": "Token inválido o expirado"}), 401
            user = store.find_user_by_id(payload["sub"])
            if not user:
                return jsonify({"error": "Usuario no válido"}), 401
            request.user_id = user["_id"]
            request.user_email = user["email"]
            return fn(*args, **kwargs)

        return wrapper

    return require_auth


# ─── TOTP / MFA ───────────────────────────────────────────────────────────────

def generate_totp_secret() -> str:
    return pyotp.random_base32()


def get_totp_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name="CipherLab")


def generate_qr_base64(uri: str) -> str:
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def verify_totp(secret: str, code: str) -> bool:
    if not secret or not code:
        return False
    return bool(pyotp.TOTP(secret).verify(str(code).strip(), valid_window=1))


# ─── OAuth2 CSRF State Store ─────────────────────────────────────────────────

class OAuthStateStore:
    def __init__(self, ttl_seconds: int = STATE_TTL_SECONDS):
        self.ttl = ttl_seconds
        self._tokens: dict[str, tuple[str, float]] = {}

    def issue(self, provider: str) -> str:
        self._prune()
        state = secrets.token_urlsafe(24)
        self._tokens[state] = (provider, time.time() + self.ttl)
        return state

    def consume(self, provider: str, state: str | None) -> bool:
        self._prune()
        if not state or state not in self._tokens:
            return False
        expected_provider, expires_at = self._tokens.pop(state)
        return expected_provider == provider and time.time() <= expires_at

    def _prune(self) -> None:
        now = time.time()
        expired = [k for k, (_, exp) in self._tokens.items() if exp < now]
        for k in expired:
            del self._tokens[k]


def oauth_status() -> dict[str, bool]:
    return {
        "google": bool(os.getenv("GOOGLE_CLIENT_ID") and os.getenv("GOOGLE_CLIENT_SECRET")),
        "facebook": bool(os.getenv("FACEBOOK_APP_ID") and os.getenv("FACEBOOK_APP_SECRET")),
    }


def get_google_auth_url(state: str) -> str:
    params = {
        "client_id": os.getenv("GOOGLE_CLIENT_ID", ""),
        "redirect_uri": os.getenv("GOOGLE_REDIRECT_URI", "http://localhost:5000/auth/google/callback"),
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "access_type": "offline",
    }
    return "https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params)


def exchange_google_code(code: str) -> dict | None:
    resp = requests.post(
        "https://oauth2.googleapis.com/token",
        data={
            "code": code,
            "client_id": os.getenv("GOOGLE_CLIENT_ID", ""),
            "client_secret": os.getenv("GOOGLE_CLIENT_SECRET", ""),
            "redirect_uri": os.getenv("GOOGLE_REDIRECT_URI", "http://localhost:5000/auth/google/callback"),
            "grant_type": "authorization_code",
        },
        timeout=10,
    )
    if not resp.ok:
        return None
    access_token = resp.json().get("access_token")
    info = requests.get(
        "https://www.googleapis.com/oauth2/v3/userinfo",
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=10,
    )
    return info.json() if info.ok else None


def get_facebook_auth_url(state: str) -> str:
    params = {
        "client_id": os.getenv("FACEBOOK_APP_ID", ""),
        "redirect_uri": os.getenv("FACEBOOK_REDIRECT_URI", "http://localhost:5000/auth/facebook/callback"),
        "state": state,
        "scope": "email,public_profile",
    }
    return "https://www.facebook.com/v19.0/dialog/oauth?" + urlencode(params)


def exchange_facebook_code(code: str) -> dict | None:
    resp = requests.get(
        "https://graph.facebook.com/v19.0/oauth/access_token",
        params={
            "client_id": os.getenv("FACEBOOK_APP_ID", ""),
            "client_secret": os.getenv("FACEBOOK_APP_SECRET", ""),
            "redirect_uri": os.getenv("FACEBOOK_REDIRECT_URI", "http://localhost:5000/auth/facebook/callback"),
            "code": code,
        },
        timeout=10,
    )
    if not resp.ok:
        return None
    access_token = resp.json().get("access_token")
    info = requests.get(
        "https://graph.facebook.com/me",
        params={"fields": "id,name,email,picture", "access_token": access_token},
        timeout=10,
    )
    return info.json() if info.ok else None


def upsert_oauth_user(store, provider: str, oauth_id: str, email: str, name: str, avatar: str | None = None) -> dict:
    user = store.find_user_by_oauth(provider, oauth_id)
    if user:
        return user
    existing = store.find_user_by_email(email)
    if existing:
        store.update_user(existing["_id"], {"oauth_id": oauth_id, "provider": provider, "avatar": avatar})
        return store.find_user_by_id(existing["_id"])
    return store.create_user(email=email, name=name, provider=provider, oauth_id=oauth_id, avatar=avatar)
