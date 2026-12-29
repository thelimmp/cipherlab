"""CipherLab Flask application factory (unified UI + REST API)."""
from __future__ import annotations

import os
import time
from collections import Counter

from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, render_template, request, send_from_directory
from flask_cors import CORS
from werkzeug.utils import secure_filename

from cipherlab import auth as auth_mod
from cipherlab import crypto_engine as ce
from cipherlab.storage import DEMO_EMAIL, MemoryStore, MongoStore, utc_now

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CHARTS_DIR = os.path.join(BASE_DIR, "static", "charts")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(CHARTS_DIR, exist_ok=True)
os.makedirs(UPLOAD_DIR, exist_ok=True)


def _safe_user(user: dict) -> dict:
    created = user.get("created_at")
    last = user.get("last_login")
    return {
        "id": user.get("_id"),
        "email": user.get("email"),
        "name": user.get("name"),
        "avatar": user.get("avatar"),
        "provider": user.get("provider", "local"),
        "totp_enabled": bool(user.get("totp_enabled", False)),
        "created_at": created.isoformat() if hasattr(created, "isoformat") else created,
        "last_login": last.isoformat() if hasattr(last, "isoformat") else last,
    }


def _build_store(storage_mode: str | None = None, seed_demo: bool | None = None):
    mode = (storage_mode or os.getenv("STORAGE_MODE") or "memory").lower()
    if seed_demo is None:
        seed_demo = os.getenv("SEED_DEMO", "true").lower() != "false"

    if mode == "mongo":
        uri = os.getenv("MONGODB_URI", "mongodb://localhost:27017/cipherlab")
        db_name = os.getenv("MONGO_DB", "cipherlab")
        store = MongoStore(uri=uri, db_name=db_name)
        if seed_demo:
            store.ensure_demo_user()
        return store, "mongo", seed_demo

    store = MemoryStore(seed_demo=seed_demo)
    return store, "memory", seed_demo


def create_app(store=None, storage_mode: str | None = None, seed_demo: bool | None = None) -> Flask:
    app = Flask(
        __name__,
        template_folder=os.path.join(BASE_DIR, "templates"),
        static_folder=os.path.join(BASE_DIR, "static"),
    )
    app.secret_key = os.getenv("FLASK_SECRET_KEY", "dev-secret-change-in-production")
    app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB CSV cap
    CORS(app)

    if store is None:
        store, active_mode, demo_enabled = _build_store(storage_mode, seed_demo)
    else:
        active_mode = storage_mode or "memory"
        demo_enabled = bool(seed_demo)

    state_store = auth_mod.OAuthStateStore()
    require_auth = auth_mod.make_require_auth(store)

    app.config["CIPHERLAB_STORE"] = store
    app.config["CIPHERLAB_MODE"] = active_mode
    app.config["CIPHERLAB_OAUTH_STATES"] = state_store

    # ─── Frontend ─────────────────────────────────────────────────────────────

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/static/charts/<path:filename>")
    def serve_chart(filename: str):
        return send_from_directory(CHARTS_DIR, filename)

    # ─── Health ───────────────────────────────────────────────────────────────

    @app.route("/api/health")
    def health():
        ok = store.is_healthy()
        return (
            jsonify(
                {
                    "status": "healthy" if ok else "degraded",
                    "storage": active_mode,
                    "demo_accounts": demo_enabled,
                    "demo_email": DEMO_EMAIL if demo_enabled else None,
                    "oauth": auth_mod.oauth_status(),
                    "algorithms": ce.ALGO_INFO,
                    "timestamp": utc_now().isoformat(),
                }
            ),
            200 if ok else 503,
        )

    @app.route("/api/auth/oauth-status")
    def oauth_status_route():
        return jsonify(auth_mod.oauth_status())

    # ─── Local Auth ───────────────────────────────────────────────────────────

    @app.route("/api/auth/register", methods=["POST"])
    def register():
        data = request.get_json(silent=True) or {}
        email = str(data.get("email", "")).strip().lower()
        name = str(data.get("name", "")).strip()
        password = str(data.get("password", ""))

        if not email or not name or not password:
            return jsonify({"error": "Todos los campos son requeridos"}), 400
        if "@" not in email:
            return jsonify({"error": "Correo electrónico inválido"}), 400
        if len(password) < 8:
            return jsonify({"error": "La contraseña debe tener al menos 8 caracteres"}), 400
        if store.find_user_by_email(email):
            return jsonify({"error": "El correo ya está registrado"}), 409

        user = store.create_user(email=email, name=name, password=password)
        store.save_login_event(user["_id"], "local", request.remote_addr)
        token = auth_mod.generate_token(user["_id"], email)
        return jsonify({"token": token, "user": _safe_user(user)}), 201

    @app.route("/api/auth/login", methods=["POST"])
    def login():
        data = request.get_json(silent=True) or {}
        email = str(data.get("email", "")).strip().lower()
        password = str(data.get("password", ""))
        totp_code = str(data.get("totp_code", "")).strip()

        user = store.find_user_by_email(email)
        if not user or not store.verify_password(user, password):
            return jsonify({"error": "Credenciales inválidas"}), 401

        if user.get("totp_enabled"):
            if not totp_code:
                return jsonify({"mfa_required": True, "message": "Ingresa tu código TOTP de 6 dígitos"}), 200
            if not auth_mod.verify_totp(user.get("totp_secret", ""), totp_code):
                return jsonify({"error": "Código TOTP inválido"}), 401

        store.save_login_event(user["_id"], "local", request.remote_addr)
        refreshed = store.find_user_by_id(user["_id"]) or user
        token = auth_mod.generate_token(user["_id"], email)
        return jsonify({"token": token, "user": _safe_user(refreshed)})

    @app.route("/api/auth/me")
    @require_auth
    def me():
        user = store.find_user_by_id(request.user_id)
        return jsonify({"user": _safe_user(user)})

    # ─── OAuth2 with CSRF State Verification ──────────────────────────────────

    @app.route("/auth/google")
    def google_login():
        if not auth_mod.oauth_status()["google"]:
            return jsonify({"error": "Google OAuth2 no está configurado en .env"}), 501
        state = state_store.issue("google")
        return redirect(auth_mod.get_google_auth_url(state))

    @app.route("/auth/google/callback")
    def google_callback():
        state = request.args.get("state")
        if not state_store.consume("google", state):
            return jsonify({"error": "Parámetro state inválido o expirado (protección CSRF)"}), 400
        code = request.args.get("code")
        if not code:
            return redirect("/?error=google_denied")
        info = auth_mod.exchange_google_code(code)
        if not info:
            return redirect("/?error=google_failed")
        user = auth_mod.upsert_oauth_user(
            store, "google", info.get("sub", ""), info.get("email", ""), info.get("name", "Usuario"), info.get("picture")
        )
        store.save_login_event(user["_id"], "google", request.remote_addr)
        token = auth_mod.generate_token(user["_id"], user["email"])
        return redirect(f"/?token={token}")

    @app.route("/auth/facebook")
    def facebook_login():
        if not auth_mod.oauth_status()["facebook"]:
            return jsonify({"error": "Facebook OAuth2 no está configurado en .env"}), 501
        state = state_store.issue("facebook")
        return redirect(auth_mod.get_facebook_auth_url(state))

    @app.route("/auth/facebook/callback")
    def facebook_callback():
        state = request.args.get("state")
        if not state_store.consume("facebook", state):
            return jsonify({"error": "Parámetro state inválido o expirado (protección CSRF)"}), 400
        code = request.args.get("code")
        if not code:
            return redirect("/?error=fb_denied")
        info = auth_mod.exchange_facebook_code(code)
        if not info:
            return redirect("/?error=fb_failed")
        avatar = info.get("picture", {}).get("data", {}).get("url")
        user = auth_mod.upsert_oauth_user(
            store,
            "facebook",
            info.get("id", ""),
            info.get("email", f"{info.get('id', 'fb')}@facebook.local"),
            info.get("name", "Usuario"),
            avatar,
        )
        store.save_login_event(user["_id"], "facebook", request.remote_addr)
        token = auth_mod.generate_token(user["_id"], user["email"])
        return redirect(f"/?token={token}")

    # ─── TOTP / MFA ───────────────────────────────────────────────────────────

    @app.route("/api/auth/totp/setup", methods=["POST"])
    @require_auth
    def totp_setup():
        user = store.find_user_by_id(request.user_id)
        secret = auth_mod.generate_totp_secret()
        uri = auth_mod.get_totp_uri(secret, user["email"])
        qr_b64 = auth_mod.generate_qr_base64(uri)
        store.update_user(request.user_id, {"totp_secret": secret})
        return jsonify({"secret": secret, "uri": uri, "qr": f"data:image/png;base64,{qr_b64}"})

    @app.route("/api/auth/totp/verify", methods=["POST"])
    @require_auth
    def totp_verify():
        data = request.get_json(silent=True) or {}
        code = str(data.get("code", "")).strip()
        user = store.find_user_by_id(request.user_id)
        if not user or not user.get("totp_secret"):
            return jsonify({"error": "Primero genera el código QR de MFA"}), 400
        if not auth_mod.verify_totp(user["totp_secret"], code):
            return jsonify({"error": "Código TOTP inválido. Verifica la hora de tu dispositivo."}), 400
        store.update_user(request.user_id, {"totp_enabled": True})
        return jsonify({"message": "MFA/TOTP activado correctamente", "totp_enabled": True})

    @app.route("/api/auth/totp/disable", methods=["POST"])
    @require_auth
    def totp_disable():
        data = request.get_json(silent=True) or {}
        password = str(data.get("password", ""))
        totp_code = str(data.get("totp_code", "")).strip()
        user = store.find_user_by_id(request.user_id)

        if not user.get("totp_enabled"):
            return jsonify({"error": "MFA no está activo"}), 400

        verified = False
        if password and store.verify_password(user, password):
            verified = True
        elif totp_code and auth_mod.verify_totp(user.get("totp_secret", ""), totp_code):
            verified = True

        if not verified:
            return jsonify({"error": "Por seguridad, ingresa tu contraseña actual o un código TOTP válido."}), 400

        store.update_user(request.user_id, {"totp_enabled": False, "totp_secret": None})
        return jsonify({"message": "MFA/TOTP desactivado", "totp_enabled": False})

    # ─── Crypto Lab (Encrypt / Decrypt / Sign / Verify) ───────────────────────

    @app.route("/api/crypto/encrypt", methods=["POST"])
    @require_auth
    def crypto_encrypt():
        data = request.get_json(silent=True) or {}
        algo = str(data.get("algorithm", "AES-GCM")).upper()
        text = str(data.get("text", ""))
        if not text:
            return jsonify({"error": "El texto no puede estar vacío"}), 400

        algo_map = {
            "AES-GCM": (ce.aes_gcm_encrypt, "encrypt"),
            "AES-CBC": (ce.aes_encrypt, "encrypt"),
            "DES": (ce.des_encrypt, "encrypt"),
            "RSA": (ce.rsa_encrypt, "encrypt"),
            "ECC": (ce.ecc_sign, "sign"),
        }
        if algo not in algo_map:
            return jsonify({"error": f"Algoritmo no soportado: {algo}"}), 400

        fn, op_mode = algo_map[algo]
        t0 = time.perf_counter()
        result = fn(text.encode("utf-8"))
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        store.save_history(
            request.user_id,
            {
                "algorithm": algo,
                "mode": op_mode,
                "filename": None,
                "rows_processed": 0,
                "duration_ms": elapsed_ms,
                "data_size_kb": round(len(text.encode("utf-8")) / 1024.0, 3),
            },
        )
        return jsonify({"algorithm": algo, "mode": op_mode, "result": result, "duration_ms": elapsed_ms})

    @app.route("/api/crypto/decrypt", methods=["POST"])
    @require_auth
    def crypto_decrypt():
        data = request.get_json(silent=True) or {}
        algo = str(data.get("algorithm", "AES-GCM")).upper()
        try:
            t0 = time.perf_counter()
            if algo == "AES-GCM":
                plain = ce.aes_gcm_decrypt(
                    data.get("ciphertext", ""),
                    data.get("key", ""),
                    data.get("nonce", ""),
                    data.get("tag", ""),
                )
            elif algo == "AES-CBC":
                plain = ce.aes_decrypt(
                    data.get("ciphertext", ""),
                    data.get("key", ""),
                    data.get("iv", ""),
                )
            elif algo == "DES":
                plain = ce.des_decrypt(
                    data.get("ciphertext", ""),
                    data.get("key", ""),
                    data.get("iv", ""),
                )
            elif algo == "RSA":
                plain = ce.rsa_decrypt(data.get("ciphertext", ""), data.get("private_key", ""))
            else:
                return jsonify({"error": f"Algoritmo no descifrable: {algo}"}), 400

            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            return jsonify(
                {
                    "valid": True,
                    "algorithm": algo,
                    "plaintext": plain.decode("utf-8"),
                    "duration_ms": elapsed_ms,
                }
            )
        except Exception:
            return (
                jsonify(
                    {
                        "valid": False,
                        "algorithm": algo,
                        "error": "Integridad comprometida o parámetros inválidos: no se pudo descifrar/verificar.",
                    }
                ),
                400,
            )

    @app.route("/api/crypto/verify", methods=["POST"])
    @require_auth
    def crypto_verify():
        data = request.get_json(silent=True) or {}
        message = str(data.get("message", ""))
        signature = str(data.get("signature", ""))
        public_key = str(data.get("public_key", ""))
        if not signature or not public_key:
            return jsonify({"error": "Firma y clave pública son requeridas"}), 400

        valid = ce.ecc_verify(message.encode("utf-8"), signature, public_key)
        return jsonify(
            {
                "valid": valid,
                "algorithm": "ECC",
                "message": (
                    "Firma ECC válida: el mensaje es auténtico y no fue alterado."
                    if valid
                    else "Firma INVÁLIDA: el mensaje o la firma fueron modificados."
                ),
            }
        )

    # ─── Benchmark CSV ────────────────────────────────────────────────────────

    @app.route("/api/crypto/benchmark", methods=["POST"])
    @require_auth
    def crypto_benchmark():
        if "file" in request.files and request.files["file"].filename:
            f = request.files["file"]
            fname = secure_filename(f.filename)
            if not fname.lower().endswith(".csv"):
                return jsonify({"error": "Solo se permiten archivos .csv"}), 400
            raw = f.read()
            if not raw:
                return jsonify({"error": "El archivo CSV está vacío"}), 400
            rows = max(0, raw.count(b"\n") - 1)
            label = fname
        else:
            body = request.get_json(silent=True) or {}
            preset = str(body.get("preset", "pequeno")).lower()
            raw, rows, label = ce.get_demo_csv(preset)

        result = ce.benchmark_all(raw, CHARTS_DIR, rows=rows)
        result["filename"] = label

        store.save_history(
            request.user_id,
            {
                "algorithm": "ALL",
                "mode": "benchmark",
                "filename": label,
                "rows_processed": rows,
                "benchmark_results": result["timings_ms"],
                "winner": result["winner"],
                "chart_path": result.get("chart"),
                "duration_ms": round(sum(result["timings_ms"].values()), 3),
                "data_size_kb": result["data_size_kb"],
            },
        )
        return jsonify(result)

    # ─── History & Audit ──────────────────────────────────────────────────────

    @app.route("/api/user/history")
    @require_auth
    def user_history():
        history = store.get_user_history(request.user_id, limit=50)
        logins = store.get_login_events(request.user_id, limit=15)
        algo_counts = Counter(h.get("algorithm") for h in history if h.get("algorithm"))
        top_algo = algo_counts.most_common(1)[0][0] if algo_counts else "—"
        benchmarks = sum(1 for h in history if h.get("mode") == "benchmark")
        return jsonify(
            {
                "kpis": {
                    "total_ops": len(history),
                    "benchmarks": benchmarks,
                    "top_algorithm": top_algo,
                    "last_login": logins[0]["logged_at"] if logins else None,
                },
                "history": history,
                "logins": logins,
            }
        )

    return app


if __name__ == "__main__":
    port = int(os.getenv("FLASK_PORT", os.getenv("APP_PORT", "5000")))
    app = create_app()
    print(f"CipherLab iniciado en http://localhost:{port} (storage={app.config['CIPHERLAB_MODE']})")
    if app.config["CIPHERLAB_MODE"] == "memory":
        print(f"Cuenta demo: {DEMO_EMAIL} / Cipher123!")
    app.run(host="0.0.0.0", port=port, debug=False)
