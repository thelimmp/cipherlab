"""Comprehensive pytest suite for CipherLab (crypto, MFA, OAuth2 CSRF, API)."""
from __future__ import annotations

import io
import os
import pyotp
import pytest

from app import create_app
from cipherlab import crypto_engine as ce
from cipherlab.storage import DEMO_EMAIL, DEMO_PASS, MemoryStore


@pytest.fixture()
def client(tmp_path):
    store = MemoryStore(seed_demo=True)
    flask_app = create_app(store=store, storage_mode="memory", seed_demo=True)
    flask_app.config["TESTING"] = True
    with flask_app.test_client() as c:
        yield c


def _auth_header(client, email=DEMO_EMAIL, password=DEMO_PASS):
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200
    token = res.get_json()["token"]
    return {"Authorization": f"Bearer {token}"}


# ─── Crypto Engine Unit Tests ─────────────────────────────────────────────────

def test_aes_gcm_roundtrip_and_tamper_detection():
    msg = b"Mensaje confidencial UNA Puno"
    enc = ce.aes_gcm_encrypt(msg)
    assert ce.aes_gcm_decrypt(enc["ciphertext"], enc["key"], enc["nonce"], enc["tag"]) == msg

    # Tamper tag -> must raise ValueError
    bad_tag = enc["tag"][:-2] + ("AA" if not enc["tag"].endswith("AA") else "BB")
    with pytest.raises(ValueError):
        ce.aes_gcm_decrypt(enc["ciphertext"], enc["key"], enc["nonce"], bad_tag)


def test_aes_cbc_roundtrip():
    msg = b"AES-256-CBC round trip test!"
    enc = ce.aes_encrypt(msg)
    assert ce.aes_decrypt(enc["ciphertext"], enc["key"], enc["iv"]) == msg


def test_des_cbc_roundtrip():
    msg = b"DES legacy test"
    enc = ce.des_encrypt(msg)
    assert ce.des_decrypt(enc["ciphertext"], enc["key"], enc["iv"]) == msg


def test_rsa_2048_oaep_roundtrip_chunked():
    msg = b"RSA-2048 OAEP chunk test! " * 20  # > 214 bytes to test chunking
    enc = ce.rsa_encrypt(msg)
    assert ce.rsa_decrypt(enc["ciphertext"], enc["private_key"]) == msg


def test_ecc_p256_sign_verify_and_tamper_detection():
    msg = b"Contrato digital autentico"
    sig = ce.ecc_sign(msg)
    assert ce.ecc_verify(msg, sig["signature"], sig["public_key"]) is True
    assert ce.ecc_verify(b"Contrato digital alterado", sig["signature"], sig["public_key"]) is False


def test_benchmark_all_returns_five_algorithms(tmp_path):
    raw, rows, _ = ce.get_demo_csv("pequeno")
    res = ce.benchmark_all(raw, str(tmp_path), rows=rows)
    assert set(res["timings_ms"].keys()) == {"AES-GCM", "AES-CBC", "DES", "ECC-P256", "RSA-2048"}
    assert res["winner"] in res["timings_ms"]
    assert res["chart"] is not None
    chart_name = os.path.basename(res["chart"])
    assert (tmp_path / chart_name).is_file()


# ─── Auth, MFA & OAuth2 CSRF API Tests ────────────────────────────────────────

def test_health_and_protected_routes(client):
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.get_json()["storage"] == "memory"

    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/user/history").status_code == 401
    assert client.post("/api/crypto/encrypt", json={"text": "hi"}).status_code == 401


def test_register_duplicate_and_wrong_password(client):
    r1 = client.post("/api/auth/register", json={"name": "Ana", "email": "ana@test.pe", "password": "Password1!"})
    assert r1.status_code == 201
    assert r1.get_json()["token"]

    r2 = client.post("/api/auth/register", json={"name": "Ana", "email": "ana@test.pe", "password": "Password1!"})
    assert r2.status_code == 409

    bad = client.post("/api/auth/login", json={"email": "ana@test.pe", "password": "wrong"})
    assert bad.status_code == 401


def test_full_mfa_totp_lifecycle_and_protected_disable(client):
    hdr = _auth_header(client)

    # Setup TOTP
    setup = client.post("/api/auth/totp/setup", headers=hdr)
    assert setup.status_code == 200
    secret = setup.get_json()["secret"]
    assert setup.get_json()["qr"].startswith("data:image/png;base64,")

    # Wrong code rejected
    assert client.post("/api/auth/totp/verify", headers=hdr, json={"code": "000000"}).status_code == 400

    # Valid TOTP enables MFA
    valid_code = pyotp.TOTP(secret).now()
    ver = client.post("/api/auth/totp/verify", headers=hdr, json={"code": valid_code})
    assert ver.status_code == 200
    assert ver.get_json()["totp_enabled"] is True

    # Login without TOTP asks for MFA
    step1 = client.post("/api/auth/login", json={"email": DEMO_EMAIL, "password": DEMO_PASS})
    assert step1.status_code == 200
    assert step1.get_json()["mfa_required"] is True

    # Login with valid TOTP succeeds
    step2 = client.post(
        "/api/auth/login",
        json={"email": DEMO_EMAIL, "password": DEMO_PASS, "totp_code": pyotp.TOTP(secret).now()},
    )
    assert step2.status_code == 200
    assert "token" in step2.get_json()

    # Disable blocked without password or TOTP code
    assert client.post("/api/auth/totp/disable", headers=hdr, json={}).status_code == 400

    # Disable succeeds with valid password
    dis = client.post("/api/auth/totp/disable", headers=hdr, json={"password": DEMO_PASS})
    assert dis.status_code == 200
    assert dis.get_json()["totp_enabled"] is False


def test_oauth_callbacks_reject_invalid_state(client):
    g = client.get("/auth/google/callback?code=fake&state=bad_csrf_state")
    assert g.status_code == 400
    f = client.get("/auth/facebook/callback?code=fake")
    assert f.status_code == 400


# ─── Crypto & Benchmark API Integration Tests ─────────────────────────────────

def test_crypto_api_encrypt_decrypt_tamper_and_ecc_verify(client):
    hdr = _auth_header(client)

    # AES-GCM encrypt + decrypt + tamper fail
    enc = client.post("/api/crypto/encrypt", headers=hdr, json={"algorithm": "AES-GCM", "text": "Hola CipherLab"})
    assert enc.status_code == 200
    payload = enc.get_json()["result"]

    dec = client.post("/api/crypto/decrypt", headers=hdr, json=payload)
    assert dec.status_code == 200
    assert dec.get_json()["plaintext"] == "Hola CipherLab"

    tampered = {**payload, "tag": "A" * len(payload["tag"])}
    assert client.post("/api/crypto/decrypt", headers=hdr, json=tampered).status_code == 400

    # ECC sign + verify + tamper fail
    sig_res = client.post("/api/crypto/encrypt", headers=hdr, json={"algorithm": "ECC", "text": "Firma original"})
    assert sig_res.status_code == 200
    sig = sig_res.get_json()["result"]

    v_ok = client.post(
        "/api/crypto/verify",
        headers=hdr,
        json={"message": "Firma original", "signature": sig["signature"], "public_key": sig["public_key"]},
    )
    assert v_ok.status_code == 200
    assert v_ok.get_json()["valid"] is True

    v_bad = client.post(
        "/api/crypto/verify",
        headers=hdr,
        json={"message": "Firma alterada", "signature": sig["signature"], "public_key": sig["public_key"]},
    )
    assert v_bad.status_code == 200
    assert v_bad.get_json()["valid"] is False


def test_benchmark_preset_upload_and_history(client):
    hdr = _auth_header(client)

    b1 = client.post("/api/crypto/benchmark", headers=hdr, json={"preset": "pequeno"})
    assert b1.status_code == 200
    assert b1.get_json()["rows"] == 25
    assert b1.get_json()["winner"] in b1.get_json()["timings_ms"]

    csv_bytes = b"id,name\n1,Alice\n2,Bob\n"
    b2 = client.post(
        "/api/crypto/benchmark",
        headers=hdr,
        data={"file": (io.BytesIO(csv_bytes), "sample.csv")},
        content_type="multipart/form-data",
    )
    assert b2.status_code == 200
    assert b2.get_json()["filename"] == "sample.csv"

    hist = client.get("/api/user/history", headers=hdr)
    assert hist.status_code == 200
    body = hist.get_json()
    assert body["kpis"]["benchmarks"] == 2
    assert len(body["logins"]) >= 1
