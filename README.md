# CipherLab — Applied Cryptography & MFA Platform

Interactive **applied cryptography and security laboratory** built with **Python / Flask**, **PyCryptodome**, **JWT**, **TOTP MFA (Google Authenticator / Authy)**, **OAuth2 (Google / Facebook with CSRF state protection)**, **Matplotlib**, and **MongoDB 7 / Docker Compose**.

Originally created for the *Information Security* course (8th Semester, Systems Engineering — UNA Puno) and upgraded with authenticated encryption (`AES-256-GCM`), full encrypt/decrypt & sign/verify round-trips with tamper simulation, fair 5-algorithm CSV benchmarking, secure MFA lifecycle, OAuth2 CSRF `state` validation, unified single-URL UI, automated `pytest` suite, and CI.

---

## Architecture

```mermaid
flowchart LR
    U["Browser (localhost:5000)"] --> F["Flask App Factory (UI + REST API)"]
    F --> A["Auth Layer (JWT + bcrypt + TOTP + OAuth2 state)"]
    F --> C["Crypto Engine (AES-GCM, AES-CBC, DES, RSA-2048, ECC P-256)"]
    F --> S["Storage Layer (MongoDB 7 / In-Memory)"]
```

---

## Algorithms

| Algorithm | Type | Key / Curve | Purpose | Status |
| --- | --- | --- | --- | --- |
| **AES-256-GCM** | Symmetric AEAD | 256-bit + 96-bit nonce | Authenticated encryption (detects tampering) | Recommended |
| **AES-256-CBC** | Symmetric block | 256-bit + 128-bit IV | Classic block encryption | Standard |
| **DES-CBC** | Symmetric block | 56-bit effective + IV | Educational baseline comparison | Deprecated / Legacy |
| **RSA-2048 OAEP** | Asymmetric | 2048-bit (chunked OAEP) | Public-key encryption | Standard |
| **ECC NIST P-256** | Digital Signature | P-256 + SHA-256 ECDSA | Authenticity & integrity verification | Recommended |

---

## Quick Start

### Option 1 — Instant Local Preview (no Docker required)

```bash
pip install -r requirements.txt
python app.py
```

Open `http://localhost:5000` and click the demo fill button:
- **Email:** `andersson@cipherlab.demo`
- **Password:** `Cipher123!`

### Option 2 — Full Stack with Docker Compose (MongoDB 7)

```bash
cp .env.example .env   # optional: customize secrets or OAuth2 keys
docker compose up --build
```

Open `http://localhost:5000`.

---

## Features

- **Crypto Lab (Encrypt ↔ Decrypt / Sign ↔ Verify):** Run live round-trips on all 5 algorithms and click **"Simular alteración (tamper)"** to watch `AES-256-GCM` and `ECC P-256` reject modified data in real time.
- **Fair CSV Benchmark:** 1-click demo datasets (`25`, `250`, `1,000` rows) or upload your own CSV; RSA/ECC key generation runs outside the timed loop and generates a dual bar + relative speed radar chart with throughput (`KB/s`) and winner verdict.
- **TOTP MFA (RFC 6238):** Guided QR setup for Google Authenticator / Authy, 2-step login enforcement, and **protected disable** (requires current password or active 6-digit TOTP code).
- **OAuth2 (Google / Facebook):** Optional via `.env` with server-side CSRF `state` verification and TTL expiry.
- **Audit & History:** All crypto operations and login events (provider + IP + UTC timestamp) tracked per user.

---

## Tests & CI

```bash
pytest -v
```

Covers all 5 cryptographic round-trips, `AES-GCM` & `ECC` tamper detection, fair benchmarking, JWT protection, full TOTP/MFA lifecycle, OAuth2 CSRF `state` rejection, CSV upload/preset benchmark, and audit history.

---

## License

MIT License — see [LICENSE](LICENSE).
