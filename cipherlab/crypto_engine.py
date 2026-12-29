"""Applied cryptography engine: AES-256-GCM, AES-256-CBC, DES-CBC, RSA-2048 OAEP, ECC P-256."""
from __future__ import annotations

import base64
import csv
import io
import os
import time
import uuid

import numpy as np
from Crypto.Cipher import AES, DES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC, RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import DSS
from Crypto.Util.Padding import pad, unpad

try:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    HAS_MATPLOTLIB = True
except ImportError:
    HAS_MATPLOTLIB = False

ALGO_INFO = {
    "AES-GCM": {
        "name": "AES-256-GCM",
        "type": "Simétrico AEAD",
        "key_bits": 256,
        "status": "Recomendado",
        "description": "Cifrado autenticado moderno: protege confidencialidad e integridad (detecta cualquier manipulación).",
    },
    "AES-CBC": {
        "name": "AES-256-CBC",
        "type": "Simétrico bloque",
        "key_bits": 256,
        "status": "Estándar",
        "description": "Cifrado por bloques robusto usando IV aleatorio y padding PKCS#7.",
    },
    "DES": {
        "name": "DES-CBC",
        "type": "Simétrico bloque (Legacy)",
        "key_bits": 56,
        "status": "Obsoleto",
        "description": "Estándar antiguo inseguro hoy; incluido solo con fines educativos y de benchmark.",
    },
    "RSA": {
        "name": "RSA-2048 OAEP",
        "type": "Asimétrico",
        "key_bits": 2048,
        "status": "Estándar",
        "description": "Cifrado de clave pública con padding OAEP (segmentación automática por bloques).",
    },
    "ECC": {
        "name": "ECC NIST P-256",
        "type": "Firma digital ECDSA",
        "key_bits": 256,
        "status": "Recomendado",
        "description": "Firma digital elíptica + SHA-256 para autenticar mensajes y detectar alteraciones.",
    },
}


# ─── AES-256-GCM (AEAD) ───────────────────────────────────────────────────────

def aes_gcm_encrypt(data: bytes, key: bytes | None = None) -> dict:
    key = key if key is not None else get_random_bytes(32)
    cipher = AES.new(key, AES.MODE_GCM)
    ct, tag = cipher.encrypt_and_digest(data)
    return {
        "algorithm": "AES-GCM",
        "ciphertext": base64.b64encode(ct).decode(),
        "key": base64.b64encode(key).decode(),
        "nonce": base64.b64encode(cipher.nonce).decode(),
        "tag": base64.b64encode(tag).decode(),
    }


def aes_gcm_decrypt(ciphertext_b64: str, key_b64: str, nonce_b64: str, tag_b64: str) -> bytes:
    key = base64.b64decode(key_b64)
    nonce = base64.b64decode(nonce_b64)
    tag = base64.b64decode(tag_b64)
    ct = base64.b64decode(ciphertext_b64)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag)


# ─── AES-256-CBC ──────────────────────────────────────────────────────────────

def aes_encrypt(data: bytes, key: bytes | None = None) -> dict:
    key = key if key is not None else get_random_bytes(32)
    cipher = AES.new(key, AES.MODE_CBC)
    ct = cipher.encrypt(pad(data, AES.block_size))
    return {
        "algorithm": "AES-CBC",
        "ciphertext": base64.b64encode(ct).decode(),
        "key": base64.b64encode(key).decode(),
        "iv": base64.b64encode(cipher.iv).decode(),
    }


def aes_decrypt(ciphertext_b64: str, key_b64: str, iv_b64: str) -> bytes:
    key = base64.b64decode(key_b64)
    iv = base64.b64decode(iv_b64)
    ct = base64.b64decode(ciphertext_b64)
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    return unpad(cipher.decrypt(ct), AES.block_size)


# ─── DES-CBC (Legacy educational baseline) ────────────────────────────────────

def des_encrypt(data: bytes, key: bytes | None = None) -> dict:
    key = key if key is not None else get_random_bytes(8)
    cipher = DES.new(key, DES.MODE_CBC)
    ct = cipher.encrypt(pad(data, DES.block_size))
    return {
        "algorithm": "DES",
        "ciphertext": base64.b64encode(ct).decode(),
        "key": base64.b64encode(key).decode(),
        "iv": base64.b64encode(cipher.iv).decode(),
    }


def des_decrypt(ciphertext_b64: str, key_b64: str, iv_b64: str) -> bytes:
    key = base64.b64decode(key_b64)
    iv = base64.b64decode(iv_b64)
    ct = base64.b64decode(ciphertext_b64)
    cipher = DES.new(key, DES.MODE_CBC, iv=iv)
    return unpad(cipher.decrypt(ct), DES.block_size)


# ─── RSA-2048 OAEP ────────────────────────────────────────────────────────────

def rsa_encrypt(data: bytes, public_key_pem: bytes | str | None = None) -> dict:
    if public_key_pem is None:
        key = RSA.generate(2048)
        private_pem = key.export_key().decode()
        public_pem = key.publickey().export_key().decode()
    else:
        private_pem = None
        public_pem = public_key_pem.decode() if isinstance(public_key_pem, bytes) else public_key_pem

    pub = RSA.import_key(public_pem)
    cipher = PKCS1_OAEP.new(pub)
    max_chunk = pub.size_in_bytes() - 42  # OAEP with SHA-1 default overhead
    chunks = [data[i : i + max_chunk] for i in range(0, len(data), max_chunk)] or [b""]
    ct_chunks = [base64.b64encode(cipher.encrypt(c)).decode() for c in chunks]
    return {
        "algorithm": "RSA",
        "ciphertext": "|".join(ct_chunks),
        "public_key": public_pem,
        "private_key": private_pem,
    }


def rsa_decrypt(ciphertext_str: str, private_key_pem: str) -> bytes:
    priv = RSA.import_key(private_key_pem)
    cipher = PKCS1_OAEP.new(priv)
    return b"".join(cipher.decrypt(base64.b64decode(c)) for c in ciphertext_str.split("|") if c)


# ─── ECC NIST P-256 (ECDSA + SHA-256) ─────────────────────────────────────────

def ecc_sign(data: bytes, private_key_pem: bytes | str | None = None) -> dict:
    if private_key_pem is None:
        key = ECC.generate(curve="prime256v1")
        private_pem = key.export_key(format="PEM")
        public_pem = key.public_key().export_key(format="PEM")
    else:
        key = ECC.import_key(private_key_pem)
        private_pem = key.export_key(format="PEM")
        public_pem = key.public_key().export_key(format="PEM")

    digest = SHA256.new(data)
    signature = DSS.new(key, mode="fips-186-3").sign(digest)
    return {
        "algorithm": "ECC",
        "data": base64.b64encode(data).decode(),
        "plaintext_preview": data.decode("utf-8", errors="replace"),
        "signature": base64.b64encode(signature).decode(),
        "public_key": public_pem,
        "private_key": private_pem,
    }


def ecc_verify(data: bytes, signature_b64: str, public_key_pem: str) -> bool:
    try:
        signature = base64.b64decode(signature_b64)
        key = ECC.import_key(public_key_pem)
        digest = SHA256.new(data)
        DSS.new(key, mode="fips-186-3").verify(digest, signature)
        return True
    except (ValueError, TypeError):
        return False


# ─── Demo CSV presets & Fair Benchmark ────────────────────────────────────────

def get_demo_csv(preset: str) -> tuple[bytes, int, str]:
    counts = {"pequeno": 25, "mediano": 250, "grande": 1000}
    rows = counts.get(preset, 25)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "nombre", "ciudad", "correo", "saldo"])
    ciudades = ["Puno", "Juliaca", "Arequipa", "Lima", "Cusco"]
    for i in range(1, rows + 1):
        ciudad = ciudades[i % len(ciudades)]
        writer.writerow([i, f"Usuario_{i}", ciudad, f"user{i}@demo.pe", round(150.5 + i * 3.25, 2)])
    data = buf.getvalue().encode("utf-8")
    return data, rows, f"demo_{preset}_{rows}_filas.csv"


def _avg_ms(fn, runs: int = 5) -> float:
    samples = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return round(float(np.mean(samples)), 4)


def benchmark_all(data: bytes, charts_dir: str, rows: int = 0) -> dict:
    size_bytes = max(1, len(data))
    size_kb = size_bytes / 1024.0

    # Pre-generate keys OUTSIDE the timed loops for a fair algorithmic comparison
    aes_key = get_random_bytes(32)
    des_key = get_random_bytes(8)
    rsa_key = RSA.generate(2048)
    rsa_pub_pem = rsa_key.publickey().export_key()
    rsa_sample = data[: min(len(data), rsa_key.size_in_bytes() - 42)]
    ecc_key = ECC.generate(curve="prime256v1")
    ecc_priv_pem = ecc_key.export_key(format="PEM")

    timings_ms = {
        "AES-GCM": _avg_ms(lambda: aes_gcm_encrypt(data, aes_key)),
        "AES-CBC": _avg_ms(lambda: aes_encrypt(data, aes_key)),
        "DES": _avg_ms(lambda: des_encrypt(data, des_key)),
        "ECC-P256": _avg_ms(lambda: ecc_sign(data, ecc_priv_pem)),
        "RSA-2048": _avg_ms(lambda: rsa_encrypt(rsa_sample, rsa_pub_pem), runs=3),
    }

    throughput_kbps = {
        algo: round(size_kb / max(ms / 1000.0, 1e-6), 1) if algo != "RSA-2048" else round((len(rsa_sample) / 1024.0) / max(ms / 1000.0, 1e-6), 1)
        for algo, ms in timings_ms.items()
    }
    winner = min(timings_ms, key=timings_ms.get)
    chart_url = _generate_chart(timings_ms, size_kb, charts_dir) if HAS_MATPLOTLIB else None

    return {
        "timings_ms": timings_ms,
        "throughput_kbps": throughput_kbps,
        "winner": winner,
        "rows": rows,
        "data_size_kb": round(size_kb, 2),
        "chart": chart_url,
    }


def _generate_chart(timings: dict[str, float], size_kb: float, charts_dir: str) -> str:
    os.makedirs(charts_dir, exist_ok=True)
    algos = list(timings.keys())
    times = list(timings.values())
    colors = ["#22d3ee", "#38bdf8", "#facc15", "#e879f9", "#fb7185"]

    bg = "#0b1220"
    panel = "#131c31"

    fig = plt.figure(figsize=(12, 5.2), facecolor=bg)
    fig.suptitle(
        f"CipherLab — Benchmark Criptográfico ({size_kb:.2f} KB)",
        color="#eef2ff",
        fontsize=14,
        fontweight="bold",
        y=0.98,
    )

    ax1 = fig.add_subplot(121, facecolor=panel)
    bars = ax1.bar(algos, times, color=colors[: len(algos)], width=0.58, zorder=3)
    max_t = max(times) if times else 1.0
    for bar, val in zip(bars, times):
        ax1.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + max_t * 0.025,
            f"{val:.3f} ms",
            ha="center",
            va="bottom",
            color="#eef2ff",
            fontsize=9,
            fontweight="bold",
        )
    ax1.set_title("Tiempo promedio por operación (ms)", color="#eef2ff", fontsize=11)
    ax1.set_ylabel("ms (menor = más rápido)", color="#94a3b8")
    ax1.tick_params(colors="#94a3b8", labelsize=9)
    ax1.yaxis.grid(True, color="#243251", zorder=0)
    ax1.set_axisbelow(True)
    for spine in ax1.spines.values():
        spine.set_color("#243251")

    # Radar de velocidad relativa (normalizado contra el más lento)
    ax2 = fig.add_subplot(122, polar=True, facecolor=panel)
    scores = [max(0.05, 1.0 - (t / max_t) * 0.92) for t in times]
    angles = np.linspace(0, 2 * np.pi, len(algos), endpoint=False).tolist()
    angles += angles[:1]
    scores += scores[:1]
    ax2.plot(angles, scores, color="#22d3ee", linewidth=2)
    ax2.fill(angles, scores, color="#22d3ee", alpha=0.22)
    ax2.set_thetagrids(np.degrees(angles[:-1]), algos, color="#eef2ff", fontsize=9)
    ax2.set_ylim(0, 1.05)
    ax2.set_title("Velocidad relativa (mayor = mejor)", color="#eef2ff", fontsize=11, pad=16)
    ax2.grid(color="#243251")
    ax2.spines["polar"].set_color("#243251")
    ax2.tick_params(colors="#94a3b8", labelsize=8)

    plt.tight_layout(rect=[0, 0, 1, 0.93])
    filename = f"benchmark_{uuid.uuid4().hex[:10]}.png"
    plt.savefig(os.path.join(charts_dir, filename), dpi=120, bbox_inches="tight", facecolor=bg)
    plt.close(fig)
    return f"/static/charts/{filename}"
