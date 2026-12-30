# CipherLab — Plataforma de Criptografía Aplicada y MFA

[![CI](https://github.com/thelimmp/cipherlab/actions/workflows/ci.yml/badge.svg)](https://github.com/thelimmp/cipherlab/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-API%20%2B%20UI-000000?style=flat-square&logo=flask&logoColor=white)
![MongoDB](https://img.shields.io/badge/MongoDB-7-47A248?style=flat-square&logo=mongodb&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker&logoColor=white)
![Licencia: MIT](https://img.shields.io/badge/Licencia-MIT-10B981?style=flat-square)

Laboratorio interactivo de **criptografía aplicada y autenticación segura** construido con **Python / Flask**, **PyCryptodome**, **JWT**, **TOTP MFA (Google Authenticator / Authy)**, **OAuth2 con protección CSRF (`state`)**, **Matplotlib** y **MongoDB 7 / Docker Compose**.

## Características principales

- **Laboratorio Cripto en vivo:** ciclos completos *cifrar ↔ descifrar* y *firmar ↔ verificar* en 5 algoritmos, con botón **"Simular alteración (tamper)"** para comprobar cómo `AES-256-GCM` y `ECC P-256` rechazan datos modificados.
- **Benchmark CSV justo:** datasets demo en 1 clic (`25`, `250`, `1,000` filas) o carga de CSV propio; genera claves RSA/ECC fuera del bucle medido y muestra gráfico doble (barras + radar relativo), *throughput* (`KB/s`) y ganador.
- **MFA con TOTP (RFC 6238):** configuración guiada con QR para Google Authenticator / Authy, login en 2 pasos y **desactivación protegida** (exige contraseña actual o código TOTP activo).
- **OAuth2 (Google / Facebook):** integración opcional por `.env` con validación CSRF `state` y expiración TTL en servidor.
- **Auditoría y UI unificada:** historial de operaciones criptográficas y accesos (proveedor, IP, timestamp UTC), modo oscuro/claro, ver/ocultar contraseña y modo *in-memory* sin Docker.

## Arquitectura

```mermaid
flowchart LR
    U["Navegador (localhost:5000)"] --> F["Flask App Factory (UI + REST API)"]
    F --> A["Capa Auth (JWT + bcrypt + TOTP + OAuth2 state)"]
    F --> C["Motor Cripto (AES-GCM, AES-CBC, DES, RSA-2048, ECC P-256)"]
    F --> S["Almacenamiento (MongoDB 7 / Memoria)"]
```

## Algoritmos soportados

| Algoritmo | Tipo | Clave / Curva | Propósito | Estado |
| :--- | :--- | :--- | :--- | :---: |
| **AES-256-GCM** | Simétrico AEAD | 256-bit + nonce 96-bit | Cifrado autenticado (detecta manipulación) | Recomendado |
| **AES-256-CBC** | Simétrico de bloque | 256-bit + IV 128-bit | Cifrado clásico por bloques | Estándar |
| **DES-CBC** | Simétrico de bloque | 56-bit efectivos + IV | Referencia educativa / histórica | Obsoleto |
| **RSA-2048 OAEP** | Asimétrico | 2048-bit (OAEP por bloques) | Cifrado de clave pública | Estándar |
| **ECC NIST P-256** | Firma digital | P-256 + SHA-256 ECDSA | Autenticidad e integridad | Recomendado |

## Inicio rápido

### Opción 1 — Vista previa local (sin Docker)

```bash
git clone https://github.com/thelimmp/cipherlab.git
cd cipherlab
pip install -r requirements.txt
python app.py
```

Abre `http://localhost:5000` y usa el botón de acceso demo:
- **Correo:** `andersson@cipherlab.demo`
- **Contraseña:** `Cipher123!`

### Opción 2 — Stack completo con Docker Compose (MongoDB 7)

```bash
cp .env.example .env   # opcional: personaliza secretos u OAuth2
docker compose up --build
```

## Pruebas y CI

```bash
pytest -v
```

Ejecuta **12 pruebas `pytest`** verificando los 5 algoritmos, detección de *tamper* en `AES-GCM` y `ECC`, benchmark justo (presets y CSV), protección JWT, ciclo completo TOTP MFA, rechazo CSRF en OAuth2 e historial de auditoría. GitHub Actions valida los tests y `docker compose config --quiet`.

## Estructura del proyecto

```text
cipherlab/
├── .github/workflows/ci.yml   # pytest + validación Compose en CI
├── cipherlab/
│   ├── auth.py                # JWT, TOTP MFA + QR y OAuth2 CSRF state
│   ├── crypto_engine.py       # 5 algoritmos, tamper y benchmark CSV + Matplotlib
│   └── storage.py             # MongoStore y MemoryStore con seed demo
├── templates/index.html       # UI unificada (4 pestañas)
├── static/                    # CSS oscuro/claro y JS
├── tests/test_cipherlab.py    # 12 pruebas pytest
├── app.py                     # Fábrica Flask y endpoints REST
├── Dockerfile
├── docker-compose.yml
├── LICENSE
└── README.md
```

## Autor y Licencia

Desarrollado por **Andersson C.** ([@thelimmp](https://github.com/thelimmp)).  
Distribuido bajo la licencia [MIT](LICENSE).
