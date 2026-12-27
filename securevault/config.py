"""Central configuration for SecureVault DMS."""

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("SECUREVAULT_DATA_DIR", str(BASE_DIR / "data")))
UPLOAD_DIR = DATA_DIR / "vault_objects"
DB_PATH = Path(os.getenv("SECUREVAULT_DB_PATH", str(DATA_DIR / "securevault.db")))

# JWT Configuration (ephemeral fallback if env var not set; set SECUREVAULT_JWT_SECRET in prod)
JWT_SECRET = os.getenv("SECUREVAULT_JWT_SECRET", secrets.token_hex(32))
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_MINUTES = int(os.getenv("SECUREVAULT_JWT_EXPIRY_MINUTES", "60"))

# Argon2id parameters (OWASP 2024 recommended baseline; configurable for fast tests)
ARGON2_TIME_COST = int(os.getenv("SECUREVAULT_ARGON2_TIME", "2"))
ARGON2_MEMORY_COST = int(os.getenv("SECUREVAULT_ARGON2_MEMORY", "65536"))  # 64 MiB
ARGON2_PARALLELISM = int(os.getenv("SECUREVAULT_ARGON2_PARALLELISM", "2"))

# Cryptographic constants
AES_KEY_BYTES = 32       # AES-256
GCM_NONCE_BYTES = 12     # 96-bit NIST-recommended GCM nonce
KEY_SALT_BYTES = 16      # 128-bit KDF salt

# Admin bootstrap secret (prevents arbitrary self-promotion to admin)
ADMIN_BOOTSTRAP_TOKEN = os.getenv("SECUREVAULT_ADMIN_TOKEN", "SV-ADMIN-BOOTSTRAP-2026")
