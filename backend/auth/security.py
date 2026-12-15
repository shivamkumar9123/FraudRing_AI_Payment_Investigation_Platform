"""
Cryptographic security primitives for FraudRing AI:
- Argon2id password hashing (`argon2-cffi`)
- Signed HS256 JWT access & refresh token issuance/verification (`PyJWT`)
- SHA-256 digest hashing for database token storage
- Environment-driven configuration with zero hardcoded credentials
"""
import hashlib
import logging
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from dotenv import load_dotenv
import jwt

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

logger = logging.getLogger("fraudring.auth")

# Argon2 password hasher using recommended defaults
_ph = PasswordHasher()

# Resolve JWT secret dynamically from environment; generate CSPRNG ephemeral secret in dev if omitted
_ENV_JWT_SECRET = os.getenv("JWT_SECRET_KEY", "").strip()
if not _ENV_JWT_SECRET:
    _ENV_JWT_SECRET = secrets.token_urlsafe(48)
    if os.getenv("ENVIRONMENT", "development").lower() == "production":
        logger.warning("JWT_SECRET_KEY is not set in production environment; generated ephemeral runtime key.")

JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15"))
REFRESH_TOKEN_EXPIRE_DAYS = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7"))
REMEMBER_ME_REFRESH_DAYS = int(os.getenv("REMEMBER_ME_REFRESH_DAYS", "30"))
PASSWORD_RESET_EXPIRE_MINUTES = int(os.getenv("PASSWORD_RESET_EXPIRE_MINUTES", "15"))
EMAIL_VERIFICATION_EXPIRE_HOURS = int(os.getenv("EMAIL_VERIFICATION_EXPIRE_HOURS", "24"))
OTP_EXPIRE_MINUTES = int(os.getenv("OTP_EXPIRE_MINUTES", "5"))
OTP_MAX_ATTEMPTS = int(os.getenv("OTP_MAX_ATTEMPTS", "5"))
OTP_RESEND_COOLDOWN_SECONDS = int(os.getenv("OTP_RESEND_COOLDOWN_SECONDS", "60"))


def get_jwt_secret() -> str:
    return os.getenv("JWT_SECRET_KEY", "").strip() or _ENV_JWT_SECRET


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2."""
    return _ph.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2 hash."""
    try:
        return _ph.verify(password_hash, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def hash_token(raw_token: str) -> str:
    """One-way SHA-256 digest for storing refresh & password-reset tokens safely."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_otp_code(length: int = 6) -> str:
    """Generate a cryptographically random numeric OTP code."""
    upper = 10 ** length
    return f"{secrets.randbelow(upper):0{length}d}"


def hash_otp(user_id: str, purpose: str, otp_code: str) -> str:
    """Domain-separated SHA-256 hash for numeric OTPs scoped to user and purpose."""
    material = f"{user_id}:{purpose}:{otp_code.strip()}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def create_otp_challenge_token(
    user_id: str,
    email: str,
    purpose: str,
    remember_me: bool = False,
    expires_delta: Optional[timedelta] = None,
    noop: bool = False,
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    delta = expires_delta or timedelta(minutes=OTP_EXPIRE_MINUTES)
    exp = now + delta
    jti = f"otp_{uuid.uuid4().hex}"
    payload = {
        "sub": user_id,
        "email": email,
        "purpose": purpose,
        "remember_me": bool(remember_me),
        "noop": bool(noop),
        "type": "otp_challenge",
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, get_jwt_secret(), algorithm=JWT_ALGORITHM)
    return {
        "token": token,
        "jti": jti,
        "expires_at": exp.isoformat(),
        "expires_in": int(delta.total_seconds()),
    }


def create_access_token(
    user_id: str,
    email: str,
    role: str,
    expires_delta: Optional[timedelta] = None,
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    delta = expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    exp = now + delta
    jti = f"acc_{uuid.uuid4().hex}"
    payload = {
        "sub": user_id,
        "email": email,
        "role": role,
        "type": "access",
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, get_jwt_secret(), algorithm=JWT_ALGORITHM)
    return {
        "token": token,
        "jti": jti,
        "expires_at": exp.isoformat(),
        "expires_in": int(delta.total_seconds()),
    }


def create_refresh_token(
    user_id: str,
    family_id: str,
    remember_me: bool = False,
    expires_delta: Optional[timedelta] = None,
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    days = REMEMBER_ME_REFRESH_DAYS if remember_me else REFRESH_TOKEN_EXPIRE_DAYS
    delta = expires_delta or timedelta(days=days)
    exp = now + delta
    jti = f"ref_{uuid.uuid4().hex}"
    payload = {
        "sub": user_id,
        "family_id": family_id,
        "type": "refresh",
        "jti": jti,
        "remember_me": remember_me,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, get_jwt_secret(), algorithm=JWT_ALGORITHM)
    return {
        "token": token,
        "jti": jti,
        "expires_at": exp.isoformat(),
        "max_age_seconds": int(delta.total_seconds()),
    }


def decode_token(token: str) -> Dict[str, Any]:
    """Decode and cryptographically validate a JWT token."""
    return jwt.decode(token, get_jwt_secret(), algorithms=[JWT_ALGORITHM])
