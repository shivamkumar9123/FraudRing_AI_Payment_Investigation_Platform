"""
Database-backed Authentication, Session Rotation, Password Reset & RBAC Admin Service.
"""
from datetime import datetime, timedelta, timezone
import hmac
import os
import secrets
import uuid
from typing import Any, Dict, List, Optional

import jwt

from backend.auth.email_service import (
    EmailDeliveryError,
    ensure_smtp_configured,
    send_otp_email,
    send_password_reset_email,
    send_verification_email,
)
from backend.auth.security import (
    EMAIL_VERIFICATION_EXPIRE_HOURS,
    OTP_EXPIRE_MINUTES,
    OTP_MAX_ATTEMPTS,
    OTP_RESEND_COOLDOWN_SECONDS,
    PASSWORD_RESET_EXPIRE_MINUTES,
    create_access_token,
    create_otp_challenge_token,
    create_refresh_token,
    decode_token,
    generate_otp_code,
    hash_otp,
    hash_password,
    hash_token,
    verify_password,
)
from backend.database.db import get_connection


class AuthError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _row_to_public_user(row: Any) -> Dict[str, Any]:
    keys = row.keys() if hasattr(row, "keys") else []
    return {
        "id": row["id"],
        "full_name": row["full_name"],
        "email": row["email"],
        "role": row["role"],
        "is_verified": bool(row["is_verified"]),
        "is_active": bool(row["is_active"]),
        "otp_enabled": bool(row["otp_enabled"]) if "otp_enabled" in keys else False,
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "last_login": row["last_login"],
    }


def log_auth_event(
    event_type: str,
    user_id: Optional[str] = None,
    email: Optional[str] = None,
    detail: str = "",
    ip_address: str = "",
) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO auth_audit_logs (user_id, email, event_type, detail, ip_address, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (user_id, email, event_type, detail[:300], ip_address[:64], now),
        )
        conn.commit()


def _get_otp_expire_minutes() -> int:
    try:
        return max(1, int(os.getenv("OTP_EXPIRE_MINUTES", str(OTP_EXPIRE_MINUTES))))
    except ValueError:
        return OTP_EXPIRE_MINUTES


def _get_otp_resend_cooldown_seconds() -> int:
    try:
        return max(0, int(os.getenv("OTP_RESEND_COOLDOWN_SECONDS", str(OTP_RESEND_COOLDOWN_SECONDS))))
    except ValueError:
        return OTP_RESEND_COOLDOWN_SECONDS


def _enforce_otp_resend_cooldown(user_id: str, purpose: str) -> None:
    """Enforce per-user resend cooldown (default 60s) before issuing another OTP."""
    cooldown = _get_otp_resend_cooldown_seconds()
    if cooldown <= 0:
        return
    now_dt = datetime.now(timezone.utc)
    with get_connection() as conn:
        latest = conn.execute(
            """
            SELECT created_at FROM otp_codes
            WHERE user_id = ? AND purpose = ?
            ORDER BY created_at DESC LIMIT 1
            """,
            (user_id, purpose),
        ).fetchone()
    if not latest or not latest["created_at"]:
        return
    elapsed = (now_dt - datetime.fromisoformat(latest["created_at"])).total_seconds()
    if elapsed < cooldown:
        remaining = max(1, int(cooldown - elapsed + 0.999))
        raise AuthError(
            f"Please wait {remaining} seconds before requesting a new OTP code.",
            status_code=429,
        )


def _rollback_otp_record(otp_id: str) -> None:
    with get_connection() as conn:
        conn.execute("DELETE FROM otp_codes WHERE id = ?", (otp_id,))
        conn.commit()


def _create_otp_record(user_id: str, purpose: str) -> Dict[str, Any]:
    """Invalidate prior unused OTPs for (user_id, purpose) and store a fresh hashed 6-digit OTP."""
    exp_minutes = _get_otp_expire_minutes()
    now_dt = datetime.now(timezone.utc)
    exp_dt = now_dt + timedelta(minutes=exp_minutes)
    raw_otp = generate_otp_code(6)
    otp_digest = hash_otp(user_id, purpose, raw_otp)
    otp_id = f"otp_{uuid.uuid4().hex[:12]}"

    with get_connection() as conn:
        conn.execute(
            "UPDATE otp_codes SET used = 1 WHERE user_id = ? AND purpose = ? AND used = 0",
            (user_id, purpose),
        )
        conn.execute(
            """
            INSERT INTO otp_codes (id, user_id, purpose, otp_hash, expires_at, attempts, max_attempts, used, created_at)
            VALUES (?, ?, ?, ?, ?, 0, ?, 0, ?)
            """,
            (otp_id, user_id, purpose, otp_digest, exp_dt.isoformat(), OTP_MAX_ATTEMPTS, now_dt.isoformat()),
        )
        conn.commit()

    return {
        "otp_id": otp_id,
        "raw_otp": raw_otp,
        "expires_in": exp_minutes * 60,
        "expires_minutes": exp_minutes,
    }


def _verify_otp_record(user_id: str, purpose: str, otp_code: str, ip_address: str = "") -> None:
    """Validate 6-digit OTP with constant-time digest match, expiry check, and 5-attempt lock."""
    clean_otp = (otp_code or "").strip()
    if len(clean_otp) != 6 or not clean_otp.isdigit():
        raise AuthError("OTP code must be a 6-digit number.", status_code=400)

    now_dt = datetime.now(timezone.utc)
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT * FROM otp_codes
            WHERE user_id = ? AND purpose = ? AND used = 0
            ORDER BY created_at DESC LIMIT 1
            """,
            (user_id, purpose),
        ).fetchone()

        if not row:
            raise AuthError("No active OTP found. Please request a new OTP code.", status_code=400)

        if datetime.fromisoformat(row["expires_at"]) <= now_dt:
            conn.execute("UPDATE otp_codes SET used = 1 WHERE id = ?", (row["id"],))
            conn.commit()
            raise AuthError("OTP code has expired. Please request a new OTP code.", status_code=400)

        expected_hash = row["otp_hash"]
        provided_hash = hash_otp(user_id, purpose, clean_otp)
        if not hmac.compare_digest(expected_hash, provided_hash):
            new_attempts = int(row["attempts"]) + 1
            max_attempts = int(row["max_attempts"])
            if new_attempts >= max_attempts:
                conn.execute(
                    "UPDATE otp_codes SET attempts = ?, used = 1 WHERE id = ?",
                    (new_attempts, row["id"]),
                )
                conn.commit()
                log_auth_event(
                    "OTP_LOCKED",
                    user_id=user_id,
                    detail=f"Exceeded {max_attempts} invalid OTP attempts ({purpose})",
                    ip_address=ip_address,
                )
                raise AuthError(
                    "Too many invalid OTP attempts. This OTP has been locked; request a new code.",
                    status_code=429,
                )
            conn.execute("UPDATE otp_codes SET attempts = ? WHERE id = ?", (new_attempts, row["id"]))
            conn.commit()
            remaining = max_attempts - new_attempts
            raise AuthError(
                f"Invalid OTP code. {remaining} attempt{'s' if remaining != 1 else ''} remaining.",
                status_code=401,
            )

        conn.execute("UPDATE otp_codes SET used = 1 WHERE id = ?", (row["id"],))
        conn.commit()


def _issue_session_tokens(row: Any, remember_me: bool = False, ip_address: str = "", login_method: str = "PASSWORD") -> Dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    access_info = create_access_token(user_id=row["id"], email=row["email"], role=row["role"])
    family_id = f"fam_{uuid.uuid4().hex[:12]}"
    refresh_info = create_refresh_token(user_id=row["id"], family_id=family_id, remember_me=remember_me)

    with get_connection() as conn:
        conn.execute("UPDATE users SET last_login = ?, updated_at = ? WHERE id = ?", (now, now, row["id"]))
        conn.execute(
            """
            INSERT INTO refresh_tokens (id, user_id, token_hash, family_id, expires_at, revoked, replaced_by, remember_me, created_at)
            VALUES (?, ?, ?, ?, ?, 0, NULL, ?, ?)
            """,
            (
                refresh_info["jti"],
                row["id"],
                hash_token(refresh_info["token"]),
                family_id,
                refresh_info["expires_at"],
                1 if remember_me else 0,
                now,
            ),
        )
        conn.commit()
        updated_row = conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()

    log_auth_event(
        "LOGIN_SUCCESS",
        user_id=row["id"],
        email=row["email"],
        detail=f"Method={login_method} Role={row['role']}",
        ip_address=ip_address,
    )
    return {
        "otp_required": False,
        "access_token": access_info["token"],
        "expires_in": access_info["expires_in"],
        "refresh_token": refresh_info["token"],
        "refresh_max_age": refresh_info["max_age_seconds"],
        "user": _row_to_public_user(updated_row),
    }


def register_user(full_name: str, email: str, password: str, ip_address: str = "") -> Dict[str, Any]:
    """
    Create a new unverified USER account in SQLite, store a hashed single-use verification token
    AND a 6-digit email verification OTP with 5-minute expiry, and deliver via SMTP.
    """
    try:
        ensure_smtp_configured()
    except EmailDeliveryError as exc:
        raise AuthError(str(exc), status_code=503) from exc

    clean_email = email.strip().lower()
    clean_name = full_name.strip()
    now_dt = datetime.now(timezone.utc)
    now = now_dt.isoformat()
    user_id = f"usr_{uuid.uuid4().hex[:12]}"
    pw_hash = hash_password(password)

    raw_verify_token = secrets.token_urlsafe(32)
    verify_hash = hash_token(raw_verify_token)
    verify_expiry = (now_dt + timedelta(hours=EMAIL_VERIFICATION_EXPIRE_HOURS)).isoformat()

    with get_connection() as conn:
        existing = conn.execute("SELECT id FROM users WHERE lower(email) = ?", (clean_email,)).fetchone()
        if existing:
            raise AuthError("An account with this email address already exists.", status_code=409)

        conn.execute(
            """
            INSERT INTO users (
                id, full_name, email, password_hash, role, is_verified, is_active, otp_enabled,
                verification_token_hash, verification_token_expiry, created_at, updated_at, last_login
            )
            VALUES (?, ?, ?, ?, 'USER', 0, 1, 0, ?, ?, ?, ?, NULL)
            """,
            (user_id, clean_name, clean_email, pw_hash, verify_hash, verify_expiry, now, now),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    otp_rec = _create_otp_record(user_id, "EMAIL_VERIFY")

    try:
        delivery = send_verification_email(
            to_email=clean_email,
            full_name=clean_name,
            raw_token=raw_verify_token,
            expires_hours=EMAIL_VERIFICATION_EXPIRE_HOURS,
            otp_code=otp_rec["raw_otp"],
            otp_expires_minutes=otp_rec["expires_minutes"],
        )
    except EmailDeliveryError as exc:
        _rollback_otp_record(otp_rec["otp_id"])
        with get_connection() as conn:
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            conn.commit()
        raise AuthError(str(exc), status_code=503) from exc

    log_auth_event(
        "REGISTER_PENDING_VERIFICATION",
        user_id=user_id,
        email=clean_email,
        detail=f"Account created (is_verified=0); delivery_mode={delivery['delivery_mode']}",
        ip_address=ip_address,
    )
    return {
        "user": _row_to_public_user(row),
        "delivery_mode": delivery["delivery_mode"],
        "expires_in": otp_rec["expires_in"],
        "resend_cooldown_seconds": _get_otp_resend_cooldown_seconds(),
        "dev_verification_url": delivery.get("action_url"),
        "dev_otp": delivery.get("dev_otp"),
    }


def verify_email_token(raw_token: str, ip_address: str = "") -> Dict[str, Any]:
    """Validate an email verification token and mark the user account as verified."""
    clean_token = (raw_token or "").strip()
    if len(clean_token) < 16:
        raise AuthError("Invalid verification token.", status_code=400)

    token_digest = hash_token(clean_token)
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()

    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE verification_token_hash = ?",
            (token_digest,),
        ).fetchone()

        if not row:
            used_row = conn.execute(
                "SELECT user_id FROM used_verification_tokens WHERE token_hash = ?",
                (token_digest,),
            ).fetchone()
            if used_row:
                raise AuthError("Email already verified.", status_code=400)
            raise AuthError("Invalid verification token.", status_code=400)

        if row["is_verified"]:
            conn.execute(
                "UPDATE users SET verification_token_hash = NULL, verification_token_expiry = NULL WHERE id = ?",
                (row["id"],),
            )
            conn.commit()
            raise AuthError("Email already verified.", status_code=400)

        expiry_raw = row["verification_token_expiry"]
        if not expiry_raw or datetime.fromisoformat(expiry_raw) <= now_dt:
            log_auth_event(
                "EMAIL_VERIFY_EXPIRED",
                user_id=row["id"],
                email=row["email"],
                detail="Expired verification link clicked",
                ip_address=ip_address,
            )
            raise AuthError("Verification link expired.", status_code=400)

        conn.execute(
            """
            UPDATE users
            SET is_verified = 1,
                verification_token_hash = NULL,
                verification_token_expiry = NULL,
                updated_at = ?
            WHERE id = ?
            """,
            (now_iso, row["id"]),
        )
        conn.execute(
            "INSERT OR IGNORE INTO used_verification_tokens (token_hash, user_id, used_at) VALUES (?, ?, ?)",
            (token_digest, row["id"], now_iso),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()

    log_auth_event(
        "EMAIL_VERIFIED",
        user_id=updated["id"],
        email=updated["email"],
        detail="Email ownership verified via single-use token",
        ip_address=ip_address,
    )
    return {
        "verified": True,
        "message": "Email verified successfully.",
        "user": _row_to_public_user(updated),
    }


def resend_verification_email(email: str, ip_address: str = "") -> Dict[str, Any]:
    """Generate a fresh verification token + 6-digit OTP and send via SMTP with cooldown and anti-enumeration."""
    try:
        ensure_smtp_configured()
    except EmailDeliveryError as exc:
        raise AuthError(str(exc), status_code=503) from exc

    clean_email = email.strip().lower()
    exp_seconds = _get_otp_expire_minutes() * 60
    cooldown_sec = _get_otp_resend_cooldown_seconds()
    generic_msg = "If an unverified account exists for that email, a verification link and 6-digit OTP have been sent."

    with get_connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE lower(email) = ?", (clean_email,)).fetchone()
        if not row or not row["is_active"] or row["is_verified"]:
            return {
                "sent": True,
                "delivery_mode": "smtp",
                "expires_in": exp_seconds,
                "resend_cooldown_seconds": cooldown_sec,
                "message": generic_msg,
            }

    _enforce_otp_resend_cooldown(row["id"], "EMAIL_VERIFY")

    now_dt = datetime.now(timezone.utc)
    raw_token = secrets.token_urlsafe(32)
    verify_hash = hash_token(raw_token)
    verify_expiry = (now_dt + timedelta(hours=EMAIL_VERIFICATION_EXPIRE_HOURS)).isoformat()

    with get_connection() as conn:
        conn.execute(
            """
            UPDATE users
            SET verification_token_hash = ?, verification_token_expiry = ?, updated_at = ?
            WHERE id = ?
            """,
            (verify_hash, verify_expiry, now_dt.isoformat(), row["id"]),
        )
        conn.commit()

    otp_rec = _create_otp_record(row["id"], "EMAIL_VERIFY")

    try:
        delivery = send_verification_email(
            to_email=clean_email,
            full_name=row["full_name"],
            raw_token=raw_token,
            expires_hours=EMAIL_VERIFICATION_EXPIRE_HOURS,
            otp_code=otp_rec["raw_otp"],
            otp_expires_minutes=otp_rec["expires_minutes"],
        )
    except EmailDeliveryError as exc:
        _rollback_otp_record(otp_rec["otp_id"])
        raise AuthError(str(exc), status_code=503) from exc

    log_auth_event(
        "VERIFICATION_EMAIL_RESENT",
        user_id=row["id"],
        email=clean_email,
        detail=f"Issued fresh verification token & OTP; delivery_mode={delivery['delivery_mode']}",
        ip_address=ip_address,
    )
    return {
        "sent": True,
        "delivery_mode": delivery["delivery_mode"],
        "expires_in": otp_rec["expires_in"],
        "resend_cooldown_seconds": cooldown_sec,
        "dev_verification_url": delivery.get("action_url"),
        "dev_otp": delivery.get("dev_otp"),
        "message": (
            "Local dev verification link & OTP generated below."
            if delivery["delivery_mode"] == "dev_outbox"
            else generic_msg
        ),
    }


def verify_email_with_otp(email: str, otp_code: str, ip_address: str = "") -> Dict[str, Any]:
    """Verify pending user's email address using their 6-digit EMAIL_VERIFY OTP code."""
    clean_email = email.strip().lower()
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE lower(email) = ?", (clean_email,)).fetchone()
    if not row:
        raise AuthError("No matching account found for that email.", status_code=404)
    if row["is_verified"]:
        raise AuthError("Email already verified.", status_code=400)
    if not row["is_active"]:
        raise AuthError("This account has been deactivated.", status_code=403)

    _verify_otp_record(row["id"], "EMAIL_VERIFY", otp_code, ip_address=ip_address)
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute(
            """
            UPDATE users
            SET is_verified = 1,
                verification_token_hash = NULL,
                verification_token_expiry = NULL,
                updated_at = ?
            WHERE id = ?
            """,
            (now_iso, row["id"]),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()

    log_auth_event(
        "EMAIL_VERIFIED_OTP",
        user_id=updated["id"],
        email=updated["email"],
        detail="Email verified via 6-digit OTP",
        ip_address=ip_address,
    )
    return {
        "verified": True,
        "message": "Email verified successfully.",
        "user": _row_to_public_user(updated),
    }


def _issue_login_otp_challenge(
    row: Any,
    purpose: str,
    purpose_label: str,
    remember_me: bool,
    ip_address: str,
    message: str,
    enforce_cooldown: bool = True,
) -> Dict[str, Any]:
    """Shared helper to check SMTP config, enforce cooldown, issue/deliver login OTP, and build challenge JWT."""
    try:
        ensure_smtp_configured()
    except EmailDeliveryError as exc:
        raise AuthError(str(exc), status_code=503) from exc

    if enforce_cooldown:
        _enforce_otp_resend_cooldown(row["id"], purpose)

    otp_rec = _create_otp_record(row["id"], purpose)
    try:
        delivery = send_otp_email(
            to_email=row["email"],
            full_name=row["full_name"],
            otp_code=otp_rec["raw_otp"],
            purpose_label=purpose_label,
            expires_minutes=otp_rec["expires_minutes"],
        )
    except EmailDeliveryError as exc:
        _rollback_otp_record(otp_rec["otp_id"])
        raise AuthError(str(exc), status_code=503) from exc

    challenge = create_otp_challenge_token(
        user_id=row["id"],
        email=row["email"],
        purpose=purpose,
        remember_me=remember_me,
        expires_delta=timedelta(minutes=otp_rec["expires_minutes"]),
    )
    log_auth_event(f"{purpose}_SENT", user_id=row["id"], email=row["email"], ip_address=ip_address)
    return {
        "otp_required": True,
        "challenge_token": challenge["token"],
        "purpose": purpose,
        "expires_in": otp_rec["expires_in"],
        "resend_cooldown_seconds": _get_otp_resend_cooldown_seconds(),
        "delivery_mode": delivery["delivery_mode"],
        "dev_otp": delivery.get("dev_otp"),
        "message": (
            "Local dev 6-digit OTP generated below."
            if delivery["delivery_mode"] == "dev_outbox"
            else message
        ),
    }


def authenticate_user(
    email: str,
    password: str,
    remember_me: bool = False,
    ip_address: str = "",
) -> Dict[str, Any]:
    """
    Authenticate credentials via Argon2, enforce email verification, and either
    issue a 2FA OTP challenge (when otp_enabled or REQUIRE_LOGIN_OTP=true) or issue JWT tokens.
    """
    clean_email = email.strip().lower()
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE lower(email) = ?", (clean_email,)).fetchone()

    if not row or not verify_password(password, row["password_hash"]):
        log_auth_event("LOGIN_FAILED", email=clean_email, detail="Invalid credentials", ip_address=ip_address)
        raise AuthError("Invalid email or password.", status_code=401)

    if not row["is_active"]:
        log_auth_event("LOGIN_BLOCKED", user_id=row["id"], email=clean_email, detail="Inactive account", ip_address=ip_address)
        raise AuthError("This account has been deactivated. Contact an administrator.", status_code=403)

    if not row["is_verified"]:
        log_auth_event(
            "LOGIN_BLOCKED_UNVERIFIED",
            user_id=row["id"],
            email=clean_email,
            detail="Attempted login prior to email verification",
            ip_address=ip_address,
        )
        raise AuthError(
            "Email verification required. Please verify your email before signing in.",
            status_code=403,
        )

    require_global_otp = os.getenv("REQUIRE_LOGIN_OTP", "").strip().lower() in ("1", "true", "yes")
    keys = row.keys() if hasattr(row, "keys") else []
    user_otp_enabled = bool(row["otp_enabled"]) if "otp_enabled" in keys else False

    if require_global_otp or user_otp_enabled:
        return _issue_login_otp_challenge(
            row=row,
            purpose="LOGIN_2FA",
            purpose_label="Two-Factor Sign-In Verification",
            remember_me=remember_me,
            ip_address=ip_address,
            message="Two-factor verification required. Enter the 6-digit OTP sent to your email.",
            enforce_cooldown=False,
        )

    return _issue_session_tokens(row, remember_me=remember_me, ip_address=ip_address, login_method="PASSWORD")


def request_login_otp(email: str, remember_me: bool = False, ip_address: str = "") -> Dict[str, Any]:
    """Verify account existence, active status, and email verification before issuing a 6-digit login OTP."""
    try:
        ensure_smtp_configured()
    except EmailDeliveryError as exc:
        raise AuthError(str(exc), status_code=503) from exc

    clean_email = email.strip().lower()
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE lower(email) = ?", (clean_email,)).fetchone()

    if not row:
        raise AuthError(
            "No account is registered with this email address. Please sign up and verify your email first.",
            status_code=404,
        )
    if not row["is_active"]:
        raise AuthError("This account has been deactivated. Contact an administrator.", status_code=403)
    if not row["is_verified"]:
        raise AuthError("Email verification required. Please verify your email before signing in.", status_code=403)

    return _issue_login_otp_challenge(
        row=row,
        purpose="LOGIN_OTP",
        purpose_label="One-Time Sign-In Code",
        remember_me=remember_me,
        ip_address=ip_address,
        message="A 6-digit login OTP has been sent to your email.",
        enforce_cooldown=True,
    )


def resend_login_otp(challenge_token: str, ip_address: str = "") -> Dict[str, Any]:
    """Re-send a fresh 6-digit OTP for an active LOGIN_2FA or LOGIN_OTP challenge while enforcing 60s cooldown."""
    try:
        ensure_smtp_configured()
    except EmailDeliveryError as exc:
        raise AuthError(str(exc), status_code=503) from exc

    try:
        payload = decode_token(challenge_token)
    except jwt.ExpiredSignatureError:
        raise AuthError("OTP verification session expired. Please restart sign-in.", status_code=401)
    except jwt.InvalidTokenError:
        raise AuthError("Invalid OTP challenge token.", status_code=401)

    if payload.get("type") != "otp_challenge" or payload.get("purpose") not in ("LOGIN_2FA", "LOGIN_OTP"):
        raise AuthError("Malformed OTP challenge token.", status_code=401)

    purpose = payload.get("purpose")
    remember_me = bool(payload.get("remember_me", False))
    exp_minutes = _get_otp_expire_minutes()
    cooldown_sec = _get_otp_resend_cooldown_seconds()
    generic_msg = "A new 6-digit security OTP has been sent to your email."

    if payload.get("noop"):
        refreshed = create_otp_challenge_token(
            user_id="unknown",
            email="",
            purpose=purpose,
            remember_me=remember_me,
            expires_delta=timedelta(minutes=exp_minutes),
            noop=True,
        )
        return {
            "otp_required": True,
            "challenge_token": refreshed["token"],
            "purpose": purpose,
            "expires_in": exp_minutes * 60,
            "resend_cooldown_seconds": cooldown_sec,
            "delivery_mode": "smtp",
            "message": generic_msg,
        }

    user_id = payload.get("sub")
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row or not row["is_active"] or not row["is_verified"]:
        raise AuthError("Account is not eligible for OTP sign-in.", status_code=403)

    purpose_label = "Two-Factor Sign-In Verification" if purpose == "LOGIN_2FA" else "One-Time Sign-In Code"
    return _issue_login_otp_challenge(
        row=row,
        purpose=purpose,
        purpose_label=purpose_label,
        remember_me=remember_me,
        ip_address=ip_address,
        message=generic_msg,
        enforce_cooldown=True,
    )


def verify_login_otp(challenge_token: str, otp_code: str, ip_address: str = "") -> Dict[str, Any]:
    """Validate OTP challenge JWT + 6-digit OTP code and issue full access/refresh tokens."""
    try:
        payload = decode_token(challenge_token)
    except jwt.ExpiredSignatureError:
        raise AuthError("OTP verification session expired. Please request a new code.", status_code=401)
    except jwt.InvalidTokenError:
        raise AuthError("Invalid OTP challenge token.", status_code=401)

    if payload.get("type") != "otp_challenge" or payload.get("purpose") not in ("LOGIN_2FA", "LOGIN_OTP"):
        raise AuthError("Malformed OTP challenge token.", status_code=401)

    if payload.get("noop"):
        raise AuthError("Invalid OTP code.", status_code=401)

    user_id = payload.get("sub")
    purpose = payload.get("purpose")
    remember_me = bool(payload.get("remember_me", False))

    with get_connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise AuthError("User account not found.", status_code=404)
    if not row["is_active"]:
        raise AuthError("This account has been deactivated.", status_code=403)
    if not row["is_verified"]:
        raise AuthError("Email verification required before signing in.", status_code=403)

    _verify_otp_record(row["id"], purpose, otp_code, ip_address=ip_address)
    return _issue_session_tokens(row, remember_me=remember_me, ip_address=ip_address, login_method=purpose)


def set_user_otp_2fa(user_id: str, enabled: bool, current_password: str, ip_address: str = "") -> Dict[str, Any]:
    """Enable or disable mandatory 2FA Email OTP on login after confirming current password."""
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise AuthError("User not found.", status_code=404)
        if not verify_password(current_password, row["password_hash"]):
            raise AuthError("Current password is incorrect.", status_code=401)
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "UPDATE users SET otp_enabled = ?, updated_at = ? WHERE id = ?",
            (1 if enabled else 0, now, user_id),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    log_auth_event(
        "OTP_2FA_ENABLED" if enabled else "OTP_2FA_DISABLED",
        user_id=user_id,
        email=updated["email"],
        ip_address=ip_address,
    )
    return _row_to_public_user(updated)


def rotate_refresh_token(raw_refresh_token: str, ip_address: str = "") -> Dict[str, Any]:
    """Validate and rotate an HTTP-only refresh token with token-reuse family revocation."""
    if not raw_refresh_token:
        raise AuthError("Refresh token missing.", status_code=401)

    try:
        payload = decode_token(raw_refresh_token)
    except jwt.ExpiredSignatureError:
        raise AuthError("Refresh session expired. Please sign in again.", status_code=401)
    except jwt.InvalidTokenError:
        raise AuthError("Invalid refresh token.", status_code=401)

    if payload.get("type") != "refresh":
        raise AuthError("Invalid token type.", status_code=401)

    token_digest = hash_token(raw_refresh_token)
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()

    with get_connection() as conn:
        rt_row = conn.execute("SELECT * FROM refresh_tokens WHERE token_hash = ?", (token_digest,)).fetchone()
        if not rt_row:
            raise AuthError("Refresh session not recognized.", status_code=401)

        if rt_row["revoked"]:
            # Token reuse detected -> revoke entire token family immediately
            conn.execute("UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?", (rt_row["family_id"],))
            conn.commit()
            log_auth_event(
                "REFRESH_REUSE_DETECTED",
                user_id=rt_row["user_id"],
                detail=f"Revoked family {rt_row['family_id']}",
                ip_address=ip_address,
            )
            raise AuthError("Session invalidated due to token reuse detection. Please sign in again.", status_code=401)

        if datetime.fromisoformat(rt_row["expires_at"]) <= now_dt:
            conn.execute("UPDATE refresh_tokens SET revoked = 1 WHERE id = ?", (rt_row["id"],))
            conn.commit()
            raise AuthError("Refresh session expired.", status_code=401)

        user_row = conn.execute("SELECT * FROM users WHERE id = ?", (rt_row["user_id"],)).fetchone()
        if not user_row or not user_row["is_active"]:
            raise AuthError("User account is inactive or missing.", status_code=403)
        if not user_row["is_verified"]:
            raise AuthError("Email verification required before refreshing session.", status_code=403)

        remember_me = bool(rt_row["remember_me"])
        new_access = create_access_token(user_id=user_row["id"], email=user_row["email"], role=user_row["role"])
        new_refresh = create_refresh_token(
            user_id=user_row["id"],
            family_id=rt_row["family_id"],
            remember_me=remember_me,
        )

        # Rotate: mark old token revoked + replaced_by, store new token
        conn.execute(
            "UPDATE refresh_tokens SET revoked = 1, replaced_by = ? WHERE id = ?",
            (new_refresh["jti"], rt_row["id"]),
        )
        conn.execute(
            """
            INSERT INTO refresh_tokens (id, user_id, token_hash, family_id, expires_at, revoked, replaced_by, remember_me, created_at)
            VALUES (?, ?, ?, ?, ?, 0, NULL, ?, ?)
            """,
            (
                new_refresh["jti"],
                user_row["id"],
                hash_token(new_refresh["token"]),
                rt_row["family_id"],
                new_refresh["expires_at"],
                1 if remember_me else 0,
                now_iso,
            ),
        )
        conn.commit()

    return {
        "access_token": new_access["token"],
        "expires_in": new_access["expires_in"],
        "refresh_token": new_refresh["token"],
        "refresh_max_age": new_refresh["max_age_seconds"],
        "user": _row_to_public_user(user_row),
    }


def logout_user(
    access_jti: Optional[str],
    access_exp: Optional[int],
    raw_refresh_token: Optional[str],
    user_id: Optional[str] = None,
    ip_address: str = "",
) -> None:
    """Revoke both access token JTI and refresh token session in SQLite."""
    with get_connection() as conn:
        if access_jti:
            exp_iso = (
                datetime.fromtimestamp(access_exp, tz=timezone.utc).isoformat()
                if access_exp
                else (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()
            )
            conn.execute(
                "INSERT OR IGNORE INTO revoked_access_tokens (jti, expires_at) VALUES (?, ?)",
                (access_jti, exp_iso),
            )
        if raw_refresh_token:
            conn.execute(
                "UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?",
                (hash_token(raw_refresh_token),),
            )
        conn.commit()

    if user_id:
        log_auth_event("LOGOUT", user_id=user_id, detail="Session terminated", ip_address=ip_address)


def is_access_token_revoked(jti: str) -> bool:
    with get_connection() as conn:
        row = conn.execute("SELECT jti FROM revoked_access_tokens WHERE jti = ?", (jti,)).fetchone()
        return row is not None


def get_user_by_id(user_id: str) -> Optional[Dict[str, Any]]:
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return _row_to_public_user(row) if row else None


def update_user_profile(user_id: str, full_name: str) -> Dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    clean_name = full_name.strip()
    if len(clean_name) < 2:
        raise AuthError("Full name must be at least 2 characters.", status_code=422)
    with get_connection() as conn:
        cur = conn.execute(
            "UPDATE users SET full_name = ?, updated_at = ? WHERE id = ?",
            (clean_name, now, user_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            raise AuthError("User not found.", status_code=404)
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return _row_to_public_user(row)


def change_user_password(user_id: str, current_password: str, new_password: str) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise AuthError("User not found.", status_code=404)
        if not verify_password(current_password, row["password_hash"]):
            raise AuthError("Current password is incorrect.", status_code=401)

        new_hash = hash_password(new_password)
        conn.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
            (new_hash, now, user_id),
        )
        # Revoke existing refresh tokens after password change
        conn.execute("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?", (user_id,))
        conn.commit()
    log_auth_event("PASSWORD_CHANGED", user_id=user_id, email=row["email"])


def create_password_reset_token(email: str, ip_address: str = "", send_mail: bool = True) -> Optional[Dict[str, Any]]:
    """Generate a single-use password reset token + 6-digit OTP and send via SMTP."""
    if send_mail:
        try:
            ensure_smtp_configured()
        except EmailDeliveryError as exc:
            raise AuthError(str(exc), status_code=503) from exc

    clean_email = email.strip().lower()
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE lower(email) = ?", (clean_email,)).fetchone()
        if not row or not row["is_active"]:
            return None

    if send_mail:
        _enforce_otp_resend_cooldown(row["id"], "PASSWORD_RESET")

    raw_token = secrets.token_urlsafe(32)
    reset_id = f"rst_{uuid.uuid4().hex[:12]}"
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=PASSWORD_RESET_EXPIRE_MINUTES)
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, used, created_at)
            VALUES (?, ?, ?, ?, 0, ?)
            """,
            (reset_id, row["id"], hash_token(raw_token), exp.isoformat(), now.isoformat()),
        )
        conn.commit()

    otp_rec = _create_otp_record(row["id"], "PASSWORD_RESET")

    delivery = {"delivery_mode": "smtp"}
    if send_mail:
        try:
            delivery = send_password_reset_email(
                to_email=clean_email,
                full_name=row["full_name"],
                raw_token=raw_token,
                expires_minutes=PASSWORD_RESET_EXPIRE_MINUTES,
                otp_code=otp_rec["raw_otp"],
                otp_expires_minutes=otp_rec["expires_minutes"],
            )
        except EmailDeliveryError as exc:
            _rollback_otp_record(otp_rec["otp_id"])
            with get_connection() as conn:
                conn.execute("DELETE FROM password_reset_tokens WHERE id = ?", (reset_id,))
                conn.commit()
            raise AuthError(str(exc), status_code=503) from exc

    log_auth_event("PASSWORD_RESET_REQUESTED", user_id=row["id"], email=clean_email, ip_address=ip_address)
    return {
        "raw_token": raw_token,
        "delivery_mode": delivery["delivery_mode"],
        "expires_in": otp_rec["expires_in"],
        "resend_cooldown_seconds": _get_otp_resend_cooldown_seconds(),
        "dev_reset_url": delivery.get("action_url"),
        "dev_otp": delivery.get("dev_otp"),
    }


def reset_password_with_token(raw_token: str, new_password: str, ip_address: str = "") -> None:
    token_digest = hash_token(raw_token.strip())
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()

    with get_connection() as conn:
        rt = conn.execute("SELECT * FROM password_reset_tokens WHERE token_hash = ?", (token_digest,)).fetchone()
        if not rt or rt["used"]:
            raise AuthError("Invalid or already used password reset token.", status_code=400)
        if datetime.fromisoformat(rt["expires_at"]) <= now_dt:
            raise AuthError("Password reset token has expired.", status_code=400)

        new_hash = hash_password(new_password)
        conn.execute("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?", (new_hash, now_iso, rt["user_id"]))
        conn.execute("UPDATE password_reset_tokens SET used = 1 WHERE id = ?", (rt["id"],))
        conn.execute("UPDATE otp_codes SET used = 1 WHERE user_id = ? AND purpose = 'PASSWORD_RESET'", (rt["user_id"],))
        conn.execute("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?", (rt["user_id"],))
        conn.commit()

    log_auth_event("PASSWORD_RESET_COMPLETED", user_id=rt["user_id"], ip_address=ip_address)


def reset_password_with_otp(email: str, otp_code: str, new_password: str, ip_address: str = "") -> None:
    """Validate 6-digit PASSWORD_RESET OTP, update password hash, and invalidate reset/session tokens."""
    clean_email = email.strip().lower()
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE lower(email) = ?", (clean_email,)).fetchone()
    if not row or not row["is_active"]:
        raise AuthError("Invalid or expired password recovery OTP.", status_code=400)

    _verify_otp_record(row["id"], "PASSWORD_RESET", otp_code, ip_address=ip_address)
    now_iso = datetime.now(timezone.utc).isoformat()
    new_hash = hash_password(new_password)
    with get_connection() as conn:
        conn.execute("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?", (new_hash, now_iso, row["id"]))
        conn.execute("UPDATE password_reset_tokens SET used = 1 WHERE user_id = ?", (row["id"],))
        conn.execute("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?", (row["id"],))
        conn.commit()

    log_auth_event("PASSWORD_RESET_OTP_COMPLETED", user_id=row["id"], email=clean_email, ip_address=ip_address)


# ==============================================================================
# ADMIN RBAC USER MANAGEMENT OPERATIONS
# ==============================================================================

def admin_list_users() -> List[Dict[str, Any]]:
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM users ORDER BY created_at DESC").fetchall()
    return [_row_to_public_user(r) for r in rows]


def admin_update_user_role(target_user_id: str, new_role: str, acting_admin_id: str) -> Dict[str, Any]:
    if new_role not in ("ADMIN", "INVESTIGATOR", "USER"):
        raise AuthError("Invalid role specified.", status_code=422)
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        target = conn.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
        if not target:
            raise AuthError("User not found.", status_code=404)

        if target["id"] == acting_admin_id and new_role != "ADMIN":
            admin_count = conn.execute("SELECT COUNT(*) AS cnt FROM users WHERE role = 'ADMIN' AND is_active = 1").fetchone()["cnt"]
            if admin_count <= 1:
                raise AuthError("Cannot demote the only active ADMIN account.", status_code=400)

        conn.execute("UPDATE users SET role = ?, updated_at = ? WHERE id = ?", (new_role, now, target_user_id))
        conn.commit()
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()

    log_auth_event("ROLE_UPDATED", user_id=target_user_id, email=updated["email"], detail=f"New role={new_role} by={acting_admin_id}")
    return _row_to_public_user(updated)


def admin_update_user_status(target_user_id: str, is_active: bool, acting_admin_id: str) -> Dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        target = conn.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
        if not target:
            raise AuthError("User not found.", status_code=404)
        if target["id"] == acting_admin_id and not is_active:
            raise AuthError("Administrators cannot deactivate their own account.", status_code=400)

        conn.execute("UPDATE users SET is_active = ?, updated_at = ? WHERE id = ?", (1 if is_active else 0, now, target_user_id))
        if not is_active:
            conn.execute("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?", (target_user_id,))
        conn.commit()
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()

    log_auth_event("STATUS_UPDATED", user_id=target_user_id, email=updated["email"], detail=f"is_active={is_active}")
    return _row_to_public_user(updated)


def admin_delete_user(target_user_id: str, acting_admin_id: str) -> None:
    if target_user_id == acting_admin_id:
        raise AuthError("Administrators cannot delete their own account.", status_code=400)
    with get_connection() as conn:
        target = conn.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
        if not target:
            raise AuthError("User not found.", status_code=404)
        conn.execute("DELETE FROM users WHERE id = ?", (target_user_id,))
        conn.commit()
    log_auth_event("USER_DELETED", user_id=target_user_id, email=target["email"], detail=f"Deleted by={acting_admin_id}")


def admin_get_audit_logs(limit: int = 40) -> List[Dict[str, Any]]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT id, user_id, email, event_type, detail, ip_address, created_at FROM auth_audit_logs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def bootstrap_admin_from_env() -> Optional[Dict[str, Any]]:
    """
    Optional deployer-configured initial Admin provisioning from environment variables
    (`ADMIN_BOOTSTRAP_EMAIL` & `ADMIN_BOOTSTRAP_PASSWORD`). Does nothing if unset or if an ADMIN already exists.
    Never uses hardcoded defaults.
    """
    email = os.getenv("ADMIN_BOOTSTRAP_EMAIL", "").strip().lower()
    password = os.getenv("ADMIN_BOOTSTRAP_PASSWORD", "").strip()
    full_name = os.getenv("ADMIN_BOOTSTRAP_NAME", "System Administrator").strip()
    if not email or not password:
        return None

    with get_connection() as conn:
        has_admin = conn.execute("SELECT id FROM users WHERE role = 'ADMIN' LIMIT 1").fetchone()
        if has_admin:
            return None
        existing = conn.execute("SELECT id FROM users WHERE lower(email) = ?", (email,)).fetchone()
        now = datetime.now(timezone.utc).isoformat()
        if existing:
            conn.execute("UPDATE users SET role = 'ADMIN', updated_at = ? WHERE id = ?", (now, existing["id"]))
            conn.commit()
            row = conn.execute("SELECT * FROM users WHERE id = ?", (existing["id"],)).fetchone()
            return _row_to_public_user(row)

        uid = f"usr_{uuid.uuid4().hex[:12]}"
        conn.execute(
            """
            INSERT INTO users (id, full_name, email, password_hash, role, is_verified, is_active, created_at, updated_at, last_login)
            VALUES (?, ?, ?, ?, 'ADMIN', 1, 1, ?, ?, NULL)
            """,
            (uid, full_name, email, hash_password(password), now, now),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        return _row_to_public_user(row)
