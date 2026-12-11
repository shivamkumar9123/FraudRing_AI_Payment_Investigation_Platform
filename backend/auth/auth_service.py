"""
Database-backed Authentication, Session Rotation, Password Reset & RBAC Admin Service.
"""
from datetime import datetime, timedelta, timezone
import os
import secrets
import uuid
from typing import Any, Dict, List, Optional

import jwt

from backend.auth.security import (
    PASSWORD_RESET_EXPIRE_MINUTES,
    create_access_token,
    create_refresh_token,
    decode_token,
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
    return {
        "id": row["id"],
        "full_name": row["full_name"],
        "email": row["email"],
        "role": row["role"],
        "is_verified": bool(row["is_verified"]),
        "is_active": bool(row["is_active"]),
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


def register_user(full_name: str, email: str, password: str, ip_address: str = "") -> Dict[str, Any]:
    """Create a new USER account in SQLite. Never permits self-assigned ADMIN/INVESTIGATOR roles."""
    clean_email = email.strip().lower()
    now = datetime.now(timezone.utc).isoformat()
    user_id = f"usr_{uuid.uuid4().hex[:12]}"
    pw_hash = hash_password(password)

    with get_connection() as conn:
        existing = conn.execute("SELECT id FROM users WHERE lower(email) = ?", (clean_email,)).fetchone()
        if existing:
            raise AuthError("An account with this email address already exists.", status_code=409)

        conn.execute(
            """
            INSERT INTO users (id, full_name, email, password_hash, role, is_verified, is_active, created_at, updated_at, last_login)
            VALUES (?, ?, ?, ?, 'USER', 1, 1, ?, ?, NULL)
            """,
            (user_id, full_name.strip(), clean_email, pw_hash, now, now),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    log_auth_event("REGISTER", user_id=user_id, email=clean_email, detail="Account registered as USER", ip_address=ip_address)
    return _row_to_public_user(row)


def authenticate_user(
    email: str,
    password: str,
    remember_me: bool = False,
    ip_address: str = "",
) -> Dict[str, Any]:
    """Authenticate user credentials via Argon2 and issue JWT access + rotated refresh tokens."""
    clean_email = email.strip().lower()
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE lower(email) = ?", (clean_email,)).fetchone()

    if not row or not verify_password(password, row["password_hash"]):
        log_auth_event("LOGIN_FAILED", email=clean_email, detail="Invalid credentials", ip_address=ip_address)
        raise AuthError("Invalid email or password.", status_code=401)

    if not row["is_active"]:
        log_auth_event("LOGIN_BLOCKED", user_id=row["id"], email=clean_email, detail="Inactive account", ip_address=ip_address)
        raise AuthError("This account has been deactivated. Contact an administrator.", status_code=403)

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

    log_auth_event("LOGIN_SUCCESS", user_id=row["id"], email=clean_email, detail=f"Role={row['role']}", ip_address=ip_address)
    return {
        "access_token": access_info["token"],
        "expires_in": access_info["expires_in"],
        "refresh_token": refresh_info["token"],
        "refresh_max_age": refresh_info["max_age_seconds"],
        "user": _row_to_public_user(updated_row),
    }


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


def create_password_reset_token(email: str, ip_address: str = "") -> Optional[str]:
    """Generate a single-use password reset token if email exists (never reveals existence to caller)."""
    clean_email = email.strip().lower()
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE lower(email) = ?", (clean_email,)).fetchone()
        if not row or not row["is_active"]:
            return None

        raw_token = secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        exp = now + timedelta(minutes=PASSWORD_RESET_EXPIRE_MINUTES)
        conn.execute(
            """
            INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, used, created_at)
            VALUES (?, ?, ?, ?, 0, ?)
            """,
            (f"rst_{uuid.uuid4().hex[:12]}", row["id"], hash_token(raw_token), exp.isoformat(), now.isoformat()),
        )
        conn.commit()

    log_auth_event("PASSWORD_RESET_REQUESTED", user_id=row["id"], email=clean_email, ip_address=ip_address)
    return raw_token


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
        conn.execute("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?", (rt["user_id"],))
        conn.commit()

    log_auth_event("PASSWORD_RESET_COMPLETED", user_id=rt["user_id"], ip_address=ip_address)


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
