"""
Firebase Authentication & Cloud Firestore Integration Service (`firebase-admin`).
Handles:
- Environment / file-based Admin SDK initialization (zero hardcoded credentials)
- Firebase ID Token verification + Custom Claims synchronization (`role`)
- Firestore `users`, `auth_audit_logs`, and `investigations` persistence
- Admin user management (role assignment, account enable/disable, deletion)
"""
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
import firebase_admin
from firebase_admin import auth as fb_auth
from firebase_admin import credentials, firestore

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

logger = logging.getLogger("fraudring.firebase")

_firebase_app = None
_firestore_client = None
_init_error: Optional[str] = None


def _resolve_credential() -> Optional[credentials.Base]:
    raw_json = os.getenv("FIREBASE_SERVICE_ACCOUNT_JSON", "").strip()
    if raw_json:
        try:
            info = json.loads(raw_json)
            return credentials.Certificate(info)
        except Exception as exc:
            logger.error("Invalid FIREBASE_SERVICE_ACCOUNT_JSON: %s", exc)
            return None

    cred_path = os.getenv("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    if cred_path:
        resolved = Path(cred_path)
        if not resolved.is_absolute():
            resolved = PROJECT_ROOT / resolved
        if resolved.is_file():
            return credentials.Certificate(str(resolved))

    default_local = PROJECT_ROOT / "firebase-service-account.json"
    if default_local.is_file():
        return credentials.Certificate(str(default_local))

    return None


def get_firebase_project_id() -> str:
    return (
        os.getenv("FIREBASE_PROJECT_ID", "").strip()
        or os.getenv("VITE_FIREBASE_PROJECT_ID", "").strip()
        or "fraud-ai-62f03"
    )


def init_firebase_admin() -> bool:
    """Initialize Firebase Admin SDK safely if service-account credentials exist."""
    global _firebase_app, _firestore_client, _init_error

    if _firebase_app is not None and _firestore_client is not None:
        return True

    cred = _resolve_credential()
    if cred is None:
        _init_error = "Firebase service account credentials not configured."
        return False

    try:
        try:
            _firebase_app = firebase_admin.get_app()
        except ValueError:
            _firebase_app = firebase_admin.initialize_app(
                cred,
                options={"projectId": get_firebase_project_id()},
            )
        _firestore_client = firestore.client(app=_firebase_app)
        _init_error = None
        return True
    except Exception as exc:
        _init_error = str(exc)
        logger.warning("Firebase Admin initialization skipped/failed: %s", exc)
        return False


def is_firebase_admin_ready() -> bool:
    if _firebase_app is not None and _firestore_client is not None:
        return True
    return init_firebase_admin()


def get_firebase_status() -> Dict[str, Any]:
    ready = is_firebase_admin_ready()
    return {
        "firebase_admin_ready": ready,
        "project_id": get_firebase_project_id(),
        "firestore_active": ready and _firestore_client is not None,
        "error": None if ready else _init_error,
    }


def _get_configured_admin_emails() -> set[str]:
    emails = set()
    bootstrap = os.getenv("ADMIN_BOOTSTRAP_EMAIL", "").strip().lower()
    if bootstrap:
        emails.add(bootstrap)
    extra = os.getenv("FIREBASE_ADMIN_EMAILS", "").strip()
    if extra:
        for item in extra.split(","):
            if item.strip():
                emails.add(item.strip().lower())
    return emails


def verify_firebase_id_token(id_token: str) -> Dict[str, Any]:
    """Verify Firebase ID token using Firebase Admin SDK."""
    if not is_firebase_admin_ready():
        raise ValueError("Firebase Admin SDK is not configured on the server.")
    return fb_auth.verify_id_token(id_token, check_revoked=True, app=_firebase_app)


def log_firestore_auth_event(
    event_type: str,
    user_id: Optional[str] = None,
    email: Optional[str] = None,
    detail: str = "",
    ip_address: str = "",
) -> None:
    if not is_firebase_admin_ready():
        return
    try:
        _firestore_client.collection("auth_audit_logs").add(
            {
                "user_id": user_id,
                "email": email,
                "event_type": event_type,
                "detail": detail[:300],
                "ip_address": ip_address[:64],
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        )
    except Exception as exc:
        logger.warning("Failed to write Firestore auth audit log: %s", exc)


def sync_firebase_user(
    decoded_token: Dict[str, Any],
    full_name_override: Optional[str] = None,
    ip_address: str = "",
) -> Dict[str, Any]:
    """
    Sync an authenticated Firebase user into Firestore `users/{uid}` and synchronize Custom Claims.
    Assigns ADMIN only to emails configured in ADMIN_BOOTSTRAP_EMAIL / FIREBASE_ADMIN_EMAILS;
    all self-registered users strictly start as USER.
    """
    if not is_firebase_admin_ready():
        raise RuntimeError("Firebase Admin SDK is not ready.")

    uid = decoded_token["uid"]
    email = (decoded_token.get("email") or "").strip().lower()
    email_verified = bool(decoded_token.get("email_verified", False))
    sign_in_provider = (decoded_token.get("firebase") or {}).get("sign_in_provider", "password")
    token_name = (decoded_token.get("name") or "").strip()
    now = datetime.now(timezone.utc).isoformat()

    user_ref = _firestore_client.collection("users").document(uid)
    snap = user_ref.get()
    admin_emails = _get_configured_admin_emails()

    existing_verified = bool((snap.to_dict() or {}).get("is_verified", False)) if snap.exists else False
    if not email_verified and not existing_verified:
        raise PermissionError("Email verification required. Please verify your email address before signing in.")

    if snap.exists:
        data = snap.to_dict() or {}
        if not data.get("is_active", True):
            raise PermissionError("This account has been deactivated by an administrator.")
        role = data.get("role", "USER")
        if email in admin_emails and role != "ADMIN":
            role = "ADMIN"
        resolved_name = (
            (full_name_override or "").strip()
            or data.get("full_name")
            or token_name
            or (email.split("@")[0] if email else "FraudRing User")
        )
        updates = {
            "full_name": resolved_name,
            "email": email or data.get("email", ""),
            "role": role,
            "is_verified": email_verified or bool(data.get("is_verified", False)),
            "provider": sign_in_provider,
            "updated_at": now,
            "last_login": now,
        }
        user_ref.update(updates)
        merged = {**data, **updates, "id": uid}
    else:
        role = "ADMIN" if (email and email in admin_emails) else "USER"
        resolved_name = (
            (full_name_override or "").strip()
            or token_name
            or (email.split("@")[0] if email else "FraudRing User")
        )
        merged = {
            "id": uid,
            "full_name": resolved_name,
            "email": email,
            "role": role,
            "is_verified": email_verified,
            "is_active": True,
            "provider": sign_in_provider,
            "created_at": now,
            "updated_at": now,
            "last_login": now,
        }
        user_ref.set(merged)
        log_firestore_auth_event(
            "FIREBASE_REGISTER",
            user_id=uid,
            email=email,
            detail=f"Provisioned Firestore user via {sign_in_provider} with role {role}",
            ip_address=ip_address,
        )

    # Keep Firebase Auth custom claims synchronized with Firestore role
    current_claim_role = decoded_token.get("role")
    if current_claim_role != merged["role"]:
        try:
            fb_auth.set_custom_user_claims(uid, {"role": merged["role"]}, app=_firebase_app)
        except Exception as exc:
            logger.warning("Failed to set Firebase custom claims for %s: %s", uid, exc)

    log_firestore_auth_event(
        "FIREBASE_LOGIN",
        user_id=uid,
        email=email,
        detail=f"Authenticated via {sign_in_provider}",
        ip_address=ip_address,
    )
    return {
        "id": merged["id"],
        "full_name": merged["full_name"],
        "email": merged["email"],
        "role": merged["role"],
        "is_verified": bool(merged.get("is_verified", False)),
        "is_active": bool(merged.get("is_active", True)),
        "created_at": merged["created_at"],
        "updated_at": merged["updated_at"],
        "last_login": merged.get("last_login"),
    }


def firebase_get_user(uid: str) -> Optional[Dict[str, Any]]:
    if not is_firebase_admin_ready():
        return None
    snap = _firestore_client.collection("users").document(uid).get()
    if not snap.exists:
        return None
    d = snap.to_dict() or {}
    return {
        "id": uid,
        "full_name": d.get("full_name", ""),
        "email": d.get("email", ""),
        "role": d.get("role", "USER"),
        "is_verified": bool(d.get("is_verified", False)),
        "is_active": bool(d.get("is_active", True)),
        "created_at": d.get("created_at", ""),
        "updated_at": d.get("updated_at", ""),
        "last_login": d.get("last_login"),
    }


def firebase_update_profile(uid: str, full_name: str) -> Dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    user_ref = _firestore_client.collection("users").document(uid)
    snap = user_ref.get()
    if not snap.exists:
        raise KeyError("User not found.")
    user_ref.update({"full_name": full_name.strip(), "updated_at": now})
    try:
        fb_auth.update_user(uid, display_name=full_name.strip(), app=_firebase_app)
    except Exception:
        pass
    return firebase_get_user(uid)


def firebase_list_users() -> List[Dict[str, Any]]:
    docs = _firestore_client.collection("users").stream()
    users = []
    for doc in docs:
        d = doc.to_dict() or {}
        users.append(
            {
                "id": doc.id,
                "full_name": d.get("full_name", ""),
                "email": d.get("email", ""),
                "role": d.get("role", "USER"),
                "is_verified": bool(d.get("is_verified", False)),
                "is_active": bool(d.get("is_active", True)),
                "created_at": d.get("created_at", ""),
                "updated_at": d.get("updated_at", ""),
                "last_login": d.get("last_login"),
            }
        )
    users.sort(key=lambda u: u.get("created_at", ""), reverse=True)
    return users


def firebase_update_user_role(uid: str, new_role: str, acting_admin_id: str) -> Dict[str, Any]:
    if uid == acting_admin_id and new_role != "ADMIN":
        raise ValueError("Admins cannot downgrade their own active ADMIN role.")
    user_ref = _firestore_client.collection("users").document(uid)
    snap = user_ref.get()
    if not snap.exists:
        raise KeyError("User not found.")
    now = datetime.now(timezone.utc).isoformat()
    user_ref.update({"role": new_role, "updated_at": now})
    fb_auth.set_custom_user_claims(uid, {"role": new_role}, app=_firebase_app)
    log_firestore_auth_event(
        "ROLE_UPDATED",
        user_id=uid,
        email=(snap.to_dict() or {}).get("email"),
        detail=f"Role changed to {new_role} by admin {acting_admin_id}",
    )
    return firebase_get_user(uid)


def firebase_update_user_status(uid: str, is_active: bool, acting_admin_id: str) -> Dict[str, Any]:
    if uid == acting_admin_id and not is_active:
        raise ValueError("Admins cannot deactivate their own active account.")
    user_ref = _firestore_client.collection("users").document(uid)
    snap = user_ref.get()
    if not snap.exists:
        raise KeyError("User not found.")
    now = datetime.now(timezone.utc).isoformat()
    user_ref.update({"is_active": is_active, "updated_at": now})
    fb_auth.update_user(uid, disabled=not is_active, app=_firebase_app)
    if not is_active:
        fb_auth.revoke_refresh_tokens(uid, app=_firebase_app)
    log_firestore_auth_event(
        "USER_STATUS_CHANGED",
        user_id=uid,
        email=(snap.to_dict() or {}).get("email"),
        detail=f"is_active={is_active} by admin {acting_admin_id}",
    )
    return firebase_get_user(uid)


def firebase_delete_user(uid: str, acting_admin_id: str) -> None:
    if uid == acting_admin_id:
        raise ValueError("Admins cannot delete their own active account.")
    user_ref = _firestore_client.collection("users").document(uid)
    snap = user_ref.get()
    if not snap.exists:
        raise KeyError("User not found.")
    email = (snap.to_dict() or {}).get("email")
    user_ref.delete()
    try:
        fb_auth.delete_user(uid, app=_firebase_app)
    except fb_auth.UserNotFoundError:
        pass
    log_firestore_auth_event(
        "USER_DELETED",
        user_id=uid,
        email=email,
        detail=f"Deleted by admin {acting_admin_id}",
    )


def firebase_get_audit_logs(limit: int = 25) -> List[Dict[str, Any]]:
    query = (
        _firestore_client.collection("auth_audit_logs")
        .order_by("created_at", direction=firestore.Query.DESCENDING)
        .limit(limit)
    )
    results = []
    for doc in query.stream():
        row = doc.to_dict() or {}
        row["id"] = doc.id
        results.append(row)
    return results


# ---- Firestore Investigation Persistence ----
def firestore_get_investigation(group_id: str) -> Optional[Dict[str, Any]]:
    if not is_firebase_admin_ready():
        return None
    snap = _firestore_client.collection("investigations").document(group_id).get()
    if not snap.exists:
        return None
    return snap.to_dict()


def firestore_upsert_investigation(
    group_id: str,
    status: str,
    notes: Optional[str] = None,
    assigned_to: Optional[str] = None,
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    existing = firestore_get_investigation(group_id)
    final_notes = notes if notes is not None else (existing.get("notes", "") if existing else "")
    final_assigned = (
        assigned_to
        if assigned_to is not None
        else (existing.get("assigned_to", "Fraud Analyst") if existing else "Fraud Analyst")
    )
    record = {
        "group_id": group_id,
        "status": status,
        "notes": final_notes,
        "assigned_to": final_assigned,
        "updated_at": now,
    }
    _firestore_client.collection("investigations").document(group_id).set(record)
    return record


def firestore_get_all_investigations() -> Dict[str, Dict[str, Any]]:
    docs = _firestore_client.collection("investigations").stream()
    return {doc.id: (doc.to_dict() or {}) for doc in docs}


def firestore_reset_investigations() -> None:
    docs = _firestore_client.collection("investigations").stream()
    for doc in docs:
        doc.reference.delete()
