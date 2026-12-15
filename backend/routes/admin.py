"""
Admin RBAC Router (`/api/admin/*`).
Strictly enforces `role == 'ADMIN'` on all endpoints via server-side JWT verification.
"""
from fastapi import APIRouter, Depends, HTTPException

from backend.auth.auth_service import (
    AuthError,
    admin_delete_user,
    admin_get_audit_logs,
    admin_list_users,
    admin_update_user_role,
    admin_update_user_status,
    get_user_by_id,
)
from backend.auth.dependencies import require_roles
from backend.auth.email_service import EmailDeliveryError, validate_smtp_configuration, verify_smtp_connection
from backend.auth.firebase_service import (
    firebase_delete_user,
    firebase_get_audit_logs,
    firebase_get_user,
    firebase_list_users,
    firebase_update_user_role,
    firebase_update_user_status,
    is_firebase_admin_ready,
)
from backend.schemas.auth import (
    AdminUsersListResponse,
    UpdateUserRoleRequest,
    UpdateUserStatusRequest,
    UserPublic,
)
from backend.services.graph_fraud_service import graph_fraud_engine
from backend.services.transaction_data_service import get_active_transactions

router = APIRouter(
    prefix="/api/admin",
    tags=["Admin Management"],
    dependencies=[Depends(require_roles("ADMIN"))],
)


@router.get("/users", response_model=AdminUsersListResponse)
def api_admin_list_users():
    users = firebase_list_users() if is_firebase_admin_ready() else admin_list_users()
    return {"total": len(users), "users": users}


@router.get("/users/{user_id}", response_model=UserPublic)
def api_admin_get_user(user_id: str):
    user = firebase_get_user(user_id) if is_firebase_admin_ready() else get_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    return user


@router.patch("/users/{user_id}/role", response_model=UserPublic)
def api_admin_update_role(
    user_id: str,
    payload: UpdateUserRoleRequest,
    current_admin: dict = Depends(require_roles("ADMIN")),
):
    if is_firebase_admin_ready():
        try:
            return firebase_update_user_role(user_id, payload.role.value, acting_admin_id=current_admin["id"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
    try:
        return admin_update_user_role(user_id, payload.role.value, acting_admin_id=current_admin["id"])
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.patch("/users/{user_id}/status", response_model=UserPublic)
def api_admin_update_status(
    user_id: str,
    payload: UpdateUserStatusRequest,
    current_admin: dict = Depends(require_roles("ADMIN")),
):
    if is_firebase_admin_ready():
        try:
            return firebase_update_user_status(user_id, payload.is_active, acting_admin_id=current_admin["id"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
    try:
        return admin_update_user_status(user_id, payload.is_active, acting_admin_id=current_admin["id"])
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.delete("/users/{user_id}")
def api_admin_delete_user(
    user_id: str,
    current_admin: dict = Depends(require_roles("ADMIN")),
):
    if is_firebase_admin_ready():
        try:
            firebase_delete_user(user_id, acting_admin_id=current_admin["id"])
            return {"deleted": True, "user_id": user_id}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
    try:
        admin_delete_user(user_id, acting_admin_id=current_admin["id"])
        return {"deleted": True, "user_id": user_id}
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.get("/analytics")
def api_admin_analytics():
    """System-wide user role distribution, recent security audit logs, and network KPIs."""
    fb_ready = is_firebase_admin_ready()
    users = firebase_list_users() if fb_ready else admin_list_users()
    role_counts = {"ADMIN": 0, "INVESTIGATOR": 0, "USER": 0}
    active_count = 0
    for u in users:
        role_counts[u["role"]] = role_counts.get(u["role"], 0) + 1
        if u["is_active"]:
            active_count += 1

    txs = get_active_transactions()
    analysis = graph_fraud_engine.analyze(txs)
    audit_logs = firebase_get_audit_logs(limit=25) if fb_ready else admin_get_audit_logs(limit=25)
    return {
        "user_metrics": {
            "total_users": len(users),
            "active_users": active_count,
            "role_distribution": role_counts,
        },
        "network_summary": analysis.summary.model_dump(),
        "audit_logs": audit_logs,
    }


@router.get("/smtp/status")
def api_admin_smtp_status():
    """Return non-sensitive SMTP configuration status for admin diagnostics."""
    return validate_smtp_configuration()


@router.post("/smtp/verify")
def api_admin_smtp_verify():
    """Verify live SMTP connectivity and TLS authentication without exposing credentials."""
    try:
        return verify_smtp_connection()
    except EmailDeliveryError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
