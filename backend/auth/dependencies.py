"""FastAPI dependencies enforcing JWT authentication and server-side RBAC."""
from typing import Any, Callable, Dict

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt

from backend.auth.auth_service import get_user_by_id, is_access_token_revoked
from backend.auth.firebase_service import (
    firebase_get_user,
    is_firebase_admin_ready,
    sync_firebase_user,
    verify_firebase_id_token,
)
from backend.auth.security import decode_token

_bearer_scheme = HTTPBearer(auto_error=False)


def get_current_token_payload(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(_bearer_scheme),
) -> Dict[str, Any]:
    token: str | None = None
    if credentials and credentials.scheme.lower() == "bearer":
        token = credentials.credentials
    elif "access_token" in request.cookies:
        token = request.cookies.get("access_token")

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Detect RS256 Firebase ID tokens when Firebase Admin SDK is active
    try:
        unverified_header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError:
        unverified_header = {}

    if unverified_header.get("alg") == "RS256" and is_firebase_admin_ready():
        try:
            decoded = verify_firebase_id_token(token)
            return {"_provider": "firebase", "_firebase_decoded": decoded, "sub": decoded["uid"]}
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid or expired Firebase token: {exc}",
                headers={"WWW-Authenticate": "Bearer"},
            )

    try:
        payload = decode_token(token)
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Access token has expired.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if payload.get("type") != "access" or not payload.get("sub") or not payload.get("jti"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed access token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if is_access_token_revoked(payload["jti"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Access token has been revoked.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return payload


def get_current_user(payload: Dict[str, Any] = Depends(get_current_token_payload)) -> Dict[str, Any]:
    if payload.get("_provider") == "firebase":
        decoded = payload["_firebase_decoded"]
        user = firebase_get_user(decoded["uid"])
        if not user:
            try:
                user = sync_firebase_user(decoded)
            except PermissionError as exc:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
        if not user["is_active"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User account is deactivated.",
            )
        user["_auth_provider"] = "firebase"
        user["_token_jti"] = decoded.get("jti")
        user["_token_exp"] = decoded.get("exp")
        return user

    user = get_user_by_id(payload["sub"])
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated user no longer exists.",
        )
    if not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated.",
        )
    if not user["is_verified"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email verification required before accessing protected resources.",
        )
    user["_auth_provider"] = "local"
    user["_token_jti"] = payload["jti"]
    user["_token_exp"] = payload.get("exp")
    return user


def require_roles(*allowed_roles: str) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    """Dependency enforcing that the authenticated user possesses one of `allowed_roles`."""
    allowed_set = set(allowed_roles)

    def _role_guard(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        if current_user["role"] not in allowed_set:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required role(s): {', '.join(sorted(allowed_set))}.",
            )
        return current_user

    return _role_guard
