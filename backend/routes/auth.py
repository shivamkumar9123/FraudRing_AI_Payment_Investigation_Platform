"""
Authentication API Router (`/api/auth/*`).
Supports Argon2 registration/login, JWT access tokens, rotating HTTP-only refresh cookies,
sliding-window login rate limiting, password reset, and user profile management.
"""
from collections import defaultdict, deque
import os
import time
from typing import Dict, Optional, Union

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel

from backend.auth.auth_service import (
    AuthError,
    authenticate_user,
    change_user_password,
    create_password_reset_token,
    logout_user,
    register_user,
    request_login_otp,
    resend_login_otp,
    resend_verification_email,
    reset_password_with_otp,
    reset_password_with_token,
    rotate_refresh_token,
    set_user_otp_2fa,
    update_user_profile,
    verify_email_token,
    verify_email_with_otp,
    verify_login_otp,
)
from backend.auth.dependencies import get_current_user
from backend.auth.email_service import is_smtp_configured, validate_smtp_configuration
from backend.auth.firebase_service import (
    firebase_update_profile,
    get_firebase_project_id,
    is_firebase_admin_ready,
    log_firestore_auth_event,
    sync_firebase_user,
    verify_firebase_id_token,
)
from backend.auth.security import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    OTP_EXPIRE_MINUTES,
    OTP_RESEND_COOLDOWN_SECONDS,
)
from backend.schemas.auth import (
    AuthResponse,
    ChangePasswordRequest,
    ForgotPasswordRequest,
    LoginRequest,
    OtpChallengeResponse,
    RegisterRequest,
    RegisterResponse,
    RequestLoginOtpRequest,
    ResendLoginOtpRequest,
    ResendVerificationRequest,
    ResetPasswordRequest,
    ToggleOtp2FARequest,
    UpdateProfileRequest,
    UserPublic,
    VerifyEmailOtpRequest,
    VerifyEmailRequest,
    VerifyLoginOtpRequest,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])

REFRESH_COOKIE_NAME = "fraudring_refresh_token"

# Sliding-window rate limiter for login & forgot-password endpoints
_LOGIN_WINDOW_SEC = 60.0
_LOGIN_MAX_ATTEMPTS = int(os.getenv("LOGIN_RATE_LIMIT_PER_MIN", "15"))
_AUTH_ATTEMPTS: Dict[str, deque] = defaultdict(deque)


def _is_cookie_secure() -> bool:
    env_flag = os.getenv("COOKIE_SECURE", "").strip().lower()
    if env_flag in ("true", "1", "yes"):
        return True
    if env_flag in ("false", "0", "no"):
        return False
    return os.getenv("ENVIRONMENT", "development").lower() == "production"


def _set_refresh_cookie(response: Response, refresh_token: str, max_age: int) -> None:
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=refresh_token,
        max_age=max_age,
        httponly=True,
        secure=_is_cookie_secure(),
        samesite="lax",
        path="/api/auth",
    )


def _clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        path="/api/auth",
        httponly=True,
        secure=_is_cookie_secure(),
        samesite="lax",
    )


def _enforce_auth_rate_limit(request: Request, key_suffix: str = "") -> None:
    client_ip = request.client.host if request.client else "local"
    bucket_key = f"{client_ip}:{key_suffix.lower()}"
    now = time.monotonic()
    q = _AUTH_ATTEMPTS[bucket_key]
    while q and now - q[0] > _LOGIN_WINDOW_SEC:
        q.popleft()
    if len(q) >= _LOGIN_MAX_ATTEMPTS:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many authentication attempts. Please wait 60 seconds before retrying.",
        )
    q.append(now)


def reset_auth_rate_limiter() -> None:
    """Test helper to reset in-memory login rate-limit buckets cleanly."""
    _AUTH_ATTEMPTS.clear()


class RefreshBody(BaseModel):
    refresh_token: Optional[str] = None


class FirebaseSessionBody(BaseModel):
    id_token: Optional[str] = None
    full_name: Optional[str] = None


@router.get("/providers")
def get_auth_providers():
    """Report supported auth capabilities driven strictly by environment config."""
    fb_ready = is_firebase_admin_ready()
    project_id = get_firebase_project_id()
    web_api_key = (os.getenv("VITE_FIREBASE_API_KEY") or os.getenv("FIREBASE_WEB_API_KEY") or "").strip()
    web_app_id = (os.getenv("VITE_FIREBASE_APP_ID") or os.getenv("FIREBASE_WEB_APP_ID") or "").strip()
    auth_domain = (
        os.getenv("VITE_FIREBASE_AUTH_DOMAIN")
        or os.getenv("FIREBASE_AUTH_DOMAIN")
        or (f"{project_id}.firebaseapp.com" if project_id else "")
    ).strip()
    storage_bucket = (
        os.getenv("VITE_FIREBASE_STORAGE_BUCKET")
        or (f"{project_id}.firebasestorage.app" if project_id else "")
    ).strip()
    messaging_sender_id = (os.getenv("VITE_FIREBASE_MESSAGING_SENDER_ID") or "").strip()

    public_fb_config = (
        {
            "apiKey": web_api_key,
            "authDomain": auth_domain,
            "projectId": project_id,
            "storageBucket": storage_bucket,
            "messagingSenderId": messaging_sender_id,
            "appId": web_app_id,
        }
        if web_api_key and project_id and web_app_id
        else None
    )

    smtp_diag = validate_smtp_configuration()
    return {
        "password_auth": True,
        "otp_supported": True,
        "smtp_configured": smtp_diag["configured"],
        "smtp_missing_fields": smtp_diag["missing_fields"],
        "firebase_enabled": fb_ready,
        "firebase_project_id": project_id,
        "firebase_config": public_fb_config,
        "google_oauth_enabled": fb_ready or bool(os.getenv("GOOGLE_CLIENT_ID", "").strip()),
        "access_token_ttl_minutes": ACCESS_TOKEN_EXPIRE_MINUTES,
    }


@router.post("/firebase-session", response_model=AuthResponse)
def api_firebase_session(payload: FirebaseSessionBody, request: Request):
    """
    Verify a Firebase Authentication ID Token and sync the user + RBAC role in Cloud Firestore.
    """
    if not is_firebase_admin_ready():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Firebase Admin SDK is not configured on the backend yet.",
        )

    auth_header = request.headers.get("Authorization", "")
    raw_token = payload.id_token or (
        auth_header.split(" ", 1)[1].strip() if auth_header.lower().startswith("bearer ") else ""
    )
    if not raw_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Firebase ID token is required.")

    try:
        decoded = verify_firebase_id_token(raw_token)
        client_ip = request.client.host if request.client else ""
        user = sync_firebase_user(
            decoded,
            full_name_override=payload.full_name,
            ip_address=client_ip,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Invalid Firebase ID token: {exc}")

    return {
        "access_token": raw_token,
        "token_type": "bearer",
        "expires_in": 3600,
        "user": user,
    }


@router.post("/register", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
def api_register(payload: RegisterRequest, request: Request):
    client_ip = request.client.host if request.client else ""
    try:
        reg = register_user(
            full_name=payload.full_name,
            email=payload.email,
            password=payload.password,
            ip_address=client_ip,
        )
        is_dev_box = reg["delivery_mode"] == "dev_outbox"
        return {
            "message": (
                "Account created (pending verification). Verify via the local verification link or 6-digit OTP below."
                if is_dev_box
                else "Verification email and 6-digit OTP sent. Please verify your email before signing in."
            ),
            "verification_required": True,
            "delivery_mode": reg["delivery_mode"],
            "expires_in": reg["expires_in"],
            "resend_cooldown_seconds": reg["resend_cooldown_seconds"],
            "dev_verification_url": reg.get("dev_verification_url") if is_dev_box else None,
            "dev_otp": reg.get("dev_otp") if is_dev_box else None,
            "user": reg["user"],
        }
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.post("/verify-email")
def api_verify_email_post(payload: VerifyEmailRequest, request: Request):
    client_ip = request.client.host if request.client else ""
    try:
        return verify_email_token(payload.token, ip_address=client_ip)
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.post("/verify-otp")
def api_verify_email_otp(payload: VerifyEmailOtpRequest, request: Request):
    _enforce_auth_rate_limit(request, f"verify-otp:{payload.email}")
    client_ip = request.client.host if request.client else ""
    try:
        return verify_email_with_otp(payload.email, payload.otp_code, ip_address=client_ip)
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.get("/verify-email")
def api_verify_email_get(token: str, request: Request):
    client_ip = request.client.host if request.client else ""
    try:
        return verify_email_token(token, ip_address=client_ip)
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.post("/resend-verification")
def api_resend_verification(payload: ResendVerificationRequest, request: Request):
    _enforce_auth_rate_limit(request, f"resend:{payload.email}")
    client_ip = request.client.host if request.client else ""
    try:
        return resend_verification_email(payload.email, ip_address=client_ip)
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.post("/login", response_model=Union[AuthResponse, OtpChallengeResponse])
def api_login(payload: LoginRequest, request: Request, response: Response):
    _enforce_auth_rate_limit(request, payload.email)
    client_ip = request.client.host if request.client else ""
    try:
        res = authenticate_user(
            email=payload.email,
            password=payload.password,
            remember_me=payload.remember_me,
            ip_address=client_ip,
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)

    if res.get("otp_required"):
        return res

    _set_refresh_cookie(response, res["refresh_token"], res["refresh_max_age"])
    return {
        "otp_required": False,
        "access_token": res["access_token"],
        "token_type": "bearer",
        "expires_in": res["expires_in"],
        "user": res["user"],
    }


@router.post("/otp/request-login", response_model=OtpChallengeResponse)
def api_request_login_otp(payload: RequestLoginOtpRequest, request: Request):
    _enforce_auth_rate_limit(request, f"otp-login:{payload.email}")
    client_ip = request.client.host if request.client else ""
    try:
        return request_login_otp(
            email=payload.email,
            remember_me=payload.remember_me,
            ip_address=client_ip,
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.post("/otp/resend", response_model=OtpChallengeResponse)
def api_resend_login_otp(payload: ResendLoginOtpRequest, request: Request):
    _enforce_auth_rate_limit(request, "otp-resend")
    client_ip = request.client.host if request.client else ""
    try:
        return resend_login_otp(
            challenge_token=payload.challenge_token,
            ip_address=client_ip,
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.post("/otp/verify-login", response_model=AuthResponse)
def api_verify_login_otp(payload: VerifyLoginOtpRequest, request: Request, response: Response):
    _enforce_auth_rate_limit(request, "otp-verify")
    client_ip = request.client.host if request.client else ""
    try:
        res = verify_login_otp(
            challenge_token=payload.challenge_token,
            otp_code=payload.otp_code,
            ip_address=client_ip,
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)

    _set_refresh_cookie(response, res["refresh_token"], res["refresh_max_age"])
    return {
        "otp_required": False,
        "access_token": res["access_token"],
        "token_type": "bearer",
        "expires_in": res["expires_in"],
        "user": res["user"],
    }


@router.post("/otp/toggle-2fa", response_model=UserPublic)
def api_toggle_otp_2fa(
    payload: ToggleOtp2FARequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    if current_user.get("_auth_provider") == "firebase":
        raise HTTPException(
            status_code=400,
            detail="Two-factor OTP settings for Firebase accounts are managed via your identity provider.",
        )
    client_ip = request.client.host if request.client else ""
    try:
        return set_user_otp_2fa(
            user_id=current_user["id"],
            enabled=payload.enabled,
            current_password=payload.current_password,
            ip_address=client_ip,
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.post("/refresh", response_model=AuthResponse)
def api_refresh(
    request: Request,
    response: Response,
    body: Optional[RefreshBody] = None,
):
    raw_refresh = request.cookies.get(REFRESH_COOKIE_NAME) or (body.refresh_token if body else None)
    client_ip = request.client.host if request.client else ""
    try:
        res = rotate_refresh_token(raw_refresh_token=raw_refresh or "", ip_address=client_ip)
    except AuthError as exc:
        _clear_refresh_cookie(response)
        raise HTTPException(status_code=exc.status_code, detail=exc.message)

    _set_refresh_cookie(response, res["refresh_token"], res["refresh_max_age"])
    return {
        "access_token": res["access_token"],
        "token_type": "bearer",
        "expires_in": res["expires_in"],
        "user": res["user"],
    }


@router.post("/logout")
def api_logout(
    request: Request,
    response: Response,
    current_user: dict = Depends(get_current_user),
):
    client_ip = request.client.host if request.client else ""
    if current_user.get("_auth_provider") == "firebase":
        log_firestore_auth_event(
            "FIREBASE_LOGOUT",
            user_id=current_user["id"],
            email=current_user.get("email"),
            detail="Signed out",
            ip_address=client_ip,
        )
        _clear_refresh_cookie(response)
        return {"message": "Signed out of Firebase session."}

    raw_refresh = request.cookies.get(REFRESH_COOKIE_NAME)
    logout_user(
        access_jti=current_user.get("_token_jti"),
        access_exp=current_user.get("_token_exp"),
        raw_refresh_token=raw_refresh,
        user_id=current_user["id"],
        ip_address=client_ip,
    )
    _clear_refresh_cookie(response)
    return {"message": "Signed out successfully."}


@router.get("/me", response_model=UserPublic)
def api_me(current_user: dict = Depends(get_current_user)):
    return {k: v for k, v in current_user.items() if not k.startswith("_")}


@router.patch("/profile", response_model=UserPublic)
def api_update_profile(payload: UpdateProfileRequest, current_user: dict = Depends(get_current_user)):
    if current_user.get("_auth_provider") == "firebase":
        try:
            return firebase_update_profile(current_user["id"], payload.full_name)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    try:
        return update_user_profile(current_user["id"], payload.full_name)
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.post("/change-password")
def api_change_password(payload: ChangePasswordRequest, current_user: dict = Depends(get_current_user)):
    try:
        change_user_password(current_user["id"], payload.current_password, payload.new_password)
        return {"message": "Password updated successfully. Please sign in again on other sessions."}
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.post("/forgot-password")
def api_forgot_password(payload: ForgotPasswordRequest, request: Request):
    _enforce_auth_rate_limit(request, f"forgot:{payload.email}")
    client_ip = request.client.host if request.client else ""
    try:
        reset_info = create_password_reset_token(payload.email, ip_address=client_ip)
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    resp = {
        "message": "If an active account matches that email, a password reset email and 6-digit recovery OTP have been sent.",
        "expires_in": reset_info["expires_in"] if reset_info else OTP_EXPIRE_MINUTES * 60,
        "resend_cooldown_seconds": (
            reset_info["resend_cooldown_seconds"] if reset_info else OTP_RESEND_COOLDOWN_SECONDS
        ),
    }
    if reset_info and reset_info.get("delivery_mode") == "dev_outbox":
        resp["delivery_mode"] = "dev_outbox"
        resp["dev_reset_url"] = reset_info.get("dev_reset_url")
        resp["dev_otp"] = reset_info.get("dev_otp")
        resp["message"] = "Local dev password reset credentials generated below."
    return resp


@router.post("/reset-password")
def api_reset_password(payload: ResetPasswordRequest, request: Request):
    client_ip = request.client.host if request.client else ""
    try:
        if payload.token and payload.token.strip():
            reset_password_with_token(payload.token, payload.new_password, ip_address=client_ip)
        else:
            reset_password_with_otp(
                email=payload.email,
                otp_code=payload.otp_code,
                new_password=payload.new_password,
                ip_address=client_ip,
            )
        return {"message": "Password has been reset successfully. You may now sign in."}
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
