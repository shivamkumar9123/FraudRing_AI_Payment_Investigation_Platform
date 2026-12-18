from datetime import datetime, timedelta, timezone
import re
import smtplib
import pytest
from fastapi.testclient import TestClient

from backend.auth.auth_service import (
    bootstrap_admin_from_env,
    create_password_reset_token,
)
from backend.auth.security import create_access_token
from backend.database import db as db_module
from backend.main import app
from backend.routes.auth import REFRESH_COOKIE_NAME, reset_auth_rate_limiter


class FakeSMTPServer:
    """In-process SMTP stub capturing genuine EmailMessage payloads produced by smtplib."""

    def __init__(self, sent_inbox: list, host: str, port: int, timeout: int = 15, context=None):
        self.sent_inbox = sent_inbox
        self.host = host
        self.port = port

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def ehlo(self):
        return (250, b"OK")

    def noop(self):
        return (250, b"OK")

    def has_extn(self, name: str) -> bool:
        return name.lower() == "starttls"

    def starttls(self, context=None):
        return (220, b"Ready")

    def login(self, user: str, password: str):
        return (235, b"Authenticated")

    def send_message(self, msg):
        text_part = ""
        html_part = ""
        if msg.is_multipart():
            for part in msg.walk():
                ctype = part.get_content_type()
                if ctype == "text/plain":
                    text_part = part.get_content()
                elif ctype == "text/html":
                    html_part = part.get_content()
        else:
            text_part = msg.get_content()

        self.sent_inbox.append(
            {
                "to": msg["To"],
                "from": msg["From"],
                "subject": msg["Subject"],
                "text": text_part,
                "html": html_part,
            }
        )


def _extract_token_from_email(mail_dict: dict) -> str:
    combined = (mail_dict.get("text") or "") + "\n" + (mail_dict.get("html") or "")
    match = re.search(r"token=([A-Za-z0-9_\-]+)", combined)
    assert match, f"No token URL found in email body: {combined}"
    return match.group(1)


@pytest.fixture
def auth_client(tmp_path, monkeypatch):
    """
    Isolated SQLite DB + captured SMTP mailbox per test while exercising real FastAPI routes,
    Argon2 hashing, email verification tokens, JWT validation, refresh cookies, and RBAC guards.
    """
    test_db = tmp_path / "test_fraudring_auth.db"
    monkeypatch.setattr(db_module, "DB_PATH", test_db)
    monkeypatch.setenv("JWT_SECRET_KEY", "test_jwt_secret_key_for_fraudring_auth_suite_32bytes")
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("REQUIRE_LOGIN_OTP", "false")
    monkeypatch.setenv("AUTH_DEV_OUTBOX_ENABLED", "false")
    monkeypatch.setenv("OTP_EXPIRE_MINUTES", "5")
    monkeypatch.setenv("OTP_RESEND_COOLDOWN_SECONDS", "0")
    monkeypatch.setenv("SMTP_HOST", "smtp.example.org")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_USER", "mailer@fraudring.org")
    monkeypatch.setenv("SMTP_PASSWORD", "test_smtp_secret")
    monkeypatch.setenv("SENDER_EMAIL", "noreply@fraudring.org")
    monkeypatch.setenv("FRONTEND_URL", "http://127.0.0.1:8000")

    sent_inbox = []

    def _smtp_factory(host, port, timeout=15):
        return FakeSMTPServer(sent_inbox, host, port, timeout=timeout)

    monkeypatch.setattr(smtplib, "SMTP", _smtp_factory)
    db_module.init_db()
    reset_auth_rate_limiter()

    with TestClient(app) as client:
        yield client, test_db, sent_inbox

    reset_auth_rate_limiter()


def _register_user(
    client: TestClient,
    full_name: str = "Alice Investigator",
    email: str = "alice@fraudring.org",
    password: str = "SecurePass123!",
):
    return client.post(
        "/api/auth/register",
        json={
            "full_name": full_name,
            "email": email,
            "password": password,
            "confirm_password": password,
            "accept_terms": True,
        },
    )


def _register_and_verify_user(
    client: TestClient,
    sent_inbox: list,
    full_name: str = "Alice Investigator",
    email: str = "alice@fraudring.org",
    password: str = "SecurePass123!",
):
    before_len = len(sent_inbox)
    res = _register_user(client, full_name=full_name, email=email, password=password)
    assert res.status_code == 201, res.text
    assert len(sent_inbox) == before_len + 1
    token = _extract_token_from_email(sent_inbox[-1])
    ver = client.post("/api/auth/verify-email", json={"token": token})
    assert ver.status_code == 200, ver.text
    return res.json()["user"]


def test_email_verification_mandatory_flow_expiry_resend_and_reuse(auth_client):
    client, _, sent_inbox = auth_client

    # 1. Register with valid email -> user created unverified with hashed token
    reg = _register_user(client, email="verifytest@fraudring.org")
    assert reg.status_code == 201, reg.text
    reg_body = reg.json()
    assert reg_body["verification_required"] is True
    assert reg_body["user"]["is_verified"] is False
    assert "access_token" not in reg_body

    # 2. Receive verification email via SMTP containing Verify Email button & link
    assert len(sent_inbox) == 1
    mail1 = sent_inbox[0]
    assert mail1["to"] == "verifytest@fraudring.org"
    assert "/verify-email?token=" in mail1["text"]
    assert "Verify Email" in mail1["html"]
    token1 = _extract_token_from_email(mail1)

    # DB stores only token hash + expiry (never raw token)
    with db_module.get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE lower(email) = ?", ("verifytest@fraudring.org",)
        ).fetchone()
    assert row["is_verified"] == 0
    assert row["verification_token_hash"] is not None
    assert row["verification_token_hash"] != token1
    assert row["verification_token_expiry"] is not None

    # 3. Try logging in without verifying -> BLOCK ACCESS (403)
    blocked_login = client.post(
        "/api/auth/login",
        json={"email": "verifytest@fraudring.org", "password": "SecurePass123!"},
    )
    assert blocked_login.status_code == 403
    assert "verify your email" in blocked_login.json()["detail"].lower()

    # Even if an unverified user holds a JWT, protected dashboard rejects access (403)
    forged_unverified = create_access_token(
        user_id=row["id"], email=row["email"], role=row["role"]
    )
    assert (
        client.get(
            "/api/user/dashboard",
            headers={"Authorization": f"Bearer {forged_unverified['token']}"},
        ).status_code
        == 403
    )

    # Invalid token returns clean error
    bad_tok = client.post("/api/auth/verify-email", json={"token": "completely_invalid_token_123456"})
    assert bad_tok.status_code == 400
    assert "invalid verification token" in bad_tok.json()["detail"].lower()

    # 8. Simulate expired verification link -> SHOW ERROR
    past_iso = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    with db_module.get_connection() as conn:
        conn.execute(
            "UPDATE users SET verification_token_expiry = ? WHERE id = ?",
            (past_iso, row["id"]),
        )
        conn.commit()
    exp_res = client.get(f"/api/auth/verify-email?token={token1}")
    assert exp_res.status_code == 400
    assert "expired" in exp_res.json()["detail"].lower()

    # 9. Resend verification email -> SEND NEW TOKEN & invalidate old token
    resend_res = client.post(
        "/api/auth/resend-verification", json={"email": "verifytest@fraudring.org"}
    )
    assert resend_res.status_code == 200
    assert len(sent_inbox) == 2
    token2 = _extract_token_from_email(sent_inbox[1])
    assert token2 != token1

    # Old token1 no longer works
    old_attempt = client.post("/api/auth/verify-email", json={"token": token1})
    assert old_attempt.status_code == 400

    # 4. Click verification link with valid new token2 -> VERIFY ACCOUNT
    verify_ok = client.get(f"/api/auth/verify-email?token={token2}")
    assert verify_ok.status_code == 200, verify_ok.text
    assert verify_ok.json()["verified"] is True
    assert verify_ok.json()["user"]["is_verified"] is True

    # 10. Try using the same verification token twice -> HANDLE SECURELY
    replay = client.post("/api/auth/verify-email", json={"token": token2})
    assert replay.status_code == 400
    assert "already verified" in replay.json()["detail"].lower()

    # 5. Log in after verification -> ALLOW ACCESS + dashboard accessible
    ok_login = client.post(
        "/api/auth/login",
        json={"email": "verifytest@fraudring.org", "password": "SecurePass123!"},
    )
    assert ok_login.status_code == 200
    access_token = ok_login.json()["access_token"]
    assert (
        client.get(
            "/api/user/dashboard", headers={"Authorization": f"Bearer {access_token}"}
        ).status_code
        == 200
    )


def test_register_duplicate_and_privilege_escalation_blocked(auth_client):
    client, _, sent_inbox = auth_client
    _register_and_verify_user(client, sent_inbox, email="dup@fraudring.org")

    # Duplicate registration blocked (case-insensitive)
    dup = _register_user(client, email="DUP@fraudring.org")
    assert dup.status_code == 409

    # Privilege escalation blocked on registration
    esc = client.post(
        "/api/auth/register",
        json={
            "full_name": "Evil Actor",
            "email": "evil@fraudring.org",
            "password": "SecurePass123!",
            "confirm_password": "SecurePass123!",
            "accept_terms": True,
            "role": "ADMIN",
        },
    )
    assert esc.status_code == 422


def test_login_jwt_validation_expiration_refresh_and_logout(auth_client):
    client, _, sent_inbox = auth_client
    _register_and_verify_user(client, sent_inbox, email="alice@fraudring.org")

    # Reject invalid credentials
    bad_login = client.post(
        "/api/auth/login",
        json={"email": "alice@fraudring.org", "password": "WrongPassword99!"},
    )
    assert bad_login.status_code == 401

    # Valid login issues JWT + HTTP-only refresh cookie
    ok_login = client.post(
        "/api/auth/login",
        json={"email": "alice@fraudring.org", "password": "SecurePass123!", "remember_me": True},
    )
    assert ok_login.status_code == 200, ok_login.text
    payload = ok_login.json()
    access_token = payload["access_token"]
    assert payload["token_type"] == "bearer"
    assert payload["user"]["role"] == "USER"
    old_refresh = ok_login.cookies.get(REFRESH_COOKIE_NAME)
    assert old_refresh

    # Authenticated /me succeeds
    me_res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {access_token}"})
    assert me_res.status_code == 200
    assert me_res.json()["email"] == "alice@fraudring.org"

    # Expired JWT fails with 401
    expired = create_access_token(
        user_id=payload["user"]["id"],
        email=payload["user"]["email"],
        role=payload["user"]["role"],
        expires_delta=timedelta(seconds=-10),
    )
    assert (
        client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired['token']}"}).status_code
        == 401
    )

    # Refresh rotation + reuse detection
    client.cookies.set(REFRESH_COOKIE_NAME, old_refresh)
    ref_res = client.post("/api/auth/refresh")
    assert ref_res.status_code == 200, ref_res.text
    new_refresh = ref_res.cookies.get(REFRESH_COOKIE_NAME)
    assert new_refresh and new_refresh != old_refresh
    client.cookies.set(REFRESH_COOKIE_NAME, old_refresh)
    assert client.post("/api/auth/refresh").status_code == 401
    client.cookies.clear()

    # Logout blacklists access token
    relogin = client.post(
        "/api/auth/login",
        json={"email": "alice@fraudring.org", "password": "SecurePass123!"},
    )
    tok2 = relogin.json()["access_token"]
    assert client.post("/api/auth/logout", headers={"Authorization": f"Bearer {tok2}"}).status_code == 200
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok2}"}).status_code == 401


def test_rbac_enforcement_and_admin_workflow_persistence(auth_client, monkeypatch):
    client, _, sent_inbox = auth_client

    monkeypatch.setenv("ADMIN_BOOTSTRAP_EMAIL", "admin@fraudring.org")
    monkeypatch.setenv("ADMIN_BOOTSTRAP_PASSWORD", "AdminMaster99!")
    monkeypatch.setenv("ADMIN_BOOTSTRAP_NAME", "Chief Security Officer")
    bootstrapped = bootstrap_admin_from_env()
    assert bootstrapped is not None and bootstrapped["role"] == "ADMIN"

    # 6. Access dashboard without login -> BLOCK ACCESS
    assert client.get("/api/user/dashboard").status_code == 401
    assert client.get("/api/investigator/overview").status_code == 401
    assert client.get("/api/admin/users").status_code == 401

    # Verified normal USER
    bob = _register_and_verify_user(client, sent_inbox, full_name="Bob Analyst", email="bob@fraudring.org")
    bob_id = bob["id"]
    bob_login = client.post(
        "/api/auth/login",
        json={"email": "bob@fraudring.org", "password": "SecurePass123!"},
    )
    bob_headers = {"Authorization": f"Bearer {bob_login.json()['access_token']}"}

    # 7. Access admin dashboard as normal user -> BLOCK ACCESS (403)
    assert client.get("/api/user/dashboard", headers=bob_headers).status_code == 200
    assert client.get("/api/investigator/overview", headers=bob_headers).status_code == 403
    assert client.get("/api/admin/users", headers=bob_headers).status_code == 403
    assert (
        client.patch(
            f"/api/admin/users/{bob_id}/role",
            json={"role": "ADMIN"},
            headers=bob_headers,
        ).status_code
        == 403
    )

    # Admin logs in and manages roles/users
    admin_login = client.post(
        "/api/auth/login",
        json={"email": "admin@fraudring.org", "password": "AdminMaster99!"},
    )
    assert admin_login.status_code == 200
    admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

    assert client.get("/api/admin/users", headers=admin_headers).json()["total"] == 2
    assert client.patch(
        f"/api/admin/users/{bob_id}/role",
        json={"role": "INVESTIGATOR"},
        headers=admin_headers,
    ).status_code == 200

    db_module.init_db()
    with db_module.get_connection() as conn:
        bob_persisted = conn.execute(
            "SELECT * FROM users WHERE lower(email) = ?", ("bob@fraudring.org",)
        ).fetchone()
    assert bob_persisted["role"] == "INVESTIGATOR"


def test_password_reset_email_and_rate_limiting(auth_client, monkeypatch):
    client, _, sent_inbox = auth_client
    _register_and_verify_user(client, sent_inbox, email="resetme@fraudring.org")

    before_count = len(sent_inbox)
    fp_res = client.post("/api/auth/forgot-password", json={"email": "resetme@fraudring.org"})
    assert fp_res.status_code == 200
    assert len(sent_inbox) == before_count + 1
    reset_token = _extract_token_from_email(sent_inbox[-1])

    reset_res = client.post(
        "/api/auth/reset-password",
        json={
            "token": reset_token,
            "new_password": "BrandNewPassword99!",
            "confirm_password": "BrandNewPassword99!",
        },
    )
    assert reset_res.status_code == 200

    assert (
        client.post(
            "/api/auth/login",
            json={"email": "resetme@fraudring.org", "password": "SecurePass123!"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/auth/login",
            json={"email": "resetme@fraudring.org", "password": "BrandNewPassword99!"},
        ).status_code
        == 200
    )

    import backend.routes.auth as auth_routes
    monkeypatch.setattr(auth_routes, "_LOGIN_MAX_ATTEMPTS", 3)
    reset_auth_rate_limiter()
    for _ in range(3):
        client.post("/api/auth/login", json={"email": "ratelimit@fraudring.org", "password": "bad"})
    assert (
        client.post(
            "/api/auth/login", json={"email": "ratelimit@fraudring.org", "password": "bad"}
        ).status_code
        == 429
    )


def test_smtp_missing_fails_honestly_in_dev_and_prod(tmp_path, monkeypatch):
    """Both development and production modes require SMTP and never fake email delivery or return OTPs."""
    for env_mode in ("development", "production"):
        test_db = tmp_path / f"test_no_smtp_{env_mode}.db"
        monkeypatch.setattr(db_module, "DB_PATH", test_db)
        monkeypatch.setenv("JWT_SECRET_KEY", "test_jwt_secret_key_for_fraudring_auth_suite_32bytes")
        monkeypatch.setenv("ENVIRONMENT", env_mode)
        monkeypatch.setenv("AUTH_DEV_OUTBOX_ENABLED", "false")
        for key in (
            "SMTP_HOST",
            "SMTP_USER",
            "SMTP_USERNAME",
            "SMTP_PASSWORD",
            "SENDER_EMAIL",
            "SMTP_FROM_EMAIL",
        ):
            monkeypatch.setenv(key, "")
        db_module.init_db()
        reset_auth_rate_limiter()

        with TestClient(app) as client:
            res = _register_user(client, email=f"nosmtp_{env_mode}@fraudring.org")
            assert res.status_code == 503
            body = res.json()
            assert "email service is not configured" in body["detail"].lower()
            assert "dev_otp" not in body

            # Rollback ensures no orphaned half-created user remains
            with db_module.get_connection() as conn:
                row = conn.execute(
                    "SELECT * FROM users WHERE lower(email) = ?",
                    (f"nosmtp_{env_mode}@fraudring.org",),
                ).fetchone()
            assert row is None

            # Passwordless OTP request & password reset also honestly return 503 without faking email sent
            otp_req = client.post(
                "/api/auth/otp/request-login",
                json={"email": f"nosmtp_{env_mode}@fraudring.org"},
            )
            assert otp_req.status_code == 503
            fp_req = client.post(
                "/api/auth/forgot-password",
                json={"email": f"nosmtp_{env_mode}@fraudring.org"},
            )
            assert fp_req.status_code == 503


def test_firebase_session_and_rs256_rbac_integration(auth_client, monkeypatch):
    client, _, _ = auth_client
    import backend.routes.auth as auth_routes
    import backend.auth.dependencies as auth_deps
    import jwt as pyjwt

    monkeypatch.setattr(auth_routes, "is_firebase_admin_ready", lambda: False)
    assert client.post("/api/auth/firebase-session", json={"id_token": "dummy"}).status_code == 503

    fake_store = {}

    def fake_verify(token: str):
        if token == "fb_admin_tok":
            return {"uid": "fb_uid_admin", "email": "shivamkumarmehta9123@gmail.com", "email_verified": True}
        if token == "fb_user_tok":
            return {"uid": "fb_uid_user", "email": "standard@fraudring.org", "email_verified": True}
        raise ValueError("Bad token")

    def fake_sync(decoded, full_name_override=None, ip_address=""):
        uid = decoded["uid"]
        email = decoded["email"].lower()
        role = "ADMIN" if email == "shivamkumarmehta9123@gmail.com" else "USER"
        fake_store[uid] = {
            "id": uid,
            "full_name": full_name_override or "Firebase Account",
            "email": email,
            "role": role,
            "is_verified": True,
            "is_active": True,
            "created_at": "2026-12-11T00:00:00+00:00",
            "updated_at": "2026-12-11T00:00:00+00:00",
            "last_login": "2026-12-11T00:00:00+00:00",
        }
        return fake_store[uid]

    monkeypatch.setattr(auth_routes, "is_firebase_admin_ready", lambda: True)
    monkeypatch.setattr(auth_routes, "verify_firebase_id_token", fake_verify)
    monkeypatch.setattr(auth_routes, "sync_firebase_user", fake_sync)

    monkeypatch.setattr(auth_deps, "is_firebase_admin_ready", lambda: True)
    monkeypatch.setattr(auth_deps, "verify_firebase_id_token", fake_verify)
    monkeypatch.setattr(auth_deps, "firebase_get_user", lambda uid: fake_store.get(uid))
    monkeypatch.setattr(pyjwt, "get_unverified_header", lambda tok: {"alg": "RS256"} if tok.startswith("fb_") else {"alg": "HS256"})

    res_user = client.post(
        "/api/auth/firebase-session",
        json={"id_token": "fb_user_tok", "full_name": "Standard Google User"},
    )
    assert res_user.status_code == 200
    assert res_user.json()["user"]["role"] == "USER"

    res_admin = client.post(
        "/api/auth/firebase-session",
        json={"id_token": "fb_admin_tok", "full_name": "Shivam Admin"},
    )
    assert res_admin.status_code == 200
    assert res_admin.json()["user"]["role"] == "ADMIN"

    assert client.get("/api/user/dashboard", headers={"Authorization": "Bearer fb_user_tok"}).status_code == 200
    assert client.get("/api/investigator/overview", headers={"Authorization": "Bearer fb_user_tok"}).status_code == 403
    assert client.get("/api/investigator/overview", headers={"Authorization": "Bearer fb_admin_tok"}).status_code == 200


def _extract_otp_from_email(mail_dict: dict) -> str:
    combined = (mail_dict.get("text") or "") + "\n" + (mail_dict.get("html") or "")
    match = re.search(r"(?<!\d)(\d{6})(?!\d)", combined)
    assert match, f"No 6-digit OTP found in email body: {combined}"
    return match.group(1)


def test_otp_email_verification_and_bruteforce_lock(auth_client):
    client, _, sent_inbox = auth_client

    reg = _register_user(client, email="otpverify@fraudring.org")
    assert reg.status_code == 201
    assert len(sent_inbox) == 1
    otp1 = _extract_otp_from_email(sent_inbox[-1])

    # 5 invalid OTP guesses lock the active OTP cleanly (429)
    wrong_otp = "000000" if otp1 != "000000" else "999999"
    for attempt in range(4):
        bad = client.post(
            "/api/auth/verify-otp",
            json={"email": "otpverify@fraudring.org", "otp_code": wrong_otp},
        )
        assert bad.status_code == 401
        assert "attempt" in bad.json()["detail"].lower()

    locked = client.post(
        "/api/auth/verify-otp",
        json={"email": "otpverify@fraudring.org", "otp_code": wrong_otp},
    )
    assert locked.status_code == 429

    # Even the original otp1 is now locked/invalidated
    after_lock = client.post(
        "/api/auth/verify-otp",
        json={"email": "otpverify@fraudring.org", "otp_code": otp1},
    )
    assert after_lock.status_code == 400

    # Resend issues fresh 6-digit OTP which verifies cleanly
    resend = client.post("/api/auth/resend-verification", json={"email": "otpverify@fraudring.org"})
    assert resend.status_code == 200
    otp2 = _extract_otp_from_email(sent_inbox[-1])
    ver_ok = client.post(
        "/api/auth/verify-otp",
        json={"email": "otpverify@fraudring.org", "otp_code": otp2},
    )
    assert ver_ok.status_code == 200
    assert ver_ok.json()["user"]["is_verified"] is True


def test_two_factor_otp_login_and_passwordless_otp_login(auth_client):
    client, _, sent_inbox = auth_client

    # Unverified account cannot request login OTP
    _register_user(client, email="unver_otp@fraudring.org")
    unver_req = client.post("/api/auth/otp/request-login", json={"email": "unver_otp@fraudring.org"})
    assert unver_req.status_code == 403

    # Register and verify a standard user
    _register_and_verify_user(client, sent_inbox, email="mfauser@fraudring.org")
    login1 = client.post(
        "/api/auth/login",
        json={"email": "mfauser@fraudring.org", "password": "SecurePass123!"},
    )
    assert login1.status_code == 200
    tok1 = login1.json()["access_token"]

    # Enable 2FA Email OTP (requires valid current password)
    bad_toggle = client.post(
        "/api/auth/otp/toggle-2fa",
        json={"enabled": True, "current_password": "WrongPassword1!"},
        headers={"Authorization": f"Bearer {tok1}"},
    )
    assert bad_toggle.status_code == 401

    ok_toggle = client.post(
        "/api/auth/otp/toggle-2fa",
        json={"enabled": True, "current_password": "SecurePass123!"},
        headers={"Authorization": f"Bearer {tok1}"},
    )
    assert ok_toggle.status_code == 200
    assert ok_toggle.json()["otp_enabled"] is True

    # Password login now requires 2FA OTP challenge before issuing access_token
    before_emails = len(sent_inbox)
    chal_res = client.post(
        "/api/auth/login",
        json={"email": "mfauser@fraudring.org", "password": "SecurePass123!", "remember_me": True},
    )
    assert chal_res.status_code == 200
    chal_body = chal_res.json()
    assert chal_body["otp_required"] is True
    assert "access_token" not in chal_body
    challenge_token = chal_body["challenge_token"]
    assert len(sent_inbox) == before_emails + 1
    mfa_otp = _extract_otp_from_email(sent_inbox[-1])

    # Challenge token must NEVER be accepted as a bearer access token on protected routes!
    assert (
        client.get("/api/auth/me", headers={"Authorization": f"Bearer {challenge_token}"}).status_code
        == 401
    )
    assert (
        client.get("/api/user/dashboard", headers={"Authorization": f"Bearer {challenge_token}"}).status_code
        == 401
    )

    # Complete 2FA OTP login -> issues real JWT access token & refresh cookie
    verified_2fa = client.post(
        "/api/auth/otp/verify-login",
        json={"challenge_token": challenge_token, "otp_code": mfa_otp},
    )
    assert verified_2fa.status_code == 200
    assert verified_2fa.json()["otp_required"] is False
    assert verified_2fa.json()["access_token"]
    assert verified_2fa.cookies.get(REFRESH_COOKIE_NAME)

    # Reusing the same 2FA OTP is rejected
    assert (
        client.post(
            "/api/auth/otp/verify-login",
            json={"challenge_token": challenge_token, "otp_code": mfa_otp},
        ).status_code
        == 400
    )

    # Passwordless Email OTP login flow works end-to-end
    before_pwdless = len(sent_inbox)
    req_otp = client.post(
        "/api/auth/otp/request-login",
        json={"email": "mfauser@fraudring.org", "remember_me": False},
    )
    assert req_otp.status_code == 200
    assert len(sent_inbox) == before_pwdless + 1
    login_otp = _extract_otp_from_email(sent_inbox[-1])

    done_otp = client.post(
        "/api/auth/otp/verify-login",
        json={"challenge_token": req_otp.json()["challenge_token"], "otp_code": login_otp},
    )
    assert done_otp.status_code == 200
    assert (
        client.get(
            "/api/user/dashboard",
            headers={"Authorization": f"Bearer {done_otp.json()['access_token']}"},
        ).status_code
        == 200
    )


def test_smtp_configuration_validation_and_error_handling(auth_client, monkeypatch):
    client, _, _ = auth_client
    from backend.auth.email_service import (
        EmailDeliveryError,
        validate_smtp_configuration,
        verify_smtp_connection,
    )

    # Canonical env names (SMTP_USERNAME / SMTP_FROM_EMAIL / SMTP_TLS) validate and pass handshake
    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_USERNAME", "security@fraudring.org")
    monkeypatch.setenv("SMTP_PASSWORD", "app_password_16chars")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "security@fraudring.org")
    monkeypatch.setenv("SMTP_TLS", "true")

    diag = validate_smtp_configuration()
    assert diag["configured"] is True
    assert diag["tls_enabled"] is True
    conn_res = verify_smtp_connection()
    assert conn_res["ok"] is True
    assert conn_res["host"] == "smtp.gmail.com"
    assert conn_res["port"] == 587

    # Invalid port and TLS flag are detected cleanly without exposing password
    monkeypatch.setenv("SMTP_PORT", "99999")
    monkeypatch.setenv("SMTP_TLS", "invalid_bool")
    bad_diag = validate_smtp_configuration()
    assert bad_diag["configured"] is False
    assert "SMTP_PORT" in bad_diag["invalid_fields"]
    assert "SMTP_TLS" in bad_diag["invalid_fields"]
    assert "app_password_16chars" not in str(bad_diag)

    # Restore valid config and simulate SMTPAuthenticationError -> sanitized 503 + rollback
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_TLS", "true")

    class AuthFailSMTP(FakeSMTPServer):
        def login(self, user: str, password: str):
            raise smtplib.SMTPAuthenticationError(535, b"5.7.8 Username and Password not accepted")

    monkeypatch.setattr(smtplib, "SMTP", lambda h, p, timeout=15: AuthFailSMTP([], h, p, timeout))
    with pytest.raises(EmailDeliveryError) as exc_auth:
        verify_smtp_connection()
    assert "authentication failed" in str(exc_auth.value).lower()
    assert "app_password_16chars" not in str(exc_auth.value)

    fail_reg = _register_user(client, email="smtpauthfail@fraudring.org")
    assert fail_reg.status_code == 503
    assert "authentication failed" in fail_reg.json()["detail"].lower()

    # Rollback ensures failed email send did not leave orphaned user
    with db_module.get_connection() as conn:
        assert (
            conn.execute(
                "SELECT id FROM users WHERE lower(email) = ?", ("smtpauthfail@fraudring.org",)
            ).fetchone()
            is None
        )

    # Simulate unavailable SMTP server (SMTPConnectError)
    def _unavailable_smtp(h, p, timeout=15):
        raise smtplib.SMTPConnectError(421, b"Service unavailable")

    monkeypatch.setattr(smtplib, "SMTP", _unavailable_smtp)
    down_reg = _register_user(client, email="smtpdown@fraudring.org")
    assert down_reg.status_code == 503
    assert "could not connect" in down_reg.json()["detail"].lower()


def test_otp_expiry_resend_cooldown_recovery_and_anti_enumeration(auth_client, monkeypatch, caplog):
    client, _, sent_inbox = auth_client
    monkeypatch.setenv("OTP_EXPIRE_MINUTES", "5")
    monkeypatch.setenv("OTP_RESEND_COOLDOWN_SECONDS", "60")

    with caplog.at_level("DEBUG"):
        # 1. Invalid email rejected by Pydantic validation (422)
        bad_email = _register_user(client, email="not-an-email")
        assert bad_email.status_code == 422

        # 2. Register user -> 5m OTP emailed via SMTP; never exposed in JSON or logs
        reg = _register_user(client, email="cooldown@fraudring.org")
        assert reg.status_code == 201, reg.text
        reg_json = reg.json()
        assert reg_json["expires_in"] == 300
        assert reg_json["resend_cooldown_seconds"] == 60
        assert reg_json.get("dev_otp") is None
        assert reg_json.get("dev_verification_url") is None
        assert len(sent_inbox) == 1
        otp1 = _extract_otp_from_email(sent_inbox[-1])
        assert otp1 not in caplog.text
        assert "fraudring ai" in sent_inbox[-1]["html"].lower()
        assert "5 minutes" in sent_inbox[-1]["html"].lower()

        # 3. Immediate resend blocked by 60-second cooldown (429)
        too_fast = client.post("/api/auth/resend-verification", json={"email": "cooldown@fraudring.org"})
        assert too_fast.status_code == 429
        assert "wait" in too_fast.json()["detail"].lower()

        # 4. Age previous OTP > 60s -> resend allowed, issues new OTP, invalidates old OTP
        older_iso = (datetime.now(timezone.utc) - timedelta(seconds=65)).isoformat()
        with db_module.get_connection() as conn:
            conn.execute("UPDATE otp_codes SET created_at = ?", (older_iso,))
            conn.commit()

        resend_ok = client.post("/api/auth/resend-verification", json={"email": "cooldown@fraudring.org"})
        assert resend_ok.status_code == 200
        assert len(sent_inbox) == 2
        otp2 = _extract_otp_from_email(sent_inbox[-1])
        assert otp2 not in caplog.text

        # Simulate expiry -> expired OTP rejected cleanly (400)
        expired_iso = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
        with db_module.get_connection() as conn:
            conn.execute("UPDATE otp_codes SET expires_at = ? WHERE used = 0", (expired_iso,))
            conn.commit()
        exp_verify = client.post(
            "/api/auth/verify-otp",
            json={"email": "cooldown@fraudring.org", "otp_code": otp2},
        )
        assert exp_verify.status_code == 400
        assert "expired" in exp_verify.json()["detail"].lower()

        # Verify cleanly after restoring fresh OTP resend (>60s old)
        with db_module.get_connection() as conn:
            conn.execute("UPDATE otp_codes SET created_at = ?", (older_iso,))
            conn.commit()
        resend_fresh = client.post("/api/auth/resend-verification", json={"email": "cooldown@fraudring.org"})
        assert resend_fresh.status_code == 200
        otp3 = _extract_otp_from_email(sent_inbox[-1])
        ok_verify = client.post(
            "/api/auth/verify-otp",
            json={"email": "cooldown@fraudring.org", "otp_code": otp3},
        )
        assert ok_verify.status_code == 200
        assert ok_verify.json()["user"]["is_verified"] is True

        # 5. Unregistered email rejected before OTP issuance (404, no email sent)
        before_anon = len(sent_inbox)
        anon_req = client.post(
            "/api/auth/otp/request-login",
            json={"email": "doesnotexist@fraudring.org"},
        )
        assert anon_req.status_code == 404
        assert "no account is registered" in anon_req.json()["detail"].lower()
        assert len(sent_inbox) == before_anon

        # 6. Login OTP + /api/auth/otp/resend enforces cooldown and rotates OTP
        req_real = client.post(
            "/api/auth/otp/request-login",
            json={"email": "cooldown@fraudring.org"},
        )
        assert req_real.status_code == 200
        chal1 = req_real.json()["challenge_token"]
        fast_resend_login = client.post("/api/auth/otp/resend", json={"challenge_token": chal1})
        assert fast_resend_login.status_code == 429

        with db_module.get_connection() as conn:
            conn.execute("UPDATE otp_codes SET created_at = ?", (older_iso,))
            conn.commit()
        resend_login = client.post("/api/auth/otp/resend", json={"challenge_token": chal1})
        assert resend_login.status_code == 200
        login_otp_new = _extract_otp_from_email(sent_inbox[-1])
        done_login = client.post(
            "/api/auth/otp/verify-login",
            json={"challenge_token": resend_login.json()["challenge_token"], "otp_code": login_otp_new},
        )
        assert done_login.status_code == 200
        assert done_login.json()["access_token"]

        # 7. Password recovery via 6-digit PASSWORD_RESET OTP
        fp = client.post("/api/auth/forgot-password", json={"email": "cooldown@fraudring.org"})
        assert fp.status_code == 200
        assert "dev_reset_url" not in fp.json()
        reset_otp = _extract_otp_from_email(sent_inbox[-1])
        assert reset_otp not in caplog.text

        rp = client.post(
            "/api/auth/reset-password",
            json={
                "email": "cooldown@fraudring.org",
                "otp_code": reset_otp,
                "new_password": "UpdatedPassword99!",
                "confirm_password": "UpdatedPassword99!",
            },
        )
        assert rp.status_code == 200

        # Old OTP cannot be reused; new password works; old password fails
        rp_reuse = client.post(
            "/api/auth/reset-password",
            json={
                "email": "cooldown@fraudring.org",
                "otp_code": reset_otp,
                "new_password": "AnotherPassword99!",
                "confirm_password": "AnotherPassword99!",
            },
        )
        assert rp_reuse.status_code == 400
        assert (
            client.post(
                "/api/auth/login",
                json={"email": "cooldown@fraudring.org", "password": "SecurePass123!"},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/api/auth/login",
                json={"email": "cooldown@fraudring.org", "password": "UpdatedPassword99!"},
            ).status_code
            == 200
        )
