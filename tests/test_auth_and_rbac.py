from datetime import timedelta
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


@pytest.fixture
def auth_client(tmp_path, monkeypatch):
    """
    Provide an isolated SQLite database per test while exercising real FastAPI routes,
    Argon2 hashing, JWT validation, refresh cookies, and RBAC guards.
    """
    test_db = tmp_path / "test_fraudring_auth.db"
    monkeypatch.setattr(db_module, "DB_PATH", test_db)
    monkeypatch.setenv("JWT_SECRET_KEY", "test_jwt_secret_key_for_fraudring_auth_suite_32bytes")
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    db_module.init_db()
    reset_auth_rate_limiter()

    with TestClient(app) as client:
        yield client, test_db

    reset_auth_rate_limiter()


def _register_sample_user(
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


def test_register_user_and_prevent_duplicate_and_escalation(auth_client):
    client, _ = auth_client

    # 1. Valid registration creates USER with Argon2 password hash (no plaintext)
    res = _register_sample_user(client)
    assert res.status_code == 201, res.text
    user_data = res.json()
    assert user_data["email"] == "alice@fraudring.org"
    assert user_data["role"] == "USER"
    assert "password" not in user_data
    assert "password_hash" not in user_data

    with db_module.get_connection() as conn:
        db_row = conn.execute(
            "SELECT * FROM users WHERE lower(email) = ?", ("alice@fraudring.org",)
        ).fetchone()
    assert db_row is not None
    assert db_row["password_hash"].startswith("$argon2")
    assert db_row["password_hash"] != "SecurePass123!"

    # 2. Prevent duplicate email registration (case-insensitive)
    dup = _register_sample_user(client, email="ALICE@fraudring.org")
    assert dup.status_code == 409

    # 3. Block privilege escalation during self-registration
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
    client, _ = auth_client
    _register_sample_user(client)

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
    assert me_res.json()["last_login"] is not None

    # Expired JWT fails with 401
    expired = create_access_token(
        user_id=payload["user"]["id"],
        email=payload["user"]["email"],
        role=payload["user"]["role"],
        expires_delta=timedelta(seconds=-10),
    )
    exp_res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired['token']}"})
    assert exp_res.status_code == 401

    # Refresh token rotation succeeds and issues new refresh cookie + access token
    ref_res = client.post("/api/auth/refresh", cookies={REFRESH_COOKIE_NAME: old_refresh})
    assert ref_res.status_code == 200, ref_res.text
    rotated_access = ref_res.json()["access_token"]
    new_refresh = ref_res.cookies.get(REFRESH_COOKIE_NAME)
    assert new_refresh and new_refresh != old_refresh

    # Replaying old (already-rotated) refresh token is rejected (reuse detection revokes family)
    replay_res = client.post("/api/auth/refresh", cookies={REFRESH_COOKIE_NAME: old_refresh})
    assert replay_res.status_code == 401

    # Re-login to test logout blacklisting
    relogin = client.post(
        "/api/auth/login",
        json={"email": "alice@fraudring.org", "password": "SecurePass123!"},
    )
    assert relogin.status_code == 200
    tok2 = relogin.json()["access_token"]
    logout_res = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {tok2}"})
    assert logout_res.status_code == 200

    # Blacklisted access token is rejected on subsequent request
    after_logout = client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok2}"})
    assert after_logout.status_code == 401


def test_rbac_enforcement_and_admin_workflow_persistence(auth_client, monkeypatch):
    client, _ = auth_client

    # Bootstrap initial admin from env vars cleanly
    monkeypatch.setenv("ADMIN_BOOTSTRAP_EMAIL", "admin@fraudring.org")
    monkeypatch.setenv("ADMIN_BOOTSTRAP_PASSWORD", "AdminMaster99!")
    monkeypatch.setenv("ADMIN_BOOTSTRAP_NAME", "Chief Security Officer")
    bootstrapped = bootstrap_admin_from_env()
    assert bootstrapped is not None
    assert bootstrapped["role"] == "ADMIN"

    # Unauthenticated calls fail
    assert client.get("/api/user/dashboard").status_code == 401
    assert client.get("/api/investigator/overview").status_code == 401
    assert client.get("/api/admin/users").status_code == 401

    # Register standard USER
    reg = _register_sample_user(client, full_name="Bob Analyst", email="bob@fraudring.org")
    assert reg.status_code == 201
    bob_id = reg.json()["id"]

    bob_login = client.post(
        "/api/auth/login",
        json={"email": "bob@fraudring.org", "password": "SecurePass123!"},
    )
    bob_headers = {"Authorization": f"Bearer {bob_login.json()['access_token']}"}

    # USER can access /api/user/dashboard but NOT /api/investigator/* or /api/admin/*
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

    # Admin logs in
    admin_login = client.post(
        "/api/auth/login",
        json={"email": "admin@fraudring.org", "password": "AdminMaster99!"},
    )
    assert admin_login.status_code == 200
    admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

    # Admin can list users & view analytics
    list_res = client.get("/api/admin/users", headers=admin_headers)
    assert list_res.status_code == 200
    assert list_res.json()["total"] == 2
    analytics_res = client.get("/api/admin/analytics", headers=admin_headers)
    assert analytics_res.status_code == 200
    assert analytics_res.json()["user_metrics"]["role_distribution"]["ADMIN"] == 1

    # Admin promotes Bob to INVESTIGATOR
    promote = client.patch(
        f"/api/admin/users/{bob_id}/role",
        json={"role": "INVESTIGATOR"},
        headers=admin_headers,
    )
    assert promote.status_code == 200
    assert promote.json()["role"] == "INVESTIGATOR"

    # Re-initializing DB keeps persisted roles intact
    db_module.init_db()
    with db_module.get_connection() as conn:
        bob_persisted = conn.execute(
            "SELECT * FROM users WHERE lower(email) = ?", ("bob@fraudring.org",)
        ).fetchone()
    assert bob_persisted["role"] == "INVESTIGATOR"

    # Bob logs back in and gets INVESTIGATOR access, still blocked from ADMIN routes
    bob_login2 = client.post(
        "/api/auth/login",
        json={"email": "bob@fraudring.org", "password": "SecurePass123!"},
    )
    bob_inv_headers = {"Authorization": f"Bearer {bob_login2.json()['access_token']}"}
    inv_res = client.get("/api/investigator/overview", headers=bob_inv_headers)
    assert inv_res.status_code == 200
    assert inv_res.json()["role"] == "INVESTIGATOR"
    assert client.get("/api/admin/users", headers=bob_inv_headers).status_code == 403

    # Admin can deactivate user, immediately blocking further access, then delete user
    deact = client.patch(
        f"/api/admin/users/{bob_id}/status",
        json={"is_active": False},
        headers=admin_headers,
    )
    assert deact.status_code == 200
    assert client.get("/api/auth/me", headers=bob_inv_headers).status_code == 403

    del_res = client.delete(f"/api/admin/users/{bob_id}", headers=admin_headers)
    assert del_res.status_code == 200
    assert client.get(f"/api/admin/users/{bob_id}", headers=admin_headers).status_code == 404


def test_password_reset_profile_update_and_rate_limiting(auth_client, monkeypatch):
    client, _ = auth_client
    _register_sample_user(client, email="resetme@fraudring.org")

    # Forgot-password endpoint always returns neutral privacy-safe message
    fp_res = client.post("/api/auth/forgot-password", json={"email": "resetme@fraudring.org"})
    assert fp_res.status_code == 200

    # Generate verifiable token via auth_service directly (simulating out-of-band mail delivery)
    raw_token = create_password_reset_token("resetme@fraudring.org")
    assert raw_token

    reset_res = client.post(
        "/api/auth/reset-password",
        json={
            "token": raw_token,
            "new_password": "BrandNewPassword99!",
            "confirm_password": "BrandNewPassword99!",
        },
    )
    assert reset_res.status_code == 200

    # Old password fails, new password succeeds
    assert (
        client.post(
            "/api/auth/login",
            json={"email": "resetme@fraudring.org", "password": "SecurePass123!"},
        ).status_code
        == 401
    )
    new_login = client.post(
        "/api/auth/login",
        json={"email": "resetme@fraudring.org", "password": "BrandNewPassword99!"},
    )
    assert new_login.status_code == 200
    headers = {"Authorization": f"Bearer {new_login.json()['access_token']}"}

    # Update profile name
    prof_res = client.patch("/api/auth/profile", json={"full_name": "Updated Investigator"}, headers=headers)
    assert prof_res.status_code == 200
    assert prof_res.json()["full_name"] == "Updated Investigator"

    # Test sliding-window rate limiter on login endpoint
    import backend.routes.auth as auth_routes
    monkeypatch.setattr(auth_routes, "_LOGIN_MAX_ATTEMPTS", 3)
    reset_auth_rate_limiter()
    for _ in range(3):
        client.post("/api/auth/login", json={"email": "ratelimit@fraudring.org", "password": "bad"})
    blocked = client.post("/api/auth/login", json={"email": "ratelimit@fraudring.org", "password": "bad"})
    assert blocked.status_code == 429


def test_firebase_session_and_rs256_rbac_integration(auth_client, monkeypatch):
    client, _ = auth_client
    import backend.routes.auth as auth_routes
    import backend.auth.dependencies as auth_deps
    import jwt as pyjwt

    # Simulate an unconfigured Firebase Admin state cleanly
    monkeypatch.setattr(auth_routes, "is_firebase_admin_ready", lambda: False)
    unconf = client.post("/api/auth/firebase-session", json={"id_token": "dummy"})
    assert unconf.status_code == 503

    # Simulate active Firebase Admin + Firestore user sync with ADMIN_BOOTSTRAP_EMAIL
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

    # Exchange standard Firebase user -> gets USER role
    res_user = client.post(
        "/api/auth/firebase-session",
        json={"id_token": "fb_user_tok", "full_name": "Standard Google User"},
    )
    assert res_user.status_code == 200
    assert res_user.json()["user"]["role"] == "USER"

    # Exchange admin bootstrap email -> gets ADMIN role
    res_admin = client.post(
        "/api/auth/firebase-session",
        json={"id_token": "fb_admin_tok", "full_name": "Shivam Admin"},
    )
    assert res_admin.status_code == 200
    assert res_admin.json()["user"]["role"] == "ADMIN"

    # Protected route enforces Firebase RBAC strictly
    assert client.get("/api/user/dashboard", headers={"Authorization": "Bearer fb_user_tok"}).status_code == 200
    assert client.get("/api/investigator/overview", headers={"Authorization": "Bearer fb_user_tok"}).status_code == 403
    assert client.get("/api/investigator/overview", headers={"Authorization": "Bearer fb_admin_tok"}).status_code == 200
