"""Integration tests for authentication flows."""
import pytest


# ── Login ─────────────────────────────────────────────────────────────────────

async def test_login_success(client):
    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@cyguru.dev", "password": "TestAdmin123!"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "access_token" in body
    assert "refresh_token" in body
    assert body["token_type"] == "bearer"


async def test_login_wrong_password(client):
    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@cyguru.dev", "password": "wrongpassword"},
    )
    assert resp.status_code == 401


async def test_login_nonexistent_user(client):
    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.com", "password": "whatever"},
    )
    assert resp.status_code == 401


async def test_login_missing_fields(client):
    resp = await client.post("/api/v1/auth/login", json={"email": "admin@cyguru.dev"})
    assert resp.status_code == 422


# ── Token refresh ─────────────────────────────────────────────────────────────

async def test_refresh_token(client):
    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@cyguru.dev", "password": "TestAdmin123!"},
    )
    refresh_token = login_resp.json()["refresh_token"]

    resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_token},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "access_token" in body
    assert "refresh_token" in body
    # Rotation: new refresh token should be different
    assert body["refresh_token"] != refresh_token


async def test_refresh_token_invalid(client):
    resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": "not-a-real-token"},
    )
    assert resp.status_code == 401


async def test_refresh_token_replay_blocked(client):
    """After rotation, the old refresh token must be invalid."""
    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@cyguru.dev", "password": "TestAdmin123!"},
    )
    old_refresh = login_resp.json()["refresh_token"]

    # First use — succeeds, old token is now revoked
    await client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})

    # Second use with the same old token — must fail
    resp = await client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
    assert resp.status_code == 401


# ── /me endpoint ──────────────────────────────────────────────────────────────

async def test_me_authenticated(admin_client):
    resp = await admin_client.get("/api/v1/auth/me")
    assert resp.status_code == 200
    body = resp.json()
    assert body["email"] == "admin@cyguru.dev"
    assert body["role"] == "SUPER_ADMIN"


async def test_me_unauthenticated(client):
    resp = await client.get("/api/v1/auth/me")
    assert resp.status_code == 403  # Bearer scheme required


async def test_me_bad_token(client):
    resp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer totally.fake.token"},
    )
    assert resp.status_code == 401


# ── Logout ────────────────────────────────────────────────────────────────────

async def test_logout_revokes_tokens(client):
    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@cyguru.dev", "password": "TestAdmin123!"},
    )
    tokens = login_resp.json()
    access = tokens["access_token"]
    refresh = tokens["refresh_token"]

    logout_resp = await client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {access}"},
    )
    assert logout_resp.status_code == 204

    # Refresh token should now be invalid
    resp = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh})
    assert resp.status_code == 401


# ── MFA setup ─────────────────────────────────────────────────────────────────

async def test_mfa_setup_flow(client, admin_client):
    # 1. Start MFA setup — get secret + QR URI
    setup_resp = await admin_client.post("/api/v1/auth/mfa/setup")
    assert setup_resp.status_code == 200
    body = setup_resp.json()
    assert "secret" in body
    assert "qr_uri" in body
    secret = body["secret"]

    # 2. Verify with correct TOTP code
    import pyotp
    code = pyotp.TOTP(secret).now()
    verify_resp = await admin_client.post("/api/v1/auth/mfa/verify", json={"code": code})
    assert verify_resp.status_code == 204

    # 3. /me should now show mfa_enabled=True
    me_resp = await admin_client.get("/api/v1/auth/me")
    assert me_resp.json()["mfa_enabled"] is True

    # 4. Disable MFA (cleanup so other tests aren't affected)
    code = pyotp.TOTP(secret).now()
    disable_resp = await admin_client.post("/api/v1/auth/mfa/disable", json={"code": code})
    assert disable_resp.status_code == 204


# ── Change password ───────────────────────────────────────────────────────────

async def test_change_password_wrong_current(admin_client):
    resp = await admin_client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "WrongPassword!", "new_password": "NewPassword123!"},
    )
    assert resp.status_code == 400
