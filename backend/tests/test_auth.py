from app.core.security import hash_password
from app.db.models import User, UserRole


def test_registration_login_and_me(client):
    registration = client.post(
        "/api/v1/auth/register",
        json={"email": "User@Example.com", "password": "StrongPassword!123"},
    )
    assert registration.status_code == 201
    assert registration.json()["user"]["email"] == "user@example.com"
    assert "password" not in registration.text

    login = client.post(
        "/api/v1/auth/login",
        json={"email": "user@example.com", "password": "StrongPassword!123"},
    )
    assert login.status_code == 200
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {login.json()['access_token']}"})
    assert me.status_code == 200
    assert me.json()["role"] == "analyst"


def test_duplicate_registration_and_bad_login(client):
    data = {"email": "user@example.com", "password": "StrongPassword!123"}
    assert client.post("/api/v1/auth/register", json=data).status_code == 201
    assert client.post("/api/v1/auth/register", json=data).status_code == 409
    assert client.post("/api/v1/auth/login", json={**data, "password": "wrong"}).status_code == 401


def test_invalid_and_missing_jwt(client):
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/auth/me", headers={"Authorization": "Bearer invalid"}).status_code == 401


def test_logout_revokes_access_token(client):
    registration = client.post(
        "/api/v1/auth/register",
        json={"email": "logout@example.com", "password": "StrongPassword!123"},
    ).json()
    headers = {"Authorization": f"Bearer {registration['access_token']}"}
    assert client.post("/api/v1/auth/logout", headers=headers).status_code == 204
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_admin_authorization(client, db_session):
    analyst = client.post(
        "/api/v1/auth/register", json={"email": "analyst@example.com", "password": "StrongPassword!123"}
    ).json()
    assert client.get("/api/v1/admin/status", headers={"Authorization": f"Bearer {analyst['access_token']}"}).status_code == 403

    admin = User(email="admin@example.com", password_hash=hash_password("StrongPassword!123"), role=UserRole.admin)
    db_session.add(admin)
    db_session.commit()
    token = client.post(
        "/api/v1/auth/login", json={"email": "admin@example.com", "password": "StrongPassword!123"}
    ).json()["access_token"]
    assert client.get("/api/v1/admin/status", headers={"Authorization": f"Bearer {token}"}).status_code == 200


def test_repeated_login_attempts_are_limited(client):
    data = {"email": "user@example.com", "password": "wrong"}
    codes = [client.post("/api/v1/auth/login", json=data).status_code for _ in range(11)]
    assert codes == [401] * 10 + [429]
