import pytest
from app import db
from app.models.user import User
from app.models.auth_event import AuthenticationEvent


def test_password_hashing_verification(app):
    """
    Scenario 4: Password hashing verification.
    Ensure passwords are never stored in plaintext, produce salted hashes,
    and verify correctly with check_password.
    """
    with app.app_context():
        raw_password = "SecurePassword123!"
        user = User(username="hashcheck", email="hash@example.com")
        user.set_password(raw_password)

        # 1. Password hash must never equal the raw password
        assert user.password_hash != raw_password
        assert len(user.password_hash) > 20

        # 2. Check password verification
        assert user.check_password(raw_password) is True
        assert user.check_password("WrongPassword123!") is False

        # 3. Two instances of same password must produce different hashes (salted)
        user2 = User(username="hashcheck2", email="hash2@example.com")
        user2.set_password(raw_password)
        assert user.password_hash != user2.password_hash


def test_successful_registration(client, app):
    """
    Scenario 1: Successful registration.
    Verify new user registration creates user and returns 201 Created.
    """
    payload = {
        "username": "newuser",
        "email": "newuser@example.com",
        "password": "StrongPassword99!"
    }
    response = client.post("/api/auth/register", json=payload)
    assert response.status_code == 201

    data = response.get_json()
    assert "user" in data
    assert data["user"]["username"] == "newuser"
    assert data["user"]["role"] == "USER"
    assert "password" not in data["user"]
    assert "password_hash" not in data["user"]

    # Verify user in database
    with app.app_context():
        user = User.query.filter_by(username="newuser").first()
        assert user is not None
        assert user.check_password("StrongPassword99!") is True


def test_registration_validation_errors(client):
    """
    Verify registration input validation catches weak passwords, invalid emails,
    and missing fields.
    """
    # Weak password (< 8 chars, no numbers/caps)
    res = client.post("/api/auth/register", json={
        "username": "validuser",
        "email": "valid@example.com",
        "password": "weak"
    })
    assert res.status_code == 400
    assert "Password must be at least 8 characters long" in res.get_json()["message"]

    # Invalid email
    res = client.post("/api/auth/register", json={
        "username": "validuser",
        "email": "not-an-email",
        "password": "StrongPass123!"
    })
    assert res.status_code == 400
    assert "Invalid email address format" in res.get_json()["message"]


def test_successful_login(client, test_user, app):
    """
    Scenario 2: Successful login.
    Verify valid credentials log in, set session, and log a SUCCESS authentication event.
    """
    response = client.post("/api/auth/login", json={
        "username": "testuser",
        "password": "Password123!"
    })
    assert response.status_code == 200
    data = response.get_json()
    assert data["message"] == "Login successful."
    assert data["user"]["username"] == "testuser"

    # Verify authentication event was persisted
    with app.app_context():
        event = AuthenticationEvent.query.filter_by(username_attempted="testuser").first()
        assert event is not None
        assert event.login_result == "SUCCESS"
        assert event.user_id == test_user.id


def test_failed_login_wrong_password(client, test_user, app):
    """
    Scenario 3: Failed login (incorrect password).
    Verify invalid password fails with 401 and logs a FAILURE event.
    """
    response = client.post("/api/auth/login", json={
        "username": "testuser",
        "password": "IncorrectPassword999!"
    })
    assert response.status_code == 401
    data = response.get_json()
    assert data["message"] == "Invalid username or password."

    # Verify failed auth event was recorded
    with app.app_context():
        event = AuthenticationEvent.query.filter_by(username_attempted="testuser").order_by(
            AuthenticationEvent.timestamp.desc()
        ).first()
        assert event is not None
        assert event.login_result == "FAILURE"
        assert event.user_id == test_user.id


def test_failed_login_nonexistent_user(client, app):
    """
    Verify failed login against non-existent account returns the identical generic
    message (preventing user enumeration) and still logs the event with user_id=None.
    """
    response = client.post("/api/auth/login", json={
        "username": "ghost_account",
        "password": "AnyPassword123!"
    })
    assert response.status_code == 401
    assert response.get_json()["message"] == "Invalid username or password."

    # Verify failed auth event logged with user_id=None
    with app.app_context():
        event = AuthenticationEvent.query.filter_by(username_attempted="ghost_account").first()
        assert event is not None
        assert event.login_result == "FAILURE"
        assert event.user_id is None


def test_user_logout(client, test_user):
    """
    Verify logging out clears the active session and prevents accessing protected endpoints.
    """
    # 1. Log in
    login_res = client.post("/api/auth/login", json={
        "username": "testuser",
        "password": "Password123!"
    })
    assert login_res.status_code == 200

    # 2. Check /api/auth/me works
    me_res = client.get("/api/auth/me")
    assert me_res.status_code == 200

    # 3. Log out
    logout_res = client.post("/api/auth/logout")
    assert logout_res.status_code == 200
    assert logout_res.get_json()["message"] == "Logged out successfully."

    # 4. Check /api/auth/me is now unauthorized
    me_after = client.get("/api/auth/me")
    assert me_after.status_code == 401
