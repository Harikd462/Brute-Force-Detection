import pytest
from app import db
from app.models.security_alert import SecurityAlert
from app.models.auth_event import AuthenticationEvent
from app.services.event_collector import event_collector


def test_brute_force_detection(client, test_user, app):
    """
    Scenario 5: Five failed attempts against one account.
    Verify that 5 failed attempts within 5 minutes triggers a BRUTE_FORCE alert
    with high severity and an explainable description.
    """
    target = test_user.username
    attacker_ip = "198.51.100.25"

    # Send 4 failed attempts - should not trigger an alert yet
    for i in range(4):
        res = client.post(
            "/api/auth/login",
            json={"username": target, "password": f"WrongAttempt{i}!"},
            environ_base={"REMOTE_ADDR": attacker_ip}
        )
        assert res.status_code == 401

    with app.app_context():
        alerts = SecurityAlert.query.filter_by(
            related_account=target,
            alert_type="BRUTE_FORCE"
        ).all()
        assert len(alerts) == 0

    # Send 5th failed attempt - threshold reached!
    res = client.post(
        "/api/auth/login",
        json={"username": target, "password": "WrongAttempt5!"},
        environ_base={"REMOTE_ADDR": attacker_ip}
    )
    assert res.status_code == 401

    with app.app_context():
        alerts = SecurityAlert.query.filter_by(
            related_account=target,
            alert_type="BRUTE_FORCE"
        ).all()
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.alert_type == "BRUTE_FORCE"
        assert alert.severity == "HIGH"
        assert alert.related_ip == attacker_ip
        assert alert.related_account == target
        assert "5 failed login attempts" in alert.description
        assert "Brute-force attack suspected" in alert.description
        assert alert.investigation_status == "OPEN"


def test_password_spraying_detection(client, app):
    """
    Scenario 6: Multiple accounts targeted from one IP.
    Verify that 10 failed login attempts against 5 or more distinct accounts
    from the same IP within 5 minutes triggers a PASSWORD_SPRAYING alert.
    """
    attacker_ip = "203.0.113.88"
    # Target 5 different accounts, 2 attempts each = 10 attempts total
    accounts = [f"victim_user_{i}" for i in range(5)]

    for account in accounts:
        for attempt in range(2):
            res = client.post(
                "/api/auth/login",
                json={"username": account, "password": f"CommonPass{attempt}!"},
                environ_base={"REMOTE_ADDR": attacker_ip}
            )
            assert res.status_code == 401

    with app.app_context():
        spray_alerts = SecurityAlert.query.filter_by(
            related_ip=attacker_ip,
            alert_type="PASSWORD_SPRAYING"
        ).all()
        assert len(spray_alerts) >= 1
        alert = spray_alerts[0]
        assert alert.severity == "CRITICAL"
        assert alert.related_ip == attacker_ip
        assert "Password spraying suspected" in alert.description
        assert "10 failed login attempts" in alert.description
        assert "5 different accounts" in alert.description


def test_suspicious_successful_login(client, test_user, app):
    """
    Scenario 7: Successful login after suspicious failed attempts.
    Verify that a successful login immediately following 3 or more failed
    attempts against the same account triggers an elevated-risk SUSPICIOUS_LOGIN alert.
    """
    target = test_user.username
    ip = "192.0.2.45"

    # 1. Generate 3 failed attempts (below brute force threshold of 5)
    for i in range(3):
        res = client.post(
            "/api/auth/login",
            json={"username": target, "password": f"FailedGuess{i}!"},
            environ_base={"REMOTE_ADDR": ip}
        )
        assert res.status_code == 401

    # 2. Perform legitimate login with correct credentials
    login_res = client.post(
        "/api/auth/login",
        json={"username": target, "password": "Password123!"},
        environ_base={"REMOTE_ADDR": ip}
    )
    assert login_res.status_code == 200

    with app.app_context():
        suspicious_alerts = SecurityAlert.query.filter_by(
            related_account=target,
            alert_type="SUSPICIOUS_LOGIN"
        ).all()
        assert len(suspicious_alerts) == 1
        alert = suspicious_alerts[0]
        assert alert.severity == "HIGH"
        assert alert.related_account == target
        assert "Suspicious successful login detected" in alert.description
        assert "3 failed login attempts" in alert.description


def test_legitimate_login_without_false_alerts(client, test_user, app):
    """
    Scenario 10: Legitimate login without false alerts.
    Verify that normal authentications (e.g. 1 accidental mistyped password
    followed by a successful login) do NOT generate false alerts.
    """
    target = test_user.username
    ip = "10.0.0.99"

    # 1 mistyped password
    res = client.post(
        "/api/auth/login",
        json={"username": target, "password": "TypoPassword123!"},
        environ_base={"REMOTE_ADDR": ip}
    )
    assert res.status_code == 401

    # Correct password immediately after
    res2 = client.post(
        "/api/auth/login",
        json={"username": target, "password": "Password123!"},
        environ_base={"REMOTE_ADDR": ip}
    )
    assert res2.status_code == 200

    # Ensure zero alerts were generated
    with app.app_context():
        alerts = SecurityAlert.query.filter_by(related_account=target).all()
        assert len(alerts) == 0
