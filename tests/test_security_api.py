import pytest
from app import db
from app.models.security_alert import SecurityAlert
from app.models.auth_event import AuthenticationEvent


def test_unauthorized_access_to_admin_endpoints(client, test_user):
    """
    Scenario 9: Unauthorized access to administrator endpoints.
    Verify:
      1. Unauthenticated requests receive 401 Unauthorized.
      2. Authenticated non-admin users (Role: USER) receive 403 Forbidden.
    """
    admin_endpoints = [
        ("GET", "/api/security/events"),
        ("GET", "/api/security/alerts"),
        ("GET", "/api/security/summary"),
        ("GET", f"/api/security/risk/{test_user.username}")
    ]

    # Part 1: Unauthenticated requests
    for method, endpoint in admin_endpoints:
        if method == "GET":
            res = client.get(endpoint)
        assert res.status_code == 401, f"Expected 401 for unauthenticated {endpoint}, got {res.status_code}"
        assert res.get_json()["error"] == "Unauthorized"

    # Part 2: Authenticated as normal USER (testuser)
    login_res = client.post("/api/auth/login", json={
        "username": test_user.username,
        "password": "Password123!"
    })
    assert login_res.status_code == 200

    for method, endpoint in admin_endpoints:
        if method == "GET":
            res = client.get(endpoint)
        assert res.status_code == 403, f"Expected 403 for non-admin on {endpoint}, got {res.status_code}"
        assert res.get_json()["error"] == "Forbidden"


def test_admin_access_to_security_endpoints(client, admin_user, test_user, app):
    """
    Verify an authenticated administrator (Role: ADMIN) can successfully
    access all monitoring, alerts, summary, and risk endpoints.
    """
    # 1. Log in as ADMIN
    login_res = client.post("/api/auth/login", json={
        "username": admin_user.username,
        "password": "AdminSecurePass123!"
    })
    assert login_res.status_code == 200

    # 2. Access /api/security/events
    events_res = client.get("/api/security/events")
    assert events_res.status_code == 200
    events_data = events_res.get_json()
    assert "events" in events_data
    assert "pagination" in events_data

    # 3. Create a test alert and access /api/security/alerts
    with app.app_context():
        alert = SecurityAlert(
            alert_type="BRUTE_FORCE",
            severity="HIGH",
            related_ip="192.168.1.50",
            related_account=test_user.username,
            description="Test alert description"
        )
        db.session.add(alert)
        db.session.commit()
        alert_id = alert.id

    alerts_res = client.get("/api/security/alerts")
    assert alerts_res.status_code == 200
    alerts_data = alerts_res.get_json()
    assert len(alerts_data["alerts"]) >= 1

    # 4. Access /api/security/alerts/<id>
    single_res = client.get(f"/api/security/alerts/{alert_id}")
    assert single_res.status_code == 200
    assert single_res.get_json()["alert"]["id"] == alert_id

    # 5. Update alert status via PATCH
    patch_res = client.patch(f"/api/security/alerts/{alert_id}", json={
        "investigation_status": "INVESTIGATING"
    })
    assert patch_res.status_code == 200
    assert patch_res.get_json()["alert"]["investigation_status"] == "INVESTIGATING"

    # 6. Access /api/security/summary
    summary_res = client.get("/api/security/summary")
    assert summary_res.status_code == 200
    summary_data = summary_res.get_json()
    assert "events_summary" in summary_data
    assert "alerts_summary" in summary_data
    assert summary_data["alerts_summary"]["by_type"]["BRUTE_FORCE"] >= 1

    # 7. Access /api/security/risk/<username>
    risk_res = client.get(f"/api/security/risk/{test_user.username}")
    assert risk_res.status_code == 200
    risk_data = risk_res.get_json()
    assert risk_data["target_account"] == test_user.username
    assert "risk_score" in risk_data
    assert "risk_level" in risk_data
    assert "contributing_factors" in risk_data
