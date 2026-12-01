from datetime import datetime, timedelta, timezone
from app import db
from app.models.auth_event import AuthenticationEvent
from app.models.security_alert import SecurityAlert
from app.services.risk_engine import risk_engine


def test_risk_score_clean_account(app, test_user):
    """
    Scenario 8a: Risk score for an account with no suspicious activity.
    Should yield a score of 0 and a LOW risk level.
    """
    with app.app_context():
        assessment = risk_engine.calculate_account_risk(test_user.username)
        assert assessment["target_account"] == test_user.username
        assert assessment["risk_score"] == 0
        assert assessment["risk_level"] == "LOW"
        assert len(assessment["contributing_factors"]) == 1
        assert "No suspicious activity" in assessment["contributing_factors"][0]


def test_risk_score_with_failed_attempts_and_alerts(app, test_user):
    """
    Scenario 8b: Risk score calculation with failed attempts and threat alerts.
    Verify score increases proportionally with explainable contributing factors.
    """
    with app.app_context():
        now = datetime.now(timezone.utc)
        target = test_user.username

        # 1. Insert 4 failed attempts within the last 10 minutes (+25 pts)
        for i in range(4):
            db.session.add(AuthenticationEvent(
                username_attempted=target,
                ip_address="192.168.1.100",
                login_result="FAILURE",
                timestamp=now - timedelta(minutes=i + 1)
            ))

        # 2. Insert 1 Brute-Force alert (+25 pts)
        db.session.add(SecurityAlert(
            alert_type="BRUTE_FORCE",
            severity="HIGH",
            related_account=target,
            related_ip="192.168.1.100",
            description="Brute-force simulated alert",
            timestamp=now - timedelta(minutes=5)
        ))

        db.session.commit()

        # Evaluate risk
        assessment = risk_engine.calculate_account_risk(target)

        assert 0 <= assessment["risk_score"] <= 100
        # 25 (failures) + 25 (alert) = 50 pts
        assert assessment["risk_score"] >= 50
        assert assessment["risk_level"] in ["MEDIUM", "HIGH"]
        assert len(assessment["contributing_factors"]) >= 2

        # Check contributing factors text
        factors_text = " ".join(assessment["contributing_factors"])
        assert "failed login attempts" in factors_text
        assert "Brute-force attack alerts" in factors_text


def test_risk_score_critical_level(app, test_user):
    """
    Scenario 8c: Risk score under extreme attack scenarios reaches HIGH/CRITICAL.
    """
    with app.app_context():
        now = datetime.now(timezone.utc)
        target = test_user.username

        # High failure velocity (6 failures -> +40 pts)
        for i in range(6):
            db.session.add(AuthenticationEvent(
                username_attempted=target,
                ip_address="192.168.1.200",
                login_result="FAILURE",
                timestamp=now - timedelta(minutes=i + 1)
            ))

        # 2 Brute-Force alerts (+50 pts)
        for i in range(2):
            db.session.add(SecurityAlert(
                alert_type="BRUTE_FORCE",
                severity="HIGH",
                related_account=target,
                related_ip="192.168.1.200",
                description=f"Simulated alert {i}",
                timestamp=now - timedelta(minutes=10 * (i + 1))
            ))

        # Suspicious login alert (+35 pts)
        db.session.add(SecurityAlert(
            alert_type="SUSPICIOUS_LOGIN",
            severity="CRITICAL",
            related_account=target,
            related_ip="192.168.1.200",
            description="Suspicious success alert",
            timestamp=now - timedelta(minutes=2)
        ))

        db.session.commit()

        assessment = risk_engine.calculate_account_risk(target)

        # Clamped to 100
        assert assessment["risk_score"] == 100
        assert assessment["risk_level"] == "CRITICAL"
