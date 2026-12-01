from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List
from app.models.user import User
from app.models.auth_event import AuthenticationEvent
from app.models.security_alert import SecurityAlert


class RiskEngine:
    """
    Explainable, rule-based Risk Scoring Engine for AuthSentry.
    Evaluates threat telemetry to assign a deterministic risk score between 0 and 100,
    along with clear, auditable contributing factors.
    """

    @classmethod
    def calculate_account_risk(cls, username: str) -> Dict[str, Any]:
        """
        Calculates the risk score for a specific username based on recent authentication
        events, attack alert history, and account state.
        """
        now = datetime.now(timezone.utc)
        score = 0
        factors: List[str] = []

        # 1. Inspect recent failed attempts in the last 15 minutes (Velocity Check)
        recent_window = now - timedelta(minutes=15)
        recent_failures = AuthenticationEvent.query.filter(
            AuthenticationEvent.username_attempted == username,
            AuthenticationEvent.login_result == "FAILURE",
            AuthenticationEvent.timestamp >= recent_window
        ).count()

        if recent_failures >= 5:
            score += 40
            factors.append(f"High failure velocity: {recent_failures} failed login attempts in the last 15 minutes (+40 pts)")
        elif recent_failures >= 3:
            score += 25
            factors.append(f"Moderate failure velocity: {recent_failures} failed login attempts in the last 15 minutes (+25 pts)")
        elif recent_failures >= 1:
            score += 10
            factors.append(f"Recent failed authentication: {recent_failures} failed attempt(s) in the last 15 minutes (+10 pts)")

        # 2. Inspect cumulative failed attempts in the last 24 hours
        daily_window = now - timedelta(hours=24)
        daily_failures = AuthenticationEvent.query.filter(
            AuthenticationEvent.username_attempted == username,
            AuthenticationEvent.login_result == "FAILURE",
            AuthenticationEvent.timestamp >= daily_window
        ).count()

        if daily_failures > 10 and recent_failures < 5:
            score += 20
            factors.append(f"Sustained failure pattern: {daily_failures} failed attempts in the last 24 hours (+20 pts)")
        elif daily_failures >= 5 and recent_failures < 3:
            score += 10
            factors.append(f"Elevated failure volume: {daily_failures} failed attempts in the last 24 hours (+10 pts)")

        # 3. Active Brute-Force Alerts targeting this account (last 24 hours)
        bf_alerts = SecurityAlert.query.filter(
            SecurityAlert.related_account == username,
            SecurityAlert.alert_type == "BRUTE_FORCE",
            SecurityAlert.timestamp >= daily_window
        ).count()

        if bf_alerts > 0:
            added_points = min(bf_alerts * 25, 50)
            score += added_points
            factors.append(f"Brute-force attack alerts: {bf_alerts} alert(s) in the last 24 hours (+{added_points} pts)")

        # 4. Password-Spraying Campaigns targeting this account (last 24 hours)
        spray_alerts = SecurityAlert.query.filter(
            SecurityAlert.related_account == username,
            SecurityAlert.alert_type == "PASSWORD_SPRAYING",
            SecurityAlert.timestamp >= daily_window
        ).count()

        if spray_alerts > 0:
            score += 20
            factors.append(f"Account targeted as part of a multi-account password spray (+20 pts)")

        # 5. Suspicious Successful Logins on this account (last 24 hours)
        suspicious_success_alerts = SecurityAlert.query.filter(
            SecurityAlert.related_account == username,
            SecurityAlert.alert_type == "SUSPICIOUS_LOGIN",
            SecurityAlert.timestamp >= daily_window
        ).count()

        if suspicious_success_alerts > 0:
            score += 35
            factors.append(
                f"Suspicious successful login after failure bursts: {suspicious_success_alerts} "
                f"incident(s) recorded (+35 pts)"
            )

        # 6. Account Status Multiplier/Penalty
        user = User.query.filter_by(username=username).first()
        if user:
            if user.account_status in ["LOCKED", "SUSPENDED"]:
                score += 20
                factors.append(f"Account is currently in '{user.account_status}' status (+20 pts)")
        else:
            # Username does not exist in the database (ghost account enumeration target)
            if recent_failures > 0 or daily_failures > 0:
                factors.append("Targeted username does not correspond to an active registered account")

        # Clamp final score between 0 and 100
        final_score = max(0, min(100, score))

        # Determine qualitative risk level
        if final_score >= 85:
            risk_level = "CRITICAL"
        elif final_score >= 60:
            risk_level = "HIGH"
        elif final_score >= 30:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        if not factors:
            factors.append("No suspicious activity or security anomalies detected (0 pts)")

        return {
            "target_account": username,
            "risk_score": final_score,
            "risk_level": risk_level,
            "contributing_factors": factors,
            "evaluated_at": now.isoformat()
        }


# Module-level singleton instance
risk_engine = RiskEngine()
