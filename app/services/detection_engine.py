from datetime import datetime, timedelta, timezone
from typing import List, Optional
from flask import current_app
from sqlalchemy import func, distinct
from app import db
from app.models.auth_event import AuthenticationEvent
from app.models.security_alert import SecurityAlert


class DetectionEngine:
    """
    Threat Detection Engine for AuthSentry.
    Evaluates real-time authentication events against security rules:
      1. Brute-Force Detection (single account targeted repeatedly)
      2. Password Spraying Detection (single IP targeting multiple accounts)
      3. Suspicious Successful Login (success following a burst of failures)
    """

    def __init__(self, app=None):
        self.app = app

    def _get_config(self, key, default):
        """Safely fetch config from current Flask app or default."""
        try:
            return current_app.config.get(key, default)
        except RuntimeError:
            return default

    def analyze_event(self, event: AuthenticationEvent) -> List[SecurityAlert]:
        """
        Analyzes a newly recorded authentication event against all threat rules.
        Creates and persists any triggered SecurityAlerts.
        Returns a list of created alerts.
        """
        triggered_alerts: List[SecurityAlert] = []

        if event.login_result == "FAILURE":
            # Rule A: Check for brute-force attacks against target account
            bf_alert = self.check_brute_force(event)
            if bf_alert:
                triggered_alerts.append(bf_alert)

            # Rule B: Check for password spraying originating from event IP
            spray_alert = self.check_password_spraying(event)
            if spray_alert:
                triggered_alerts.append(spray_alert)

        elif event.login_result == "SUCCESS":
            # Rule C: Check for suspicious successful login after failure bursts
            suspicious_alert = self.check_suspicious_success(event)
            if suspicious_alert:
                triggered_alerts.append(suspicious_alert)

        if triggered_alerts:
            db.session.commit()

        return triggered_alerts

    def check_brute_force(self, event: AuthenticationEvent) -> Optional[SecurityAlert]:
        """
        Rule A: Brute-Force Detection.
        Fires if failed login attempts against a single account reach or exceed the threshold
        within the configured time window.
        """
        threshold = self._get_config("BRUTE_FORCE_THRESHOLD", 5)
        window_minutes = self._get_config("BRUTE_FORCE_WINDOW_MINUTES", 5)
        now = event.timestamp or datetime.now(timezone.utc)
        window_start = now - timedelta(minutes=window_minutes)

        # Count failed attempts against this username within the window
        failure_count = AuthenticationEvent.query.filter(
            AuthenticationEvent.username_attempted == event.username_attempted,
            AuthenticationEvent.login_result == "FAILURE",
            AuthenticationEvent.timestamp >= window_start,
            AuthenticationEvent.timestamp <= now
        ).count()

        if failure_count >= threshold:
            # Check for recent duplicate alert within the last 2 minutes to prevent alert fatigue
            cooldown_start = now - timedelta(minutes=2)
            recent_alert = SecurityAlert.query.filter(
                SecurityAlert.alert_type == "BRUTE_FORCE",
                SecurityAlert.related_account == event.username_attempted,
                SecurityAlert.timestamp >= cooldown_start
            ).first()

            if not recent_alert:
                explanation = (
                    f"Brute-force attack suspected: {failure_count} failed login attempts "
                    f"against account '{event.username_attempted}' within {window_minutes} "
                    f"minutes from source IP {event.ip_address}."
                )
                alert = SecurityAlert(
                    alert_type="BRUTE_FORCE",
                    severity="HIGH",
                    related_ip=event.ip_address,
                    related_account=event.username_attempted,
                    description=explanation,
                    timestamp=now,
                    investigation_status="OPEN"
                )
                db.session.add(alert)
                return alert

        return None

    def check_password_spraying(self, event: AuthenticationEvent) -> Optional[SecurityAlert]:
        """
        Rule B: Password-Spraying Detection.
        Fires if an IP address attempts to authenticate against at least N distinct accounts
        with M total failed attempts within the configured time window.
        """
        min_attempts = self._get_config("SPRAYING_THRESHOLD_ATTEMPTS", 10)
        min_accounts = self._get_config("SPRAYING_THRESHOLD_ACCOUNTS", 5)
        window_minutes = self._get_config("SPRAYING_WINDOW_MINUTES", 5)
        now = event.timestamp or datetime.now(timezone.utc)
        window_start = now - timedelta(minutes=window_minutes)

        # Query failed events from this IP within the window
        events_query = AuthenticationEvent.query.filter(
            AuthenticationEvent.ip_address == event.ip_address,
            AuthenticationEvent.login_result == "FAILURE",
            AuthenticationEvent.timestamp >= window_start,
            AuthenticationEvent.timestamp <= now
        )

        total_failures = events_query.count()

        # Count distinct target accounts targeted by this IP
        distinct_accounts_count = db.session.query(
            func.count(distinct(AuthenticationEvent.username_attempted))
        ).filter(
            AuthenticationEvent.ip_address == event.ip_address,
            AuthenticationEvent.login_result == "FAILURE",
            AuthenticationEvent.timestamp >= window_start,
            AuthenticationEvent.timestamp <= now
        ).scalar() or 0

        if total_failures >= min_attempts and distinct_accounts_count >= min_accounts:
            # Check cooldown for this IP
            cooldown_start = now - timedelta(minutes=2)
            recent_alert = SecurityAlert.query.filter(
                SecurityAlert.alert_type == "PASSWORD_SPRAYING",
                SecurityAlert.related_ip == event.ip_address,
                SecurityAlert.timestamp >= cooldown_start
            ).first()

            if not recent_alert:
                explanation = (
                    f"Password spraying suspected: {total_failures} failed login attempts "
                    f"against {distinct_accounts_count} different accounts from source IP "
                    f"{event.ip_address} within {window_minutes} minutes."
                )
                alert = SecurityAlert(
                    alert_type="PASSWORD_SPRAYING",
                    severity="CRITICAL",
                    related_ip=event.ip_address,
                    related_account=event.username_attempted,
                    description=explanation,
                    timestamp=now,
                    investigation_status="OPEN"
                )
                db.session.add(alert)
                return alert

        return None

    def check_suspicious_success(self, event: AuthenticationEvent) -> Optional[SecurityAlert]:
        """
        Rule C: Suspicious Successful Login Detection.
        Fires if a successful login occurs immediately following a sequence of failed login
        attempts against the same account within the configured time window.
        """
        failure_threshold = self._get_config("SUSPICIOUS_LOGIN_PRIOR_FAILURES", 3)
        window_minutes = self._get_config("SUSPICIOUS_LOGIN_WINDOW_MINUTES", 15)
        now = event.timestamp or datetime.now(timezone.utc)
        window_start = now - timedelta(minutes=window_minutes)

        # Count failures directly preceding this successful login
        prior_failures = AuthenticationEvent.query.filter(
            AuthenticationEvent.username_attempted == event.username_attempted,
            AuthenticationEvent.login_result == "FAILURE",
            AuthenticationEvent.timestamp >= window_start,
            AuthenticationEvent.timestamp < now
        ).count()

        if prior_failures >= failure_threshold:
            explanation = (
                f"Suspicious successful login detected: Successful authentication for "
                f"account '{event.username_attempted}' from IP {event.ip_address} "
                f"immediately following {prior_failures} failed login attempts within "
                f"{window_minutes} minutes."
            )
            alert = SecurityAlert(
                alert_type="SUSPICIOUS_LOGIN",
                severity="HIGH",
                related_ip=event.ip_address,
                related_account=event.username_attempted,
                description=explanation,
                timestamp=now,
                investigation_status="OPEN"
            )
            db.session.add(alert)
            return alert

        return None


# Module-level singleton instance for convenient imports
detection_engine = DetectionEngine()
