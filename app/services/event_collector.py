from datetime import datetime, timezone
from typing import Tuple, List, Optional
from flask import request
from app import db
from app.models.auth_event import AuthenticationEvent
from app.models.security_alert import SecurityAlert
from app.services.detection_engine import detection_engine


class EventCollector:
    """
    Service responsible for ingesting, persisting, and processing
    every authentication event (both successes and failures).
    """

    @staticmethod
    def get_client_ip(req=None) -> str:
        """
        Extracts client IP address, handling proxies and load balancers (X-Forwarded-For).
        """
        r = req or request
        if not r:
            return "127.0.0.1"

        x_forwarded_for = r.headers.get("X-Forwarded-For")
        if x_forwarded_for:
            # First IP in comma-separated list is the original client
            ip = x_forwarded_for.split(",")[0].strip()
            if ip:
                return ip

        return r.remote_addr or "127.0.0.1"

    @staticmethod
    def get_user_agent(req=None) -> str:
        """Extracts User-Agent string safely."""
        r = req or request
        if not r:
            return "Unknown"
        return r.headers.get("User-Agent", "Unknown")[:255]

    @classmethod
    def record_event(
        cls,
        username_attempted: str,
        login_result: str,
        user_id: Optional[int] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        timestamp: Optional[datetime] = None
    ) -> Tuple[AuthenticationEvent, List[SecurityAlert]]:
        """
        Records an authentication event in the database and triggers the Detection Engine.
        Returns the created AuthenticationEvent and any triggered SecurityAlerts.
        """
        resolved_ip = ip_address or cls.get_client_ip()
        resolved_ua = user_agent if user_agent is not None else cls.get_user_agent()
        event_time = timestamp or datetime.now(timezone.utc)

        event = AuthenticationEvent(
            user_id=user_id,
            username_attempted=username_attempted,
            ip_address=resolved_ip,
            user_agent=resolved_ua,
            login_result=login_result.upper(),
            timestamp=event_time
        )

        db.session.add(event)
        db.session.commit()

        # Run threat detection analysis on the recorded event
        alerts = detection_engine.analyze_event(event)

        return event, alerts


# Module-level singleton instance
event_collector = EventCollector()
