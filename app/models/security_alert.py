from datetime import datetime, timezone
from app import db


class SecurityAlert(db.Model):
    """
    Model representing high-fidelity security alerts raised by the Detection Engine.
    Stores threat categorization, severity, offending IP, target account,
    explainable description with supporting evidence, and investigation workflow status.
    """
    __tablename__ = "security_alerts"

    id = db.Column(db.Integer, primary_key=True)
    alert_type = db.Column(db.String(50), nullable=False, index=True)
    # Alert Types: 'BRUTE_FORCE', 'PASSWORD_SPRAYING', 'SUSPICIOUS_LOGIN'

    severity = db.Column(db.String(20), nullable=False, index=True)
    # Severity Levels: 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'

    related_ip = db.Column(db.String(45), nullable=True, index=True)
    related_account = db.Column(db.String(64), nullable=True, index=True)
    description = db.Column(db.Text, nullable=False)
    timestamp = db.Column(
        db.DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True
    )
    investigation_status = db.Column(
        db.String(20),
        nullable=False,
        default="OPEN",
        index=True
    )
    # Statuses: 'OPEN', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'

    def to_dict(self) -> dict:
        """Serializes security alert for API responses."""
        return {
            "id": self.id,
            "alert_type": self.alert_type,
            "severity": self.severity,
            "related_ip": self.related_ip,
            "related_account": self.related_account,
            "description": self.description,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "investigation_status": self.investigation_status
        }

    def __repr__(self) -> str:
        return (
            f"<SecurityAlert id={self.id} type='{self.alert_type}' "
            f"severity='{self.severity}' status='{self.investigation_status}'>"
        )
