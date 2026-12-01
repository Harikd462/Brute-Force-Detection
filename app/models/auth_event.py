from datetime import datetime, timezone
from app import db


class AuthenticationEvent(db.Model):
    """
    Model representing every authentication attempt against the platform.
    Captures target account, originating IP, timestamp, user agent,
    and whether the attempt was a SUCCESS or FAILURE.
    """
    __tablename__ = "auth_events"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True
    )
    username_attempted = db.Column(db.String(64), nullable=False, index=True)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    timestamp = db.Column(
        db.DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True
    )
    login_result = db.Column(db.String(10), nullable=False, index=True)  # 'SUCCESS' or 'FAILURE'
    user_agent = db.Column(db.String(255), nullable=True)

    # Relationship to user
    user = db.relationship("User", backref=db.backref("auth_events", lazy="dynamic"))

    def to_dict(self) -> dict:
        """Serializes the authentication event to JSON-friendly format."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "username_attempted": self.username_attempted,
            "ip_address": self.ip_address,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "login_result": self.login_result,
            "user_agent": self.user_agent
        }

    def __repr__(self) -> str:
        return (
            f"<AuthEvent id={self.id} user='{self.username_attempted}' "
            f"ip='{self.ip_address}' result='{self.login_result}'>"
        )
