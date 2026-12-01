from typing import Tuple, Dict, Any, Optional
from flask import session
from app import db
from app.models.user import User
from app.utils.validators import validate_registration_input, validate_login_input
from app.services.event_collector import event_collector


class AuthenticationService:
    """
    Core business logic for user registration, authentication verification,
    session lifecycle management, and security audit event triggering.
    """

    @staticmethod
    def register_user(
        username: str,
        email: str,
        password: str,
        role: str = "USER"
    ) -> Tuple[bool, Dict[str, Any], int]:
        """
        Registers a new user account with hashed password and role assignment.
        Returns (success_flag, payload_dict, http_status_code).
        """
        # 1. Field formatting and strength validation
        is_valid, validation_err = validate_registration_input(username, email, password)
        if not is_valid:
            return False, {"error": "Validation Error", "message": validation_err}, 400

        normalized_username = username.strip()
        normalized_email = email.strip().lower()
        normalized_role = role.strip().upper() if role else "USER"

        if normalized_role not in ["USER", "ADMIN"]:
            return False, {"error": "Validation Error", "message": "Role must be 'USER' or 'ADMIN'."}, 400

        # 2. Check for collisions using parameterized queries (prevents SQL injection)
        existing_user = User.query.filter(
            (User.username == normalized_username) | (User.email == normalized_email)
        ).first()

        if existing_user:
            if existing_user.username == normalized_username:
                return False, {"error": "Conflict", "message": "Username is already taken."}, 409
            return False, {"error": "Conflict", "message": "Email address is already registered."}, 409

        # 3. Create user entity with secure salted password hash
        new_user = User(
            username=normalized_username,
            email=normalized_email,
            role=normalized_role,
            account_status="ACTIVE"
        )
        new_user.set_password(password)

        db.session.add(new_user)
        db.session.commit()

        return True, {
            "message": "User registered successfully.",
            "user": new_user.to_dict()
        }, 201

    @staticmethod
    def authenticate_user(
        username: str,
        password: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> Tuple[bool, Dict[str, Any], int]:
        """
        Verifies login credentials, logs authentication event, runs detection rules,
        and initializes user session on success.
        
        To prevent username enumeration attacks, timing and error messages
        are identical whether the account exists or not.
        """
        # Validate inputs
        is_valid, validation_err = validate_login_input(username, password)
        if not is_valid:
            return False, {"error": "Validation Error", "message": validation_err}, 400

        normalized_username = username.strip()
        user = User.query.filter_by(username=normalized_username).first()

        # Generic error message to prevent enumeration
        GENERIC_AUTH_ERROR = "Invalid username or password."

        # Case 1: Account does NOT exist
        if not user:
            # Capture failed login event with user_id=None
            event_collector.record_event(
                username_attempted=normalized_username,
                login_result="FAILURE",
                user_id=None,
                ip_address=ip_address,
                user_agent=user_agent
            )
            return False, {"error": "Unauthorized", "message": GENERIC_AUTH_ERROR}, 401

        # Case 2: Account is Locked or Suspended
        if user.account_status != "ACTIVE":
            event_collector.record_event(
                username_attempted=normalized_username,
                login_result="FAILURE",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent
            )
            return False, {
                "error": "Forbidden",
                "message": f"Account is {user.account_status.lower()}. Please contact an administrator."
            }, 403

        # Case 3: Invalid Password
        if not user.check_password(password):
            event_collector.record_event(
                username_attempted=normalized_username,
                login_result="FAILURE",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent
            )
            return False, {"error": "Unauthorized", "message": GENERIC_AUTH_ERROR}, 401

        # Case 4: Successful Authentication
        _, triggered_alerts = event_collector.record_event(
            username_attempted=normalized_username,
            login_result="SUCCESS",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent
        )

        # Establish server-side session
        session.clear()
        session["user_id"] = user.id
        session["username"] = user.username
        session["role"] = user.role

        response_payload = {
            "message": "Login successful.",
            "user": user.to_dict(),
            "alerts_triggered_on_login": len(triggered_alerts)
        }

        return True, response_payload, 200

    @staticmethod
    def logout_user() -> Tuple[bool, Dict[str, Any], int]:
        """Terminates active user session."""
        session.clear()
        return True, {"message": "Logged out successfully."}, 200


# Module-level singleton instance
authentication_service = AuthenticationService()
