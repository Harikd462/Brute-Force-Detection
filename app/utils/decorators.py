from functools import wraps
from flask import session, request, jsonify
from app import db
from app.models.user import User


def get_current_user():
    """
    Retrieves the currently authenticated user based on active session.
    Returns User object or None.
    """
    user_id = session.get("user_id")
    if not user_id:
        return None
    return db.session.get(User, user_id)


def login_required(f):
    """
    Decorator to protect routes requiring an authenticated user session.
    Returns 401 Unauthorized if the user is not authenticated.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user_id = session.get("user_id")
        if not user_id:
            return jsonify({
                "error": "Unauthorized",
                "message": "Authentication required to access this endpoint.",
                "status_code": 401
            }), 401
        
        # Verify user still exists in database and account is active
        user = db.session.get(User, user_id)
        if not user or user.account_status != "ACTIVE":
            session.clear()
            return jsonify({
                "error": "Unauthorized",
                "message": "Session is invalid or account is not active.",
                "status_code": 401
            }), 401

        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    """
    Decorator to restrict endpoints to users with the 'ADMIN' role.
    Returns 401 if unauthenticated, or 403 if authenticated without admin privileges.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user_id = session.get("user_id")
        if not user_id:
            return jsonify({
                "error": "Unauthorized",
                "message": "Authentication required. Please log in.",
                "status_code": 401
            }), 401

        user = db.session.get(User, user_id)
        if not user or not user.is_admin():
            return jsonify({
                "error": "Forbidden",
                "message": "Administrator privileges required to access this security resource.",
                "status_code": 403
            }), 403

        return f(*args, **kwargs)
    return decorated_function
