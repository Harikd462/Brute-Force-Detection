from flask import Blueprint, request, jsonify, session
from app import limiter
from app.services.authentication_service import authentication_service
from app.services.event_collector import event_collector
from app.utils.decorators import login_required, get_current_user

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/register", methods=["POST"])
def register():
    """
    Register a new user account.
    Expects JSON: { "username": str, "email": str, "password": str, "role": optional "USER"|"ADMIN" }
    """
    if not request.is_json:
        return jsonify({
            "error": "Bad Request",
            "message": "Request body must be JSON."
        }), 400

    data = request.get_json() or {}
    username = data.get("username", "")
    email = data.get("email", "")
    password = data.get("password", "")
    role = data.get("role", "USER")

    _, response_payload, status_code = authentication_service.register_user(
        username=username,
        email=email,
        password=password,
        role=role
    )

    return jsonify(response_payload), status_code


@auth_bp.route("/login", methods=["POST"])
@limiter.limit("60 per minute")
def login():
    """
    Authenticate a user.
    Expects JSON: { "username": str, "password": str }
    """
    if not request.is_json:
        return jsonify({
            "error": "Bad Request",
            "message": "Request body must be JSON."
        }), 400

    data = request.get_json() or {}
    username = data.get("username", "")
    password = data.get("password", "")

    client_ip = event_collector.get_client_ip(request)
    user_agent = event_collector.get_user_agent(request)

    _, response_payload, status_code = authentication_service.authenticate_user(
        username=username,
        password=password,
        ip_address=client_ip,
        user_agent=user_agent
    )

    return jsonify(response_payload), status_code


@auth_bp.route("/logout", methods=["POST"])
def logout():
    """
    Log out the current user and invalidate the session.
    """
    _, response_payload, status_code = authentication_service.logout_user()
    return jsonify(response_payload), status_code


@auth_bp.route("/me", methods=["GET"])
@login_required
def get_profile():
    """
    Returns the profile information for the currently authenticated session.
    """
    user = get_current_user()
    if not user:
        return jsonify({"error": "Unauthorized", "message": "User session not found."}), 401

    return jsonify({
        "user": user.to_dict()
    }), 200
