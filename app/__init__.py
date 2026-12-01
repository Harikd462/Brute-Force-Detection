import os
from flask import Flask, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from app.config import config_by_name

# Initialize extensions
db = SQLAlchemy()
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)


def create_app(config_name=None):
    """
    Application factory for AuthSentry.
    Configures database, rate limiting, blueprints, and global error handlers.
    """
    if config_name is None:
        config_name = os.environ.get("FLASK_CONFIG", "development")

    app = Flask(__name__)
    app.config.from_object(config_by_name.get(config_name, config_by_name["default"]))

    # Initialize extensions with application context
    db.init_app(app)
    limiter.init_app(app)

    # Register API Blueprints
    from app.routes.auth_routes import auth_bp
    from app.routes.security_routes import security_bp

    app.register_blueprint(auth_bp, url_prefix="/api/auth")
    app.register_blueprint(security_bp, url_prefix="/api/security")

    @app.route("/")
    def index():
        from flask import render_template
        return render_template("index.html")

    # Global Error Handlers (Ensure clean JSON responses)
    @app.errorhandler(400)
    def bad_request(error):
        return jsonify({
            "error": "Bad Request",
            "message": getattr(error, "description", "The request could not be understood or was missing required parameters."),
            "status_code": 400
        }), 400

    @app.errorhandler(401)
    def unauthorized(error):
        return jsonify({
            "error": "Unauthorized",
            "message": getattr(error, "description", "Authentication required to access this resource."),
            "status_code": 401
        }), 401

    @app.errorhandler(403)
    def forbidden(error):
        return jsonify({
            "error": "Forbidden",
            "message": getattr(error, "description", "You do not have permission to access this resource."),
            "status_code": 403
        }), 403

    @app.errorhandler(404)
    def not_found(error):
        return jsonify({
            "error": "Not Found",
            "message": getattr(error, "description", "The requested resource was not found."),
            "status_code": 404
        }), 404

    @app.errorhandler(429)
    def ratelimit_exceeded(error):
        return jsonify({
            "error": "Too Many Requests",
            "message": "Rate limit exceeded. Please throttle requests and try again later.",
            "status_code": 429
        }), 429

    @app.errorhandler(500)
    def internal_server_error(error):
        return jsonify({
            "error": "Internal Server Error",
            "message": "An unexpected error occurred on the server.",
            "status_code": 500
        }), 500

    # Initialize database tables automatically if not already present
    with app.app_context():
        # Import models so SQLAlchemy metadata registers all tables
        from app.models.user import User
        from app.models.auth_event import AuthenticationEvent
        from app.models.security_alert import SecurityAlert
        db.create_all()

    return app
