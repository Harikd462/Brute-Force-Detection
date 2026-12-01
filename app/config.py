import os
from datetime import timedelta
from dotenv import load_dotenv

# Load environment variables from .env file if present
load_dotenv()


class Config:
    """Base configuration for AuthSentry application."""

    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-key-change-in-production-authsentry-2026")
    
    # Database Configuration: Default to local SQLite file if PostgreSQL DATABASE_URL is not set
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        f"sqlite:///{os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'authsentry.db'))}"
    )
    # Fix for Heroku/Render postgres:// prefix if used
    if SQLALCHEMY_DATABASE_URI.startswith("postgres://"):
        SQLALCHEMY_DATABASE_URI = SQLALCHEMY_DATABASE_URI.replace("postgres://", "postgresql://", 1)

    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Session & Cookie Security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("FLASK_ENV") == "production"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)

    # Rate Limiting: Default to in-memory, or use Redis if REDIS_URL provided
    REDIS_URL = os.environ.get("REDIS_URL", None)
    RATELIMIT_STORAGE_URI = REDIS_URL if REDIS_URL else "memory://"
    RATELIMIT_DEFAULT = "100 per minute"
    RATELIMIT_HEADERS_ENABLED = True

    # -------------------------------------------------------------
    # Threat Detection Engine Thresholds (Configurable)
    # -------------------------------------------------------------
    # Brute-force: Repeated failed logins against a single target account
    BRUTE_FORCE_THRESHOLD = int(os.environ.get("BRUTE_FORCE_THRESHOLD", 5))
    BRUTE_FORCE_WINDOW_MINUTES = int(os.environ.get("BRUTE_FORCE_WINDOW_MINUTES", 5))

    # Password Spraying: Single IP attempting multiple distinct accounts
    SPRAYING_THRESHOLD_ATTEMPTS = int(os.environ.get("SPRAYING_THRESHOLD_ATTEMPTS", 10))
    SPRAYING_THRESHOLD_ACCOUNTS = int(os.environ.get("SPRAYING_THRESHOLD_ACCOUNTS", 5))
    SPRAYING_WINDOW_MINUTES = int(os.environ.get("SPRAYING_WINDOW_MINUTES", 5))

    # Suspicious Successful Login: Success immediately following a sequence of failures
    SUSPICIOUS_LOGIN_PRIOR_FAILURES = int(os.environ.get("SUSPICIOUS_LOGIN_PRIOR_FAILURES", 3))
    SUSPICIOUS_LOGIN_WINDOW_MINUTES = int(os.environ.get("SUSPICIOUS_LOGIN_WINDOW_MINUTES", 15))


class DevelopmentConfig(Config):
    """Development configuration."""
    DEBUG = True


class TestingConfig(Config):
    """Testing configuration using an in-memory SQLite database."""
    TESTING = True
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    RATELIMIT_ENABLED = False  # Avoid unintended rate-limiting blocks during unit tests
    WTF_CSRF_ENABLED = False


class ProductionConfig(Config):
    """Production configuration."""
    DEBUG = False
    SESSION_COOKIE_SECURE = True


config_by_name = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
    "default": DevelopmentConfig,
}
