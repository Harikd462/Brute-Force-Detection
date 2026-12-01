import sys
import os

# Ensure the root directory is on the Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest
from app import create_app, db
from app.models.user import User


@pytest.fixture
def app():
    """Create and configure a clean testing app instance."""
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    """A test client for the app."""
    return app.test_client()


@pytest.fixture
def test_user(app):
    """Seed a regular test user (Role: USER)."""
    with app.app_context():
        user = User(
            username="testuser",
            email="testuser@example.com",
            role="USER",
            account_status="ACTIVE"
        )
        user.set_password("Password123!")
        db.session.add(user)
        db.session.commit()
        # Reload user from DB
        return User.query.filter_by(username="testuser").first()


@pytest.fixture
def admin_user(app):
    """Seed an administrator user (Role: ADMIN)."""
    with app.app_context():
        admin = User(
            username="adminuser",
            email="adminuser@example.com",
            role="ADMIN",
            account_status="ACTIVE"
        )
        admin.set_password("AdminSecurePass123!")
        db.session.add(admin)
        db.session.commit()
        return User.query.filter_by(username="adminuser").first()
