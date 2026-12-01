import os
import sys


def init_admin():
    """Initializes a default administrator account in the persistent database."""
    from app import create_app, db
    from app.models.user import User

    app = create_app(os.environ.get("FLASK_CONFIG", "development"))
    with app.app_context():
        admin_user = os.environ.get("DEFAULT_ADMIN_USER", "admin")
        admin_email = os.environ.get("DEFAULT_ADMIN_EMAIL", "admin@authsentry.local")
        admin_pass = os.environ.get("DEFAULT_ADMIN_PASSWORD", "AdminPass123!")

        existing = User.query.filter((User.username == admin_user) | (User.email == admin_email)).first()
        if existing:
            print(f"[*] Admin account '{admin_user}' already exists.")
            return

        admin = User(
            username=admin_user,
            email=admin_email,
            role="ADMIN",
            account_status="ACTIVE"
        )
        admin.set_password(admin_pass)
        db.session.add(admin)
        db.session.commit()
        print(f"[+] Administrator user '{admin_user}' successfully initialized.")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "init-admin":
        init_admin()
        sys.exit(0)

    from app import create_app
    app = create_app(os.environ.get("FLASK_CONFIG", "development"))

    port = int(os.environ.get("PORT", 5000))
    host = os.environ.get("HOST", "127.0.0.1")
    debug = os.environ.get("FLASK_DEBUG", "True").lower() in ["true", "1"]

    print("=" * 60)
    print(" AuthSentry — Account Takeover Detection & Response Platform")
    print(f" Server running at http://{host}:{port}")
    print(f" Environment: {os.environ.get('FLASK_CONFIG', 'development')}")
    print("=" * 60)

    app.run(host=host, port=port, debug=debug)
