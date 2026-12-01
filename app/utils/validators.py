import re
from typing import Tuple, Optional


def validate_registration_input(username: str, email: str, password: str) -> Tuple[bool, Optional[str]]:
    """
    Validates user registration fields for format, length, and password strength.
    Returns (is_valid, error_message).
    """
    if not username or not isinstance(username, str):
        return False, "Username is required."

    username_trimmed = username.strip()
    if len(username_trimmed) < 3 or len(username_trimmed) > 30:
        return False, "Username must be between 3 and 30 characters in length."

    if not re.match(r"^[a-zA-Z0-9_.-]+$", username_trimmed):
        return False, "Username may only contain letters, numbers, underscores, dots, and hyphens."

    if not email or not isinstance(email, str):
        return False, "Email address is required."

    email_pattern = r"^[\w\.-]+@[\w\.-]+\.\w+$"
    if not re.match(email_pattern, email.strip()):
        return False, "Invalid email address format."

    if not password or not isinstance(password, str):
        return False, "Password is required."

    if len(password) < 8:
        return False, "Password must be at least 8 characters long."

    if not re.search(r"\d", password):
        return False, "Password must contain at least one numerical digit."

    if not (re.search(r"[A-Z]", password) and re.search(r"[a-z]", password)):
        return False, "Password must contain both uppercase and lowercase letters."

    return True, None


def validate_login_input(username: str, password: str) -> Tuple[bool, Optional[str]]:
    """
    Validates login input presence.
    Returns (is_valid, error_message).
    """
    if not username or not isinstance(username, str) or not username.strip():
        return False, "Username is required."

    if not password or not isinstance(password, str):
        return False, "Password is required."

    return True, None
