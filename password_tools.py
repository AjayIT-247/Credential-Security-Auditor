import secrets
import string
from zxcvbn import zxcvbn

COMMON_PASSWORDS = {
    "password", "password123", "123456", "12345678",
    "qwerty", "admin", "welcome123", "letmein"
}


def analyze_password(password):
    """Return a user-friendly password assessment; never save the password here."""
    if not password:
        return {
            "score": 0,
            "label": "Very weak",
            "feedback": ["Password is empty."]
        }

    result = zxcvbn(password)
    feedback = []

    if password.lower() in COMMON_PASSWORDS:
        feedback.append("This is on the application's small common-password list.")
    if len(password) < 12:
        feedback.append("Consider using a longer passphrase (12+ characters).")
    if result["feedback"]["warning"]:
        feedback.append(result["feedback"]["warning"])
    feedback.extend(result["feedback"]["suggestions"])

    labels = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]
    score = result["score"]
    return {
        "score": score,
        "label": labels[score],
        "feedback": feedback or ["No obvious issue found by this estimator."]
    }


def generate_password(length=20):
    """Generate a password using Python's cryptographically secure random source."""
    if length < 16 or length > 64:
        raise ValueError("Password length must be between 16 and 64.")
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in password)
                and any(c.isupper() for c in password)
                and any(c.isdigit() for c in password)
                and any(c in "!@#$%^&*()-_=+" for c in password)):
            return password
