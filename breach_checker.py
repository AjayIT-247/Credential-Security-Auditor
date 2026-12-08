import hashlib
import requests


def check_password_breach(password):
    """
    Check the Pwned Passwords range API using k-anonymity.
    Only the first five SHA-1 hash characters are sent to the service.
    The complete password and complete hash stay on this computer.
    """
    if not password:
        raise ValueError("Password cannot be empty.")

    password_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix = password_hash[:5]
    suffix = password_hash[5:]

    response = requests.get(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"Add-Padding": "true", "User-Agent": "Credential-Security-Auditor"},
        timeout=10
    )
    response.raise_for_status()

    for line in response.text.splitlines():
        returned_suffix, count = line.split(":")
        if returned_suffix == suffix:
            return int(count)
    return 0
