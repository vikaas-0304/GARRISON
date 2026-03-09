import hashlib
import secrets
from datetime import datetime, timedelta

# -------------------------
# SESSION SETTINGS
# -------------------------
SESSION_SECRET = "vkz-secret-key"
SESSION_EXPIRY_SECONDS = 3600


# -------------------------
# PASSWORD HASHING
# -------------------------
def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    hash_obj = hashlib.sha256((salt + password).encode())
    return f"{salt}${hash_obj.hexdigest()}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    try:
        salt, hashed = stored_hash.split("$")
        hash_obj = hashlib.sha256((salt + plain_password).encode())
        return hash_obj.hexdigest() == hashed
    except Exception:
        return False


# -------------------------
# SESSION TOKEN
# -------------------------
def create_session_token(username: str):

    expiry = datetime.utcnow() + timedelta(seconds=SESSION_EXPIRY_SECONDS)

    raw_token = f"{username}|{expiry.timestamp()}|{SESSION_SECRET}"

    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()

    return f"{username}|{expiry.timestamp()}|{token_hash}"


def verify_session_token(token: str):

    if not token:
        return None

    try:
        username, expiry_ts, token_hash = token.split("|")

        if float(expiry_ts) < datetime.utcnow().timestamp():
            return None

        raw_token = f"{username}|{expiry_ts}|{SESSION_SECRET}"

        expected_hash = hashlib.sha256(raw_token.encode()).hexdigest()

        if expected_hash == token_hash:
            return username

    except Exception:
        return None

    return None