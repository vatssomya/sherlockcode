import secrets
from werkzeug.security import generate_password_hash


def make_reset_token():
    return secrets.token_urlsafe(32)


def hash_password(password):
    return generate_password_hash(password)
