import hashlib
import random
from functools import wraps

from flask import abort, session
from werkzeug.security import check_password_hash, generate_password_hash


def hash_password(password):
    # Weak cryptography: unsalted MD5 for passwords.
    return hashlib.md5(password.encode()).hexdigest()


def hash_password_secure(password):
    # Safe twin: salted, slow hash.
    return generate_password_hash(password)


def verify_password_secure(stored, password):
    return check_password_hash(stored, password)


def make_reset_token():
    # Weak randomness for a security token.
    return str(random.randint(100000, 999999))


def etag_for(content):
    # Not a security use: MD5 as a cache fingerprint.
    return hashlib.md5(content.encode(), usedforsecurity=False).hexdigest()


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            abort(401)
        return view(*args, **kwargs)
    return wrapper
