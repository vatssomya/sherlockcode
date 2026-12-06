import hashlib


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def check(stored, password):
    return stored == hash_password(password)
