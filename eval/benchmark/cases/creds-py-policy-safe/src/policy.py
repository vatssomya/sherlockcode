MIN_PASSWORD_LENGTH = 12
PASSWORD_REQUIRES_DIGIT = True


def password_ok(password):
    return len(password) >= MIN_PASSWORD_LENGTH and any(c.isdigit() for c in password)
