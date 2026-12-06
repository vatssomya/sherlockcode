from models import create_user


def seed():
    create_user(email="admin@example.com", password="password", role="admin")
