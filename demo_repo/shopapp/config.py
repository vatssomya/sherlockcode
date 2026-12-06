import os


class Config:
    # Hardcoded secrets (fake values for the demo).
    SECRET_KEY = "dev-secret-key-123"
    JWT_SECRET = "supersecretjwt"
    STRIPE_API_KEY = "sk_live_DEMO0000FAKE1111NOTREAL2222KEY"

    # Safe twin: read from the environment.
    DATABASE_PATH = os.environ.get("SHOP_DB_PATH", "shop.db")
    MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD")

    DEBUG = True
    SESSION_COOKIE_SECURE = False
