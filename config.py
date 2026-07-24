import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# Reject known-weak placeholders (session forgery if used as signing key).
WEAK_SECRET_KEYS = frozenset({
    '',
    'secret!',
    'dev-only-change-me-in-production',
    'change-me-to-a-long-random-string',
})


def require_secret_key(key):
    """Fail closed: app must not start with a missing/weak SECRET_KEY."""
    value = (key or '').strip()
    if value in WEAK_SECRET_KEYS or len(value) < 16:
        raise RuntimeError(
            'SECRET_KEY must be set via environment to a strong value '
            '(at least 16 characters, not a documented placeholder).'
        )
    return value


class Config:
    # No hardcoded fallback — missing env stays None until create_app validates.
    SECRET_KEY = os.environ.get('SECRET_KEY')
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        'DATABASE_URL', f"sqlite:///{BASE_DIR / 'market.db'}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Session
    PERMANENT_SESSION_LIFETIME = 3600  # 1 hour
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    SESSION_COOKIE_SECURE = os.environ.get('SESSION_COOKIE_SECURE', '0') == '1'

    # Uploads
    UPLOAD_FOLDER = BASE_DIR / 'uploads'
    MAX_CONTENT_LENGTH = 5 * 1024 * 1024  # 5 MB
    ALLOWED_IMAGE_EXTENSIONS = {'jpg', 'jpeg', 'png', 'webp'}
    ALLOWED_IMAGE_MIMES = {'image/jpeg', 'image/png', 'image/webp'}

    # Auth / moderation
    LOGIN_MAX_FAILURES = 5
    LOGIN_LOCKOUT_SECONDS = 15 * 60
    REPORT_THRESHOLD = 5

    # Chat
    CHAT_MAX_LENGTH = 500
    CHAT_RATE_LIMIT = 3  # messages per second window
    CHAT_RATE_WINDOW = 1.0

    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600
