import logging
from functools import wraps

from flask import session, redirect, url_for, flash, abort, g
from werkzeug.security import generate_password_hash, check_password_hash

from extensions import db
from models import User, utcnow

logger = logging.getLogger('audit')


def hash_password(password: str) -> str:
    return generate_password_hash(password, method='scrypt')


def verify_password(password_hash: str, password: str) -> bool:
    return check_password_hash(password_hash, password)


def login_user(user: User):
    session.clear()
    session.permanent = True
    session['user_id'] = user.user_id
    session['role'] = user.role
    session['token_version'] = user.token_version or 0


def logout_user():
    session.clear()


def bump_token_version(user: User):
    """Invalidate all existing sessions for this user (e.g. after password change)."""
    user.token_version = (user.token_version or 0) + 1
    db.session.commit()


def load_current_user():
    user_id = session.get('user_id')
    if not user_id:
        g.current_user = None
        return None
    user = db.session.get(User, user_id)
    if user is None:
        session.clear()
        g.current_user = None
        return None
    # E16: drop stale sessions after password change / forced logout.
    if session.get('token_version', 0) != (user.token_version or 0):
        session.clear()
        g.current_user = None
        return None
    g.current_user = user
    return user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = load_current_user()
        if user is None:
            flash('로그인이 필요합니다.')
            return redirect(url_for('login'))
        return view(*args, **kwargs)

    return wrapped


def active_account_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = load_current_user()
        if user is None:
            flash('로그인이 필요합니다.')
            return redirect(url_for('login'))
        if user.account_status == 'SUSPENDED':
            flash('정지된 계정입니다. 해당 기능을 사용할 수 없습니다.')
            return redirect(url_for('index'))
        if user.account_status == 'DORMANT':
            flash('휴면 계정입니다. 관리자 검토 후 이용 가능합니다.')
            return redirect(url_for('index'))
        if not user.is_active_account():
            flash('계정 상태가 유효하지 않습니다.')
            return redirect(url_for('index'))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = load_current_user()
        if user is None:
            flash('로그인이 필요합니다.')
            return redirect(url_for('login'))
        if not user.is_admin():
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def is_locked_out(user: User) -> bool:
    if user.lockout_until is None:
        return False
    now = utcnow()
    lockout = user.lockout_until
    if lockout.tzinfo is None:
        from datetime import timezone
        lockout = lockout.replace(tzinfo=timezone.utc)
    return lockout > now


def register_failed_login(user: User, max_failures: int, lockout_seconds: int):
    user.failed_login_count = (user.failed_login_count or 0) + 1
    if user.failed_login_count >= max_failures:
        from datetime import timedelta
        user.lockout_until = utcnow() + timedelta(seconds=lockout_seconds)
        user.failed_login_count = 0
    db.session.commit()


def clear_failed_login(user: User):
    user.failed_login_count = 0
    user.lockout_until = None
    db.session.commit()
