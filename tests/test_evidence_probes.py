"""Evidence-backed security regression probes.

Each test asserts a security property and failure messages include concrete artifacts.
Run: python -m pytest tests/test_evidence_probes.py -v
"""
import io
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

os.environ.setdefault('SECRET_KEY', 'evidence-test-secret')
os.environ.setdefault('ADMIN_LOGIN_ID', 'admin')
os.environ.setdefault('ADMIN_PASSWORD', 'AdminTestPass99')


@pytest.fixture
def app(tmp_path):
    from config import Config
    from app import create_app

    class TestConfig(Config):
        TESTING = True
        WTF_CSRF_ENABLED = False
        SECRET_KEY = os.environ['SECRET_KEY']
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp_path / 'ev.db'}"
        UPLOAD_FOLDER = tmp_path / 'uploads'
        REPORT_THRESHOLD = 5
        LOGIN_MAX_FAILURES = 5

    return create_app(TestConfig)


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def ctx(app):
    with app.app_context():
        yield app


def register(client, login_id, password='Pass1234', account_name=None):
    return client.post(
        '/register',
        data={
            'login_id': login_id,
            'account_name': account_name or login_id,
            'password': password,
            'password_confirm': password,
            'introduction': '',
        },
        follow_redirects=True,
    )


def login(client, login_id, password='Pass1234'):
    return client.post(
        '/login',
        data={'login_id': login_id, 'password': password},
        follow_redirects=False,
    )


# --- Confirmed controls (should PASS) ---

def test_E1_password_hashed(client, ctx):
    from models import User
    register(client, 'hashusr1')
    user = User.query.filter_by(login_id='hashusr1').first()
    assert user is not None
    assert user.password_hash != 'Pass1234'
    assert 'scrypt:' in user.password_hash


def test_E2_csrf_rejects_without_token(tmp_path):
    from config import Config
    from app import create_app

    class CsrfConfig(Config):
        TESTING = True
        WTF_CSRF_ENABLED = True
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp_path / 'csrf.db'}"
        UPLOAD_FOLDER = tmp_path / 'u'

    app = create_app(CsrfConfig)
    rv = app.test_client().post('/login', data={'login_id': 'admin', 'password': 'AdminTestPass99'})
    assert rv.status_code == 400, f'expected 400 got {rv.status_code}'


def test_E3_idor_edit_forbidden(client, ctx):
    from models import Product
    register(client, 'owner001')
    login(client, 'owner001')
    client.post('/product/new', data={
        'product_name': 'Owned', 'product_description': 'd', 'price': 10, 'status': 'ACTIVE',
    })
    product = Product.query.filter_by(product_name='Owned').first()
    assert product is not None
    client.get('/logout')
    register(client, 'intruder')
    login(client, 'intruder')
    rv = client.get(f'/product/{product.product_id}/edit')
    assert rv.status_code == 403


def test_E4_xss_escaped(client, ctx):
    from models import Product
    register(client, 'xssown1')
    login(client, 'xssown1')
    client.post('/product/new', data={
        'product_name': '<script>alert(1)</script>',
        'product_description': '<img onerror=alert(1) src=x>',
        'price': 1, 'status': 'ACTIVE',
    })
    product = Product.query.filter(Product.product_name.contains('script')).first()
    rv = client.get(f'/product/{product.product_id}')
    assert b'<script>alert(1)</script>' not in rv.data
    assert b'&lt;script&gt;' in rv.data


def test_E6_self_report_blocked(client, ctx):
    from models import User
    register(client, 'selfrep1')
    login(client, 'selfrep1')
    user = User.query.filter_by(login_id='selfrep1').first()
    rv = client.post('/report', data={
        'target_type': 'USER', 'target_id': user.user_id,
        'reason': 'self report attempt long enough',
    }, follow_redirects=True)
    assert '자신은 신고'.encode('utf-8') in rv.data


def test_E7_threshold_five_reporters(client, ctx):
    from models import Product
    from moderation import count_distinct_reporters
    register(client, 'victims1')
    login(client, 'victims1')
    client.post('/product/new', data={
        'product_name': 'Thresh', 'product_description': 'd', 'price': 1, 'status': 'ACTIVE',
    })
    product = Product.query.filter_by(product_name='Thresh').first()
    client.get('/logout')
    for i in range(5):
        lid = f'thr{i}aaa'
        register(client, lid)
        login(client, lid)
        client.post('/report', data={
            'target_type': 'PRODUCT', 'target_id': product.product_id,
            'reason': f'report reason number {i} xx',
        })
        client.get('/logout')
    from extensions import db
    db.session.refresh(product)
    product = Product.query.filter_by(product_name='Thresh').first()
    assert product.status == 'PENDING_REVIEW'
    assert count_distinct_reporters('PRODUCT', product.product_id) >= 5


def test_E8_blocked_hidden(client, ctx):
    from models import Product
    from extensions import db
    register(client, 'hideusr1')
    login(client, 'hideusr1')
    client.post('/product/new', data={
        'product_name': 'HiddenX', 'product_description': 'd', 'price': 1, 'status': 'ACTIVE',
    })
    product = Product.query.filter_by(product_name='HiddenX').first()
    product.status = 'BLOCKED'
    db.session.commit()
    client.get('/logout')
    rv = client.get('/products')
    assert b'HiddenX' not in rv.data


def test_E9_dm_third_party_denied(client, ctx):
    from models import User
    from chat import get_or_create_direct_room, user_can_access_room
    register(client, 'aliceaa')
    register(client, 'bobbbbb')
    register(client, 'carolcc')
    a = User.query.filter_by(login_id='aliceaa').first()
    b = User.query.filter_by(login_id='bobbbbb').first()
    c = User.query.filter_by(login_id='carolcc').first()
    room = get_or_create_direct_room(a.user_id, b.user_id)
    assert user_can_access_room(room, a.user_id)
    assert not user_can_access_room(room, c.user_id)


def test_E11_security_headers(client, ctx):
    rv = client.get('/')
    assert rv.headers.get('X-Frame-Options') == 'DENY'
    assert rv.headers.get('X-Content-Type-Options') == 'nosniff'
    assert 'Content-Security-Policy' in rv.headers


def test_E12_guest_redirect_new_product(client, ctx):
    rv = client.get('/product/new', follow_redirects=False)
    assert rv.status_code == 302
    assert '/login' in (rv.headers.get('Location') or '')


def test_E17_non_image_not_stored(client, ctx):
    from models import Product
    register(client, 'upldr01')
    login(client, 'upldr01')
    client.post(
        '/product/new',
        data={
            'product_name': 'NoImg',
            'product_description': 'd',
            'price': 1,
            'status': 'ACTIVE',
            'image': (io.BytesIO(b'#!/bin/sh\necho x'), 'evil.sh'),
        },
        content_type='multipart/form-data',
        follow_redirects=True,
    )
    product = Product.query.filter_by(product_name='NoImg').first()
    # Either product not created, or created without images
    assert product is None or len(product.images) == 0


def test_E20_session_cookie_httponly(ctx):
    from flask import current_app
    assert current_app.config['SESSION_COOKIE_HTTPONLY'] is True
    assert current_app.config['SESSION_COOKIE_SAMESITE'] == 'Lax'


# --- Previously failing findings; now expected PASS after patches ---

def test_E5_pending_review_not_restorable(client, ctx):
    from models import Product
    from extensions import db
    register(client, 'sellpr1')
    login(client, 'sellpr1')
    client.post('/product/new', data={
        'product_name': 'Pend', 'product_description': 'd', 'price': 1, 'status': 'ACTIVE',
    })
    product = Product.query.filter_by(product_name='Pend').first()
    product.status = 'PENDING_REVIEW'
    db.session.commit()
    client.post(f'/product/{product.product_id}/edit', data={
        'product_name': 'Pend', 'product_description': 'd', 'price': 1, 'status': 'ACTIVE',
    })
    db.session.refresh(product)
    product = Product.query.filter_by(product_name='Pend').first()
    assert product.status == 'PENDING_REVIEW', f'bypassed to {product.status}'


def test_E10_no_weak_default_secret(monkeypatch, tmp_path):
    monkeypatch.delenv('SECRET_KEY', raising=False)
    import importlib
    import config
    importlib.reload(config)
    key = config.Config.SECRET_KEY
    assert key not in (
        'dev-only-change-me-in-production',
        'secret!',
        'change-me-to-a-long-random-string',
    )
    assert not key  # fail-closed: no fallback value
    from config import Config, require_secret_key
    from app import create_app
    import pytest as _pytest

    class Broken(Config):
        TESTING = True
        SECRET_KEY = None
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp_path / 'nokey.db'}"
        UPLOAD_FOLDER = tmp_path / 'u'

    with _pytest.raises(RuntimeError):
        create_app(Broken)


def test_E13_no_default_admin_password(client, ctx):
    """Weak Admin1234 must not authenticate (admin seeded with strong env password)."""
    rv = login(client, 'admin', 'Admin1234')
    assert rv.status_code != 302, 'default admin password still accepted'


def test_E14_uniform_login_errors(client, ctx):
    from models import User
    from extensions import db
    register(client, 'enumusr1')
    user = User.query.filter_by(login_id='enumusr1').first()
    user.account_status = 'SUSPENDED'
    db.session.commit()
    bad = client.post('/login', data={'login_id': 'nosuchzz', 'password': 'Pass1234'}, follow_redirects=True)
    sus = client.post('/login', data={'login_id': 'enumusr1', 'password': 'Pass1234'}, follow_redirects=True)
    assert '정지된 계정'.encode('utf-8') not in sus.data
    assert '아이디 또는 비밀번호'.encode('utf-8') in sus.data
    assert '아이디 또는 비밀번호'.encode('utf-8') in bad.data


def test_E15_cannot_reaccept_rejected(client, ctx):
    from models import User, Product, Report
    from moderation import process_report
    from extensions import db
    from auth import hash_password
    seller = User(login_id='sx15aaa', account_name='sx', password_hash=hash_password('Pass1234'))
    rep = User(login_id='rx15aaa', account_name='rx', password_hash=hash_password('Pass1234'))
    admin = User.query.filter_by(login_id='admin').first()
    db.session.add_all([seller, rep])
    db.session.flush()
    product = Product(seller_id=seller.user_id, product_name='R15', product_description='d', price=1)
    db.session.add(product)
    db.session.flush()
    report = Report(
        reporter_id=rep.user_id, target_type='PRODUCT', target_id=product.product_id,
        reason='enough reason text', status='REJECTED',
    )
    db.session.add(report)
    db.session.commit()
    process_report(report, admin, accept=True)
    db.session.refresh(report)
    assert report.status == 'REJECTED', f're-accepted as {report.status}'


def test_E16_password_change_kills_other_sessions(client, app, ctx):
    register(client, 'sessxx1')
    c1 = app.test_client()
    c2 = app.test_client()
    c1.post('/login', data={'login_id': 'sessxx1', 'password': 'Pass1234'})
    c2.post('/login', data={'login_id': 'sessxx1', 'password': 'Pass1234'})
    c1.post('/mypage', data={
        'form_action': 'password',
        'current_password': 'Pass1234',
        'new_password': 'Newpass12',
        'new_password_confirm': 'Newpass12',
    })
    rv = c2.get('/mypage', follow_redirects=False)
    assert rv.status_code == 302 or b'sessxx1' not in rv.data


def test_E18_cache_control_private(client, ctx):
    rv = client.get('/')
    cc = rv.headers.get('Cache-Control') or ''
    assert 'private' in cc or 'no-store' in cc, f'Cache-Control={cc!r}'


def test_E19_csp_no_unsafe_inline(client, ctx):
    rv = client.get('/')
    csp = rv.headers.get('Content-Security-Policy') or ''
    assert "'unsafe-inline'" not in csp, csp
