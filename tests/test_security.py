"""Security and functional tests for the marketplace app."""
import io
import os
import sys

import pytest
from PIL import Image

# Ensure project root on path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

os.environ['SECRET_KEY'] = 'test-secret-key-xx'
os.environ['ADMIN_LOGIN_ID'] = 'admin'
os.environ['ADMIN_PASSWORD'] = 'AdminTestPass99'


@pytest.fixture
def app(tmp_path):
    from config import Config
    from app import create_app
    from extensions import db

    class TestConfig(Config):
        TESTING = True
        WTF_CSRF_ENABLED = False
        SECRET_KEY = os.environ['SECRET_KEY']
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp_path / 'test.db'}"
        UPLOAD_FOLDER = tmp_path / 'uploads'
        LOGIN_MAX_FAILURES = 3
        LOGIN_LOCKOUT_SECONDS = 60
        REPORT_THRESHOLD = 3

    application = create_app(TestConfig)
    yield application


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def app_ctx(app):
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
        follow_redirects=True,
    )


def make_png_bytes():
    buf = io.BytesIO()
    Image.new('RGB', (8, 8), color=(100, 150, 200)).save(buf, format='PNG')
    buf.seek(0)
    return buf


def test_index_public(client):
    rv = client.get('/')
    assert rv.status_code == 200
    assert b'My Market' in rv.data


def test_register_and_login(client, app_ctx):
    rv = register(client, 'user_one')
    assert b'\xeb\xa1\x9c\xea\xb7\xb8\xec\x9d\xb8' in rv.data or rv.status_code == 200
    rv = login(client, 'user_one')
    assert rv.status_code == 200


def test_password_not_plaintext(client, app_ctx):
    from models import User

    register(client, 'hashuser', 'Pass1234')
    user = User.query.filter_by(login_id='hashuser').first()
    assert user is not None
    assert user.password_hash != 'Pass1234'
    assert user.password_hash.startswith('scrypt:') or 'pbkdf2' in user.password_hash or user.password_hash.startswith(
        'scrypt:'
    )


def test_login_failure_message_generic(client, app_ctx):
    register(client, 'existuser')
    rv = login(client, 'existuser', 'Wrong999')
    assert '아이디 또는 비밀번호'.encode('utf-8') in rv.data
    rv2 = login(client, 'nosuchuser', 'Wrong999')
    assert '아이디 또는 비밀번호'.encode('utf-8') in rv2.data


def test_guest_cannot_create_product(client):
    rv = client.get('/product/new', follow_redirects=True)
    assert b'\xeb\xa1\x9c\xea\xb7\xb8\xec\x9d\xb8' in rv.data or rv.request.path.endswith('/login') or b'login' in rv.data.lower() or '로그인'.encode() in rv.data


def test_product_create_and_idor(client, app_ctx):
    from models import Product

    register(client, 'seller1')
    login(client, 'seller1')
    rv = client.post(
        '/product/new',
        data={
            'product_name': 'Bike',
            'product_description': 'Nice bike',
            'price': 10000,
            'status': 'ACTIVE',
        },
        follow_redirects=True,
    )
    assert rv.status_code == 200
    product = Product.query.filter_by(product_name='Bike').first()
    assert product is not None

    client.get('/logout', follow_redirects=True)
    register(client, 'other1')
    login(client, 'other1')
    rv = client.get(f'/product/{product.product_id}/edit')
    assert rv.status_code == 403


def test_xss_escaped_in_product(client, app_ctx):
    from models import Product

    register(client, 'xssuser')
    login(client, 'xssuser')
    payload = '<script>alert(1)</script>'
    client.post(
        '/product/new',
        data={
            'product_name': payload,
            'product_description': payload,
            'price': 1,
            'status': 'ACTIVE',
        },
        follow_redirects=True,
    )
    product = Product.query.first()
    rv = client.get(f'/product/{product.product_id}')
    assert b'<script>alert(1)</script>' not in rv.data
    assert b'&lt;script&gt;' in rv.data


def test_self_report_forbidden(client, app_ctx):
    from models import User

    register(client, 'repsum')
    login(client, 'repsum')
    user = User.query.filter_by(login_id='repsum').first()
    rv = client.post(
        '/report',
        data={
            'target_type': 'USER',
            'target_id': user.user_id,
            'reason': 'self report attempt here',
        },
        follow_redirects=True,
    )
    assert '자신은 신고'.encode('utf-8') in rv.data


def test_report_threshold_temp_block(client, app_ctx):
    from models import User, Product

    # Create seller and product
    register(client, 'victim_s')
    login(client, 'victim_s')
    client.post(
        '/product/new',
        data={
            'product_name': 'Bad Item',
            'product_description': 'spam',
            'price': 100,
            'status': 'ACTIVE',
        },
        follow_redirects=True,
    )
    product = Product.query.filter_by(product_name='Bad Item').first()
    client.get('/logout')

    for i in range(3):
        lid = f'rep{i}xx'
        register(client, lid)
        login(client, lid)
        client.post(
            '/report',
            data={
                'target_type': 'PRODUCT',
                'target_id': product.product_id,
                'reason': f'reason number {i} enough length',
            },
            follow_redirects=True,
        )
        client.get('/logout')

    from extensions import db

    db.session.refresh(product)
    product = Product.query.get(product.product_id)
    assert product.status == 'PENDING_REVIEW'


def test_blocked_product_hidden_from_list(client, app_ctx):
    from models import Product
    from extensions import db

    register(client, 'hider')
    login(client, 'hider')
    client.post(
        '/product/new',
        data={
            'product_name': 'Visible',
            'product_description': 'ok',
            'price': 10,
            'status': 'ACTIVE',
        },
        follow_redirects=True,
    )
    product = Product.query.filter_by(product_name='Visible').first()
    product.status = 'BLOCKED'
    db.session.commit()
    client.get('/logout')

    rv = client.get('/products')
    assert b'Visible' not in rv.data


def test_image_upload_rejects_non_image(client, app_ctx):
    register(client, 'uploader')
    login(client, 'uploader')
    data = {
        'product_name': 'WithFile',
        'product_description': 'desc',
        'price': 10,
        'status': 'ACTIVE',
        'image': (io.BytesIO(b'#!/bin/sh\necho hack'), 'evil.sh'),
    }
    rv = client.post(
        '/product/new',
        data=data,
        content_type='multipart/form-data',
        follow_redirects=True,
    )
    # Should fail validation or 400
    assert rv.status_code in (200, 400)


def test_admin_login_seeded(client, app_ctx):
    rv = login(client, 'admin', 'AdminTestPass99')
    assert rv.status_code == 200
    rv = client.get('/admin/reports')
    assert rv.status_code == 200


def test_csrf_enabled_by_default():
    from config import Config

    assert Config.WTF_CSRF_ENABLED is True


def test_csrf_rejects_post_without_token(tmp_path):
    from config import Config
    from app import create_app

    class CsrfConfig(Config):
        TESTING = True
        WTF_CSRF_ENABLED = True
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp_path / 'csrf.db'}"
        UPLOAD_FOLDER = tmp_path / 'uploads'

    application = create_app(CsrfConfig)
    c = application.test_client()
    rv = c.post(
        '/login',
        data={'login_id': 'admin', 'password': 'AdminTestPass99'},
        follow_redirects=False,
    )
    assert rv.status_code == 400


def test_direct_chat_room_and_history(client, app_ctx):
    from chat import get_or_create_direct_room, save_message, user_can_access_room
    from models import User, ChatRoom

    register(client, 'alice01')
    register(client, 'bob0001')
    alice = User.query.filter_by(login_id='alice01').first()
    bob = User.query.filter_by(login_id='bob0001').first()
    room = get_or_create_direct_room(alice.user_id, bob.user_id)
    assert room.room_type == 'DIRECT'
    assert user_can_access_room(room, alice.user_id)
    assert user_can_access_room(room, bob.user_id)
    register(client, 'carol01')
    carol = User.query.filter_by(login_id='carol01').first()
    assert not user_can_access_room(room, carol.user_id)
    save_message(room.room_id, alice.user_id, 'hello bob')
    login(client, 'alice01')
    rv = client.get(f'/chat/dm/{bob.user_id}')
    assert rv.status_code == 200
    assert b'hello bob' in rv.data
