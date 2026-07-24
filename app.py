import logging
import os
from pathlib import Path

from dotenv import load_dotenv
from flask import (
    Flask,
    render_template,
    redirect,
    url_for,
    flash,
    request,
    session,
    abort,
    send_file,
    g,
)
from flask_socketio import join_room, emit, disconnect
from sqlalchemy.exc import IntegrityError
from werkzeug.exceptions import HTTPException

from config import Config, require_secret_key
from extensions import db, csrf, socketio
from models import User, Product, ProductImage, Report, ChatRoom
from auth import (
    hash_password,
    verify_password,
    load_current_user,
    login_user,
    logout_user,
    login_required,
    active_account_required,
    admin_required,
    is_locked_out,
    register_failed_login,
    clear_failed_login,
    bump_token_version,
)
from forms import (
    RegisterForm,
    LoginForm,
    ProfileForm,
    PasswordChangeForm,
    ProductForm,
    ReportForm,
    AdminReportActionForm,
    sanitize_plain_text,
)
from uploads import save_product_image, resolve_upload_path
from moderation import create_report, process_report
from chat import (
    ensure_global_room,
    get_or_create_direct_room,
    ensure_participant,
    user_can_access_room,
    save_message,
    recent_messages,
    check_rate_limit,
)
from logging_utils import setup_logging

load_dotenv()

audit = logging.getLogger('audit')

VISIBLE_STATUSES = ('ACTIVE', 'SOLD')


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)
    # E10: refuse to run with missing/weak signing key (session forgery).
    app.config['SECRET_KEY'] = require_secret_key(app.config.get('SECRET_KEY'))

    Path(app.config['UPLOAD_FOLDER']).mkdir(parents=True, exist_ok=True)

    db.init_app(app)
    csrf.init_app(app)
    socketio.init_app(app, cors_allowed_origins=[])
    setup_logging(app)

    @app.before_request
    def _load_user():
        load_current_user()

    @app.after_request
    def set_security_headers(response):
        # CVE-2026-27205 aid: mark authenticated/HTML responses non-cacheable by shared caches.
        response.headers['Cache-Control'] = 'no-store, private'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        response.headers['Content-Security-Policy'] = (
            "default-src 'self'; "
            "script-src 'self' https://cdnjs.cloudflare.com; "
            "connect-src 'self' ws: wss:; "
            "img-src 'self' data:; "
            "style-src 'self'; "
            "frame-ancestors 'none'"
        )
        return response

    @app.context_processor
    def inject_user():
        return {'current_user': getattr(g, 'current_user', None)}

    register_routes(app)
    register_socket_handlers(app)
    register_error_handlers(app)

    with app.app_context():
        db.create_all()
        _ensure_sqlite_columns()
        ensure_global_room()
        seed_admin(app)

    return app


def _ensure_sqlite_columns():
    """Best-effort additive migration for local SQLite (token_version)."""
    try:
        rows = db.session.execute(db.text('PRAGMA table_info(users)')).fetchall()
        cols = {r[1] for r in rows}
        if 'token_version' not in cols:
            db.session.execute(
                db.text(
                    'ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0'
                )
            )
            db.session.commit()
    except Exception:
        db.session.rollback()


WEAK_ADMIN_PASSWORDS = frozenset({
    '',
    'Admin1234',
    'admin',
    'password',
    'Password1',
    '12345678',
})


def seed_admin(app):
    """Seed admin only when a strong ADMIN_PASSWORD is explicitly provided."""
    admin_login = os.environ.get('ADMIN_LOGIN_ID', 'admin').strip() or 'admin'
    admin_password = os.environ.get('ADMIN_PASSWORD')
    if (
        not admin_password
        or admin_password in WEAK_ADMIN_PASSWORDS
        or len(admin_password) < 10
    ):
        audit.warning(
            'admin_seed_skipped: set ADMIN_PASSWORD to a strong value '
            '(>=10 chars, not a known default such as Admin1234)'
        )
        return
    existing = User.query.filter_by(login_id=admin_login).first()
    if existing:
        return
    admin = User(
        login_id=admin_login,
        account_name='관리자',
        password_hash=hash_password(admin_password),
        role='ADMIN',
        account_status='ACTIVE',
        introduction='시스템 관리자',
    )
    db.session.add(admin)
    db.session.commit()
    audit.info('admin_seeded login_id=%s', admin_login)


def register_error_handlers(app):
    @app.errorhandler(403)
    def forbidden(e):
        return render_template('error.html', code=403, message='접근 권한이 없습니다.'), 403

    @app.errorhandler(404)
    def not_found(e):
        return render_template('error.html', code=404, message='페이지를 찾을 수 없습니다.'), 404

    @app.errorhandler(400)
    def bad_request(e):
        msg = getattr(e, 'description', None) or '잘못된 요청입니다.'
        return render_template('error.html', code=400, message=msg), 400

    @app.errorhandler(413)
    def too_large(e):
        return render_template('error.html', code=413, message='파일이 너무 큽니다.'), 413

    @app.errorhandler(Exception)
    def handle_exception(e):
        if isinstance(e, HTTPException):
            return e
        app.logger.exception('unhandled_error')
        return render_template(
            'error.html', code=500, message='서버 오류가 발생했습니다.'
        ), 500


def public_product_filter():
    return Product.status.in_(VISIBLE_STATUSES)


def can_view_product(product: Product, user: User | None) -> bool:
    if product.status == 'DELETED':
        return user and (user.is_admin() or product.seller_id == user.user_id)
    if product.status in VISIBLE_STATUSES:
        return True
    if product.status in ('BLOCKED', 'PENDING_REVIEW'):
        return user and (user.is_admin() or product.seller_id == user.user_id)
    return False


def register_routes(app):
    @app.route('/')
    def index():
        page = request.args.get('page', 1, type=int)
        pagination = (
            Product.query.filter(public_product_filter())
            .order_by(Product.created_at.desc())
            .paginate(page=page, per_page=10, error_out=False)
        )
        return render_template('index.html', pagination=pagination, products=pagination.items)

    @app.route('/register', methods=['GET', 'POST'])
    def register():
        if g.current_user:
            return redirect(url_for('index'))
        form = RegisterForm()
        if form.validate_on_submit():
            login_id = form.login_id.data.strip()
            if User.query.filter_by(login_id=login_id).first():
                flash('이미 사용 중인 아이디입니다.')
                return render_template('register.html', form=form)
            user = User(
                login_id=login_id,
                account_name=form.account_name.data.strip(),
                password_hash=hash_password(form.password.data),
                introduction=sanitize_plain_text(form.introduction.data or '', 500),
                role='USER',
                account_status='ACTIVE',
            )
            db.session.add(user)
            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                flash('이미 사용 중인 아이디입니다.')
                return render_template('register.html', form=form)
            audit.info('user_registered user_id=%s login_id=%s', user.user_id, login_id)
            flash('회원가입이 완료되었습니다. 로그인 해주세요.')
            return redirect(url_for('login'))
        return render_template('register.html', form=form)

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if g.current_user:
            return redirect(url_for('index'))
        form = LoginForm()
        # E14: same user-facing message for unknown / wrong / suspended / dormant
        # to reduce account enumeration (details only in audit log).
        fail_msg = '아이디 또는 비밀번호가 올바르지 않습니다.'
        if form.validate_on_submit():
            login_id = form.login_id.data.strip()
            user = User.query.filter_by(login_id=login_id).first()
            if user and is_locked_out(user):
                # Still generic — do not confirm the account exists via distinct copy.
                flash(fail_msg)
                audit.info('login_locked login_id=%s', login_id)
                return render_template('login.html', form=form)
            if user and user.account_status in ('SUSPENDED', 'DORMANT'):
                flash(fail_msg)
                audit.info(
                    'login_blocked status=%s login_id=%s',
                    user.account_status,
                    user.login_id,
                )
                return render_template('login.html', form=form)
            if user and verify_password(user.password_hash, form.password.data):
                if not user.is_active_account():
                    flash(fail_msg)
                    audit.info('login_inactive login_id=%s', user.login_id)
                    return render_template('login.html', form=form)
                clear_failed_login(user)
                login_user(user)
                audit.info('login_success user_id=%s', user.user_id)
                flash('로그인 성공!')
                return redirect(url_for('index'))
            if user:
                register_failed_login(
                    user,
                    app.config['LOGIN_MAX_FAILURES'],
                    app.config['LOGIN_LOCKOUT_SECONDS'],
                )
            audit.info('login_failure login_id=%s', login_id)
            flash(fail_msg)
        return render_template('login.html', form=form)

    @app.route('/logout')
    def logout():
        uid = session.get('user_id')
        logout_user()
        if uid:
            audit.info('logout user_id=%s', uid)
        flash('로그아웃되었습니다.')
        return redirect(url_for('index'))

    @app.route('/products')
    def products():
        page = request.args.get('page', 1, type=int)
        pagination = (
            Product.query.filter(public_product_filter())
            .order_by(Product.created_at.desc())
            .paginate(page=page, per_page=10, error_out=False)
        )
        return render_template(
            'products.html', pagination=pagination, products=pagination.items
        )

    # Keep old dashboard URL as alias for logged-in product list + chat link
    @app.route('/dashboard')
    @login_required
    def dashboard():
        return redirect(url_for('products'))

    @app.route('/product/new', methods=['GET', 'POST'])
    @active_account_required
    def new_product():
        form = ProductForm()
        # status not needed on create
        if hasattr(form, 'status'):
            form.status.data = 'ACTIVE'
        if form.validate_on_submit():
            product = Product(
                seller_id=g.current_user.user_id,
                product_name=sanitize_plain_text(form.product_name.data, 120),
                product_description=sanitize_plain_text(form.product_description.data, 5000),
                price=form.price.data,
                status='ACTIVE',
            )
            db.session.add(product)
            db.session.flush()
            if form.image.data:
                save_product_image(form.image.data, product.product_id)
            db.session.commit()
            audit.info(
                'product_created product_id=%s seller=%s',
                product.product_id,
                g.current_user.user_id,
            )
            flash('상품이 등록되었습니다.')
            return redirect(url_for('view_product', product_id=product.product_id))
        return render_template('new_product.html', form=form)

    @app.route('/product/<product_id>')
    def view_product(product_id):
        product = Product.query.get_or_404(product_id)
        if not can_view_product(product, g.current_user):
            flash('상품을 찾을 수 없습니다.')
            return redirect(url_for('products'))
        seller = User.query.get(product.seller_id)
        is_owner = g.current_user and product.seller_id == g.current_user.user_id
        return render_template(
            'view_product.html', product=product, seller=seller, is_owner=is_owner
        )

    @app.route('/product/<product_id>/edit', methods=['GET', 'POST'])
    @active_account_required
    def edit_product(product_id):
        product = Product.query.get_or_404(product_id)
        if product.seller_id != g.current_user.user_id:
            abort(403)
        # E5: sellers must not edit or restore moderation-held / blocked / deleted items.
        if product.status in ('BLOCKED', 'DELETED', 'PENDING_REVIEW'):
            flash('이 상품은 수정할 수 없습니다.')
            return redirect(url_for('mypage'))
        form = ProductForm(obj=product)
        if request.method == 'GET':
            form.product_name.data = product.product_name
            form.product_description.data = product.product_description
            form.price.data = product.price
            form.status.data = product.status if product.status in ('ACTIVE', 'SOLD') else 'ACTIVE'
        if form.validate_on_submit():
            product.product_name = sanitize_plain_text(form.product_name.data, 120)
            product.product_description = sanitize_plain_text(
                form.product_description.data, 5000
            )
            product.price = form.price.data
            # Only allow ACTIVE <-> SOLD while already in a public sellable state.
            if product.status in ('ACTIVE', 'SOLD') and form.status.data in ('ACTIVE', 'SOLD'):
                product.status = form.status.data
            if form.image.data:
                save_product_image(form.image.data, product.product_id)
            db.session.commit()
            audit.info(
                'product_updated product_id=%s user=%s',
                product.product_id,
                g.current_user.user_id,
            )
            flash('상품이 수정되었습니다.')
            return redirect(url_for('view_product', product_id=product.product_id))
        return render_template('edit_product.html', form=form, product=product)

    @app.route('/product/<product_id>/delete', methods=['POST'])
    @active_account_required
    def delete_product(product_id):
        product = Product.query.get_or_404(product_id)
        if product.seller_id != g.current_user.user_id and not g.current_user.is_admin():
            abort(403)
        product.status = 'DELETED'
        db.session.commit()
        audit.info(
            'product_deleted product_id=%s user=%s',
            product.product_id,
            g.current_user.user_id,
        )
        flash('상품이 삭제되었습니다.')
        return redirect(url_for('mypage'))

    @app.route('/uploads/<path:filename>')
    def serve_upload(filename):
        path = resolve_upload_path(filename)
        return send_file(path)

    @app.route('/mypage', methods=['GET', 'POST'])
    @login_required
    def mypage():
        profile_form = ProfileForm()
        password_form = PasswordChangeForm()
        my_products = (
            Product.query.filter_by(seller_id=g.current_user.user_id)
            .filter(Product.status != 'DELETED')
            .order_by(Product.created_at.desc())
            .all()
        )
        my_reports = (
            Report.query.filter_by(reporter_id=g.current_user.user_id)
            .order_by(Report.created_at.desc())
            .limit(50)
            .all()
        )
        if request.method == 'POST':
            action = request.form.get('form_action')
            if action == 'profile' and profile_form.validate_on_submit():
                g.current_user.introduction = sanitize_plain_text(
                    profile_form.introduction.data or '', 500
                )
                db.session.commit()
                flash('프로필이 업데이트되었습니다.')
                return redirect(url_for('mypage'))
            if action == 'password' and password_form.validate_on_submit():
                if not verify_password(
                    g.current_user.password_hash, password_form.current_password.data
                ):
                    flash('현재 비밀번호가 올바르지 않습니다.')
                    return redirect(url_for('mypage'))
                g.current_user.password_hash = hash_password(
                    password_form.new_password.data
                )
                db.session.commit()
                # E16: invalidate other sessions, then re-issue session for this client.
                bump_token_version(g.current_user)
                login_user(g.current_user)
                audit.info('password_changed user_id=%s', g.current_user.user_id)
                flash('비밀번호가 변경되었습니다. 다른 기기의 로그인 세션은 만료됩니다.')
                return redirect(url_for('mypage'))
        else:
            profile_form.introduction.data = g.current_user.introduction or ''
        return render_template(
            'mypage.html',
            user=g.current_user,
            profile_form=profile_form,
            password_form=password_form,
            products=my_products,
            reports=my_reports,
        )

    # Backward-compatible alias
    @app.route('/profile', methods=['GET', 'POST'])
    @login_required
    def profile():
        return redirect(url_for('mypage'))

    @app.route('/users/<user_id>')
    def public_profile(user_id):
        user = User.query.get_or_404(user_id)
        products = (
            Product.query.filter_by(seller_id=user.user_id, status='ACTIVE')
            .order_by(Product.created_at.desc())
            .all()
        )
        return render_template('public_profile.html', profile_user=user, products=products)

    @app.route('/report', methods=['GET', 'POST'])
    @active_account_required
    def report():
        form = ReportForm()
        if request.method == 'GET':
            if request.args.get('target_type'):
                form.target_type.data = request.args.get('target_type')
            if request.args.get('target_id'):
                form.target_id.data = request.args.get('target_id')
        if form.validate_on_submit():
            reason = sanitize_plain_text(form.reason.data, 1000)
            report_obj, err = create_report(
                g.current_user.user_id,
                form.target_type.data,
                form.target_id.data.strip(),
                reason,
            )
            if err:
                flash(err)
                return render_template('report.html', form=form)
            flash('신고가 접수되었습니다.')
            return redirect(url_for('products'))
        return render_template('report.html', form=form)

    @app.route('/admin/reports')
    @admin_required
    def admin_reports():
        status = request.args.get('status', 'PENDING')
        q = Report.query.order_by(Report.created_at.desc())
        if status and status != 'ALL':
            q = q.filter_by(status=status)
        reports = q.limit(100).all()
        return render_template('admin_reports.html', reports=reports, status=status)

    @app.route('/admin/reports/<report_id>', methods=['GET', 'POST'])
    @admin_required
    def admin_report_detail(report_id):
        report_obj = Report.query.get_or_404(report_id)
        form = AdminReportActionForm()
        target = None
        if report_obj.target_type == 'USER':
            target = User.query.get(report_obj.target_id)
        else:
            target = Product.query.get(report_obj.target_id)
        if form.validate_on_submit():
            accept = form.action.data == 'ACCEPT'
            processed = process_report(report_obj, g.current_user, accept=accept)
            if not processed:
                flash('이미 처리된 신고입니다.')
                return redirect(url_for('admin_reports'))
            flash('신고가 처리되었습니다.')
            audit.info(
                'admin_action report_id=%s action=%s admin=%s',
                report_id,
                form.action.data,
                g.current_user.user_id,
            )
            return redirect(url_for('admin_reports'))
        return render_template(
            'admin_report_detail.html', report=report_obj, target=target, form=form
        )

    @app.route('/chat')
    @active_account_required
    def chat_global():
        room = ensure_global_room()
        ensure_participant(room, g.current_user.user_id)
        messages = recent_messages(room.room_id)
        return render_template(
            'chat.html',
            room=room,
            messages=messages,
            title='전체 채팅',
            peer=None,
        )

    @app.route('/chat/dm/<user_id>')
    @active_account_required
    def chat_dm(user_id):
        peer = User.query.get_or_404(user_id)
        if peer.user_id == g.current_user.user_id:
            flash('자기 자신과는 채팅할 수 없습니다.')
            return redirect(url_for('chat_global'))
        try:
            room = get_or_create_direct_room(g.current_user.user_id, peer.user_id)
        except ValueError as e:
            flash(str(e))
            return redirect(url_for('chat_global'))
        messages = recent_messages(room.room_id)
        return render_template(
            'chat.html',
            room=room,
            messages=messages,
            title=f'{peer.account_name}님과의 채팅',
            peer=peer,
        )


def register_socket_handlers(app):
    @socketio.on('connect')
    def on_connect():
        user = load_current_user()
        if user is None or not user.is_active_account():
            return False  # reject connection
        return True

    @socketio.on('join')
    def on_join(data):
        user = load_current_user()
        if user is None or not user.is_active_account():
            disconnect()
            return
        room_id = (data or {}).get('room_id')
        if not room_id:
            return
        room = ChatRoom.query.get(room_id)
        if not room or not user_can_access_room(room, user.user_id):
            emit('error', {'message': '채팅방에 접근할 수 없습니다.'})
            return
        ensure_participant(room, user.user_id)
        join_room(room_id)

    @socketio.on('send_message')
    def on_send_message(data):
        user = load_current_user()
        if user is None or not user.is_active_account():
            disconnect()
            return
        if not check_rate_limit(user.user_id):
            emit('error', {'message': '메시지를 너무 빠르게 보내고 있습니다.'})
            return
        room_id = (data or {}).get('room_id')
        content = sanitize_plain_text((data or {}).get('message', ''), app.config['CHAT_MAX_LENGTH'])
        if not room_id or not content.strip():
            emit('error', {'message': '잘못된 메시지입니다.'})
            return
        if len(content) > app.config['CHAT_MAX_LENGTH']:
            emit('error', {'message': '메시지가 너무 깁니다.'})
            return
        room = ChatRoom.query.get(room_id)
        if not room or not user_can_access_room(room, user.user_id):
            emit('error', {'message': '채팅방에 접근할 수 없습니다.'})
            return
        msg = save_message(room_id, user.user_id, content.strip())
        payload = {
            'message_id': msg.message_id,
            'room_id': room_id,
            'username': user.account_name,
            'sender_id': user.user_id,
            'message': msg.content,
            'created_at': msg.created_at.isoformat() if msg.created_at else '',
        }
        emit('message', payload, to=room_id)


app = create_app()


if __name__ == '__main__':
    debug = os.environ.get('FLASK_DEBUG', '0') == '1'
    socketio.run(app, host='127.0.0.1', port=5000, debug=debug, allow_unsafe_werkzeug=True)
