import uuid
from datetime import datetime, timezone

from extensions import db


def _uuid():
    return str(uuid.uuid4())


def utcnow():
    return datetime.now(timezone.utc)


class User(db.Model):
    __tablename__ = 'users'

    user_id = db.Column(db.String(36), primary_key=True, default=_uuid)
    login_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    account_name = db.Column(db.String(64), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    introduction = db.Column(db.Text, default='')
    role = db.Column(db.String(20), nullable=False, default='USER')  # USER | ADMIN
    account_status = db.Column(db.String(20), nullable=False, default='ACTIVE')
    # ACTIVE | DORMANT | SUSPENDED
    # Bumped on password change so other signed sessions become invalid.
    token_version = db.Column(db.Integer, nullable=False, default=0)
    failed_login_count = db.Column(db.Integer, nullable=False, default=0)
    lockout_until = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = db.Column(
        db.DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    products = db.relationship('Product', back_populates='seller', lazy='dynamic')
    reports_filed = db.relationship('Report', back_populates='reporter', foreign_keys='Report.reporter_id')

    def is_admin(self):
        return self.role == 'ADMIN'

    def is_active_account(self):
        return self.account_status == 'ACTIVE'


class Product(db.Model):
    __tablename__ = 'products'

    product_id = db.Column(db.String(36), primary_key=True, default=_uuid)
    seller_id = db.Column(db.String(36), db.ForeignKey('users.user_id'), nullable=False, index=True)
    product_name = db.Column(db.String(120), nullable=False)
    product_description = db.Column(db.Text, nullable=False)
    price = db.Column(db.Integer, nullable=False)
    status = db.Column(db.String(20), nullable=False, default='ACTIVE')
    # ACTIVE | SOLD | BLOCKED | DELETED | PENDING_REVIEW
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = db.Column(
        db.DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    seller = db.relationship('User', back_populates='products')
    images = db.relationship(
        'ProductImage', back_populates='product', cascade='all, delete-orphan', lazy='joined'
    )


class ProductImage(db.Model):
    __tablename__ = 'product_images'

    image_id = db.Column(db.String(36), primary_key=True, default=_uuid)
    product_id = db.Column(
        db.String(36), db.ForeignKey('products.product_id'), nullable=False, index=True
    )
    stored_path = db.Column(db.String(255), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    content_type = db.Column(db.String(64), nullable=False)
    file_size = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    product = db.relationship('Product', back_populates='images')


class Report(db.Model):
    __tablename__ = 'reports'
    __table_args__ = (
        db.UniqueConstraint(
            'reporter_id', 'target_type', 'target_id', name='uq_report_once'
        ),
    )

    report_id = db.Column(db.String(36), primary_key=True, default=_uuid)
    reporter_id = db.Column(db.String(36), db.ForeignKey('users.user_id'), nullable=False)
    target_type = db.Column(db.String(20), nullable=False)  # USER | PRODUCT
    target_id = db.Column(db.String(36), nullable=False, index=True)
    reason = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), nullable=False, default='PENDING')
    # PENDING | REVIEWED | ACCEPTED | REJECTED
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    processed_at = db.Column(db.DateTime(timezone=True), nullable=True)
    processed_by = db.Column(db.String(36), db.ForeignKey('users.user_id'), nullable=True)

    reporter = db.relationship('User', foreign_keys=[reporter_id], back_populates='reports_filed')
    processor = db.relationship('User', foreign_keys=[processed_by])


class ChatRoom(db.Model):
    __tablename__ = 'chat_rooms'

    room_id = db.Column(db.String(36), primary_key=True, default=_uuid)
    room_type = db.Column(db.String(20), nullable=False)  # GLOBAL | DIRECT
    # For DIRECT rooms: sorted "userA:userB" to prevent duplicates
    pair_key = db.Column(db.String(80), unique=True, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    participants = db.relationship(
        'ChatParticipant', back_populates='room', cascade='all, delete-orphan'
    )
    messages = db.relationship(
        'ChatMessage', back_populates='room', cascade='all, delete-orphan', lazy='dynamic'
    )


class ChatParticipant(db.Model):
    __tablename__ = 'chat_participants'
    __table_args__ = (
        db.PrimaryKeyConstraint('room_id', 'user_id'),
    )

    room_id = db.Column(db.String(36), db.ForeignKey('chat_rooms.room_id'), nullable=False)
    user_id = db.Column(db.String(36), db.ForeignKey('users.user_id'), nullable=False)
    joined_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    room = db.relationship('ChatRoom', back_populates='participants')
    user = db.relationship('User')


class ChatMessage(db.Model):
    __tablename__ = 'chat_messages'

    message_id = db.Column(db.String(36), primary_key=True, default=_uuid)
    room_id = db.Column(db.String(36), db.ForeignKey('chat_rooms.room_id'), nullable=False, index=True)
    sender_id = db.Column(db.String(36), db.ForeignKey('users.user_id'), nullable=False)
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    room = db.relationship('ChatRoom', back_populates='messages')
    sender = db.relationship('User')
