import time
from collections import defaultdict

from flask import current_app
from sqlalchemy import and_

from extensions import db
from models import ChatRoom, ChatParticipant, ChatMessage, User, utcnow

# In-memory rate limit: user_id -> list of timestamps
_rate_buckets = defaultdict(list)


def check_rate_limit(user_id: str) -> bool:
    """Return True if allowed, False if rate-limited."""
    limit = current_app.config['CHAT_RATE_LIMIT']
    window = current_app.config['CHAT_RATE_WINDOW']
    now = time.monotonic()
    bucket = _rate_buckets[user_id]
    _rate_buckets[user_id] = [t for t in bucket if now - t < window]
    if len(_rate_buckets[user_id]) >= limit:
        return False
    _rate_buckets[user_id].append(now)
    return True


def ensure_global_room() -> ChatRoom:
    room = ChatRoom.query.filter_by(room_type='GLOBAL').first()
    if room:
        return room
    room = ChatRoom(room_type='GLOBAL', pair_key=None)
    db.session.add(room)
    db.session.commit()
    return room


def _pair_key(user_a: str, user_b: str) -> str:
    a, b = sorted([user_a, user_b])
    return f'{a}:{b}'


def get_or_create_direct_room(user_a: str, user_b: str) -> ChatRoom:
    if user_a == user_b:
        raise ValueError('자기 자신과 1:1 채팅을 할 수 없습니다.')
    key = _pair_key(user_a, user_b)
    room = ChatRoom.query.filter_by(room_type='DIRECT', pair_key=key).first()
    if room:
        return room
    room = ChatRoom(room_type='DIRECT', pair_key=key)
    db.session.add(room)
    db.session.flush()
    db.session.add(ChatParticipant(room_id=room.room_id, user_id=user_a))
    db.session.add(ChatParticipant(room_id=room.room_id, user_id=user_b))
    db.session.commit()
    return room


def ensure_participant(room: ChatRoom, user_id: str):
    if room.room_type == 'GLOBAL':
        existing = ChatParticipant.query.filter_by(
            room_id=room.room_id, user_id=user_id
        ).first()
        if not existing:
            db.session.add(ChatParticipant(room_id=room.room_id, user_id=user_id))
            db.session.commit()
        return True
    existing = ChatParticipant.query.filter_by(
        room_id=room.room_id, user_id=user_id
    ).first()
    return existing is not None


def user_can_access_room(room: ChatRoom, user_id: str) -> bool:
    if room.room_type == 'GLOBAL':
        return True
    return (
        ChatParticipant.query.filter_by(room_id=room.room_id, user_id=user_id).first()
        is not None
    )


def save_message(room_id: str, sender_id: str, content: str) -> ChatMessage:
    msg = ChatMessage(room_id=room_id, sender_id=sender_id, content=content)
    db.session.add(msg)
    db.session.commit()
    return msg


def recent_messages(room_id: str, limit: int = 50):
    return (
        ChatMessage.query.filter_by(room_id=room_id)
        .order_by(ChatMessage.created_at.desc())
        .limit(limit)
        .all()[::-1]
    )
