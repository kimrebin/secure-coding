import uuid
from pathlib import Path

from flask import current_app, abort
from PIL import Image
from werkzeug.utils import secure_filename

from extensions import db
from models import ProductImage

# Magic bytes for allowed image types
_SIGNATURES = (
    (b'\xff\xd8\xff', 'image/jpeg', '.jpg'),
    (b'\x89PNG\r\n\x1a\n', 'image/png', '.png'),
    (b'RIFF', 'image/webp', '.webp'),  # refined below
)


def _detect_image(file_storage):
    header = file_storage.stream.read(16)
    file_storage.stream.seek(0)
    if header.startswith(b'\xff\xd8\xff'):
        return 'image/jpeg', '.jpg'
    if header.startswith(b'\x89PNG\r\n\x1a\n'):
        return 'image/png', '.png'
    if header.startswith(b'RIFF') and header[8:12] == b'WEBP':
        return 'image/webp', '.webp'
    return None, None


def save_product_image(file_storage, product_id: str) -> ProductImage:
    if not file_storage or not file_storage.filename:
        abort(400, description='이미지가 필요합니다.')

    mime, ext = _detect_image(file_storage)
    allowed_mimes = current_app.config['ALLOWED_IMAGE_MIMES']
    if mime not in allowed_mimes:
        abort(400, description='허용되지 않은 이미지 형식입니다.')

    # Verify Pillow can open it (rejects truncated/polyglot garbage)
    try:
        file_storage.stream.seek(0)
        with Image.open(file_storage.stream) as img:
            img.verify()
        file_storage.stream.seek(0)
    except Exception:
        abort(400, description='손상되었거나 유효하지 않은 이미지입니다.')

    upload_root = Path(current_app.config['UPLOAD_FOLDER'])
    upload_root.mkdir(parents=True, exist_ok=True)

    stored_name = f'{uuid.uuid4().hex}{ext}'
    dest = upload_root / stored_name
    # Ensure path stays inside upload root
    if not str(dest.resolve()).startswith(str(upload_root.resolve())):
        abort(400, description='잘못된 저장 경로입니다.')

    file_storage.stream.seek(0)
    file_storage.save(dest)
    size = dest.stat().st_size
    max_size = current_app.config['MAX_CONTENT_LENGTH']
    if size > max_size:
        dest.unlink(missing_ok=True)
        abort(400, description='파일 크기가 너무 큽니다.')

    original = secure_filename(file_storage.filename) or 'image'
    image = ProductImage(
        product_id=product_id,
        stored_path=stored_name,
        original_filename=original[:255],
        content_type=mime,
        file_size=size,
    )
    db.session.add(image)
    return image


def resolve_upload_path(stored_path: str) -> Path:
    upload_root = Path(current_app.config['UPLOAD_FOLDER']).resolve()
    # Only basename — block path traversal
    name = Path(stored_path).name
    path = (upload_root / name).resolve()
    if not str(path).startswith(str(upload_root)):
        abort(404)
    if not path.is_file():
        abort(404)
    return path
