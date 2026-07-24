import re

from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileAllowed
from wtforms import StringField, PasswordField, TextAreaField, IntegerField, SelectField, HiddenField
from wtforms.validators import (
    DataRequired, Length, EqualTo, ValidationError, Optional, NumberRange, Regexp
)


LOGIN_ID_RE = re.compile(r'^[a-zA-Z0-9_]{4,32}$')
ACCOUNT_NAME_RE = re.compile(r'^[a-zA-Z0-9가-힣_\-]{2,32}$')
PASSWORD_RE = re.compile(r'^(?=.*[A-Za-z])(?=.*\d).{8,64}$')


def validate_login_id_format(form, field):
    if not LOGIN_ID_RE.match(field.data or ''):
        raise ValidationError('아이디는 영문/숫자/_ 4~32자여야 합니다.')


def validate_account_name_format(form, field):
    if not ACCOUNT_NAME_RE.match(field.data or ''):
        raise ValidationError('닉네임은 2~32자의 한글/영문/숫자/_/- 만 가능합니다.')


def validate_password_policy(form, field):
    if not PASSWORD_RE.match(field.data or ''):
        raise ValidationError('비밀번호는 8~64자이며 영문과 숫자를 포함해야 합니다.')


class RegisterForm(FlaskForm):
    login_id = StringField('아이디', validators=[DataRequired(), Length(4, 32), validate_login_id_format])
    account_name = StringField(
        '닉네임', validators=[DataRequired(), Length(2, 32), validate_account_name_format]
    )
    password = PasswordField('비밀번호', validators=[DataRequired(), validate_password_policy])
    password_confirm = PasswordField(
        '비밀번호 확인',
        validators=[DataRequired(), EqualTo('password', message='비밀번호가 일치하지 않습니다.')],
    )
    introduction = TextAreaField('소개글', validators=[Optional(), Length(max=500)])


class LoginForm(FlaskForm):
    login_id = StringField('아이디', validators=[DataRequired(), Length(4, 32)])
    password = PasswordField('비밀번호', validators=[DataRequired(), Length(1, 64)])


class ProfileForm(FlaskForm):
    introduction = TextAreaField('소개글', validators=[Optional(), Length(max=500)])


class PasswordChangeForm(FlaskForm):
    current_password = PasswordField('현재 비밀번호', validators=[DataRequired()])
    new_password = PasswordField('새 비밀번호', validators=[DataRequired(), validate_password_policy])
    new_password_confirm = PasswordField(
        '새 비밀번호 확인',
        validators=[DataRequired(), EqualTo('new_password', message='비밀번호가 일치하지 않습니다.')],
    )


class ProductForm(FlaskForm):
    product_name = StringField('상품명', validators=[DataRequired(), Length(1, 120)])
    product_description = TextAreaField('상품 설명', validators=[DataRequired(), Length(1, 5000)])
    price = IntegerField('가격', validators=[DataRequired(), NumberRange(min=0, max=100_000_000)])
    status = SelectField(
        '상태',
        choices=[('ACTIVE', '판매중'), ('SOLD', '판매완료')],
        default='ACTIVE',
        validators=[Optional()],
    )
    image = FileField(
        '상품 이미지',
        validators=[Optional(), FileAllowed(['jpg', 'jpeg', 'png', 'webp'], '이미지 파일만 업로드 가능합니다.')],
    )


class ReportForm(FlaskForm):
    target_type = SelectField(
        '신고 대상 유형',
        choices=[('USER', '사용자'), ('PRODUCT', '상품')],
        validators=[DataRequired()],
    )
    target_id = StringField('대상 ID', validators=[DataRequired(), Length(1, 36)])
    reason = TextAreaField('신고 사유', validators=[DataRequired(), Length(5, 1000)])


class AdminReportActionForm(FlaskForm):
    action = SelectField(
        '조치',
        choices=[('ACCEPT', '수용(차단/정지)'), ('REJECT', '기각(복구)')],
        validators=[DataRequired()],
    )
    note = TextAreaField('메모', validators=[Optional(), Length(max=500)])


def sanitize_plain_text(value: str, max_len: int) -> str:
    """Strip control characters; HTML escaping is handled by Jinja on output."""
    if value is None:
        return ''
    cleaned = ''.join(ch for ch in value if ch == '\n' or ch == '\t' or ord(ch) >= 32)
    return cleaned[:max_len]
