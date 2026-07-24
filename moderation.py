import logging
from datetime import datetime, timezone

from flask import current_app
from sqlalchemy import func

from extensions import db
from models import Report, Product, User, utcnow

logger = logging.getLogger('audit')


def count_distinct_reporters(target_type: str, target_id: str) -> int:
    return (
        db.session.query(func.count(func.distinct(Report.reporter_id)))
        .filter(
            Report.target_type == target_type,
            Report.target_id == target_id,
            Report.status.in_(['PENDING', 'ACCEPTED', 'REVIEWED']),
        )
        .scalar()
        or 0
    )


def apply_threshold_if_needed(target_type: str, target_id: str):
    threshold = current_app.config['REPORT_THRESHOLD']
    count = count_distinct_reporters(target_type, target_id)
    if count < threshold:
        return False

    if target_type == 'PRODUCT':
        product = Product.query.get(target_id)
        if product and product.status == 'ACTIVE':
            product.status = 'PENDING_REVIEW'
            product.updated_at = utcnow()
            logger.info(
                'product_temp_block product_id=%s reporter_count=%s',
                target_id,
                count,
            )
            return True
    elif target_type == 'USER':
        user = User.query.get(target_id)
        if user and user.account_status == 'ACTIVE' and user.role != 'ADMIN':
            user.account_status = 'DORMANT'
            user.updated_at = utcnow()
            logger.info(
                'user_temp_dormant user_id=%s reporter_count=%s',
                target_id,
                count,
            )
            return True
    return False


def create_report(reporter_id: str, target_type: str, target_id: str, reason: str):
    if target_type not in ('USER', 'PRODUCT'):
        return None, '잘못된 신고 유형입니다.'

    if target_type == 'USER':
        target = User.query.get(target_id)
        if not target:
            return None, '신고 대상을 찾을 수 없습니다.'
        if target.user_id == reporter_id:
            return None, '자신은 신고할 수 없습니다.'
    else:
        target = Product.query.get(target_id)
        if not target or target.status == 'DELETED':
            return None, '신고 대상을 찾을 수 없습니다.'
        if target.seller_id == reporter_id:
            return None, '자신의 상품은 신고할 수 없습니다.'

    existing = Report.query.filter_by(
        reporter_id=reporter_id, target_type=target_type, target_id=target_id
    ).first()
    if existing:
        return None, '이미 해당 대상을 신고했습니다.'

    report = Report(
        reporter_id=reporter_id,
        target_type=target_type,
        target_id=target_id,
        reason=reason,
        status='PENDING',
    )
    db.session.add(report)
    db.session.flush()
    apply_threshold_if_needed(target_type, target_id)
    db.session.commit()
    logger.info(
        'report_created report_id=%s reporter=%s type=%s target=%s',
        report.report_id,
        reporter_id,
        target_type,
        target_id,
    )
    return report, None


def process_report(report: Report, admin: User, accept: bool):
    # E15: only PENDING reports may be processed (UI hide is not enough).
    if report.status != 'PENDING':
        logger.warning(
            'report_process_ignored report_id=%s status=%s admin=%s',
            report.report_id,
            report.status,
            admin.user_id,
        )
        return False

    report.processed_at = utcnow()
    report.processed_by = admin.user_id

    if accept:
        report.status = 'ACCEPTED'
        if report.target_type == 'PRODUCT':
            product = Product.query.get(report.target_id)
            if product:
                product.status = 'BLOCKED'
                product.updated_at = utcnow()
        elif report.target_type == 'USER':
            user = User.query.get(report.target_id)
            if user and user.role != 'ADMIN':
                user.account_status = 'SUSPENDED'
                user.updated_at = utcnow()
        logger.info(
            'report_accepted report_id=%s admin=%s', report.report_id, admin.user_id
        )
    else:
        report.status = 'REJECTED'
        if report.target_type == 'PRODUCT':
            product = Product.query.get(report.target_id)
            if product and product.status == 'PENDING_REVIEW':
                # Restore only if no other accepted reports keep it blocked
                other = Report.query.filter(
                    Report.target_type == 'PRODUCT',
                    Report.target_id == report.target_id,
                    Report.status == 'ACCEPTED',
                    Report.report_id != report.report_id,
                ).count()
                if other == 0:
                    product.status = 'ACTIVE'
                    product.updated_at = utcnow()
        elif report.target_type == 'USER':
            user = User.query.get(report.target_id)
            if user and user.account_status == 'DORMANT':
                other = Report.query.filter(
                    Report.target_type == 'USER',
                    Report.target_id == report.target_id,
                    Report.status == 'ACCEPTED',
                    Report.report_id != report.report_id,
                ).count()
                if other == 0:
                    user.account_status = 'ACTIVE'
                    user.updated_at = utcnow()
        logger.info(
            'report_rejected report_id=%s admin=%s', report.report_id, admin.user_id
        )

    db.session.commit()
    return True
