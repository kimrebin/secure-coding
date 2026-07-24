import logging
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path


def setup_logging(app):
    log_dir = Path(app.root_path) / 'logs'
    log_dir.mkdir(exist_ok=True)
    log_path = log_dir / 'audit.log'

    audit = logging.getLogger('audit')
    audit.setLevel(logging.INFO)
    if not audit.handlers:
        handler = RotatingFileHandler(log_path, maxBytes=1_000_000, backupCount=3)
        handler.setFormatter(
            logging.Formatter('%(asctime)s %(levelname)s %(message)s')
        )
        audit.addHandler(handler)
        # Also mirror to app logger in debug
        stream = logging.StreamHandler()
        stream.setFormatter(logging.Formatter('[audit] %(message)s'))
        audit.addHandler(stream)

    app.logger.setLevel(logging.INFO)
