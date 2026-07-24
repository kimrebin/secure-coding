# Secure Coding — Tiny Secondhand Shopping Platform

중고거래 미니 마켓 (Flask + SQLAlchemy + Socket.IO).

## Setup

```bash
conda env create -f enviroments.yaml
conda activate secure_coding
cp .env.example .env
# REQUIRED: set strong SECRET_KEY (>=16 chars) and ADMIN_PASSWORD (>=10, not Admin1234)
python app.py
```

Admin is seeded only when `ADMIN_PASSWORD` is a strong value in the environment.

## Tests

```bash
python -m pytest tests/ -v
```

## Features

- Register / login (hashed passwords, lockout, account status)
- Product CRUD with image upload, soft delete, SOLD status
- Global + 1:1 chat (Socket.IO, DB history, authz)
- Reports with threshold temp-block + admin review
- CSRF, XSS escaping, upload validation, security headers, audit log

## Notes

- If you have an old `market.db` from the draft schema, delete it once before first run with the new models.
- Uploads are stored under `uploads/` (not executable). Audit logs under `logs/audit.log`.
