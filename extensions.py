from flask_sqlalchemy import SQLAlchemy
from flask_socketio import SocketIO
from flask_wtf import CSRFProtect

db = SQLAlchemy()
csrf = CSRFProtect()
socketio = SocketIO(cors_allowed_origins=[])
