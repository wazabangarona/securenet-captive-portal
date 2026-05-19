# app/models/log.py
from datetime import datetime
from app import db

class Log(db.Model):
    __tablename__ = 'logs'

    id         = db.Column(db.Integer,   primary_key=True)
    user_id    = db.Column(db.Integer,   nullable=True)  # NULL si user inconnu
    site_id    = db.Column(db.Integer,   db.ForeignKey('sites.id'), nullable=True)
    ip_address = db.Column(db.String(45), nullable=False)
    action     = db.Column(db.String(50), nullable=False, index=True)
    details    = db.Column(db.Text,       nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    timestamp  = db.Column(db.DateTime,   default=datetime.utcnow, index=True)

    # Actions possibles — constantes pour éviter les fautes de frappe
    LOGIN_SUCCESS  = 'login_success'
    LOGIN_FAILED   = 'login_failed'
    LOGOUT         = 'logout'
    ACCESS_DENIED  = 'access_denied'
    SESSION_EXPIRE = 'session_expire'

    def __repr__(self):
        return f'<Log {self.action} ip={self.ip_address} at={self.timestamp}>'
