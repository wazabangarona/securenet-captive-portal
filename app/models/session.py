# app/models/session.py
from datetime import datetime
from app import db

class Session(db.Model):
    __tablename__ = 'sessions'

    id               = db.Column(db.Integer,  primary_key=True)
    user_id          = db.Column(db.Integer,  db.ForeignKey('users.id'), nullable=False)
    site_id          = db.Column(db.Integer,  db.ForeignKey('sites.id'), nullable=True)
    ip_address       = db.Column(db.String(45), nullable=False, index=True)
    mac_address      = db.Column(db.String(17), nullable=True)
    connected_at     = db.Column(db.DateTime, default=datetime.utcnow)
    disconnected_at  = db.Column(db.DateTime, nullable=True)
    duration_seconds = db.Column(db.Integer,  nullable=True)
    bytes_in         = db.Column(db.BigInteger, default=0)
    bytes_out        = db.Column(db.BigInteger, default=0)
    is_active        = db.Column(db.Boolean,  default=True, index=True)

    def close(self):
        """Ferme la session et calcule la durée"""
        self.disconnected_at  = datetime.utcnow()
        self.is_active        = False
        delta                 = self.disconnected_at - self.connected_at
        self.duration_seconds = int(delta.total_seconds())

    def duration_str(self) -> str:
        """Retourne la durée en format lisible HH:MM:SS"""
        if not self.duration_seconds:
            return '—'
        h = self.duration_seconds // 3600
        m = (self.duration_seconds % 3600) // 60
        s = self.duration_seconds % 60
        return f'{h:02d}:{m:02d}:{s:02d}'

    def __repr__(self):
        return f'<Session user={self.user_id} ip={self.ip_address}>'
