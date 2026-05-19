"""
═══════════════════════════════════════════════════════════════════════════════
 SecureNet — Modèle Site (multi-sites)
═══════════════════════════════════════════════════════════════════════════════
"""

from datetime import datetime
from app import db


class Site(db.Model):
    __tablename__ = 'sites'

    id          = db.Column(db.Integer, primary_key=True)
    code        = db.Column(db.String(20), unique=True, nullable=False, index=True)
    name        = db.Column(db.String(100), nullable=False)
    location    = db.Column(db.String(200))
    description = db.Column(db.Text)
    timezone    = db.Column(db.String(50), default='Africa/Dakar')
    is_active   = db.Column(db.Boolean, default=True)
    color       = db.Column(db.String(7), default='#00ff88')
    icon        = db.Column(db.String(10), default='🏢')
    created_at  = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at  = db.Column(db.DateTime, default=datetime.utcnow,
                           onupdate=datetime.utcnow)

    @property
    def users_count(self):
        from app.models.user import User
        return User.query.filter_by(site_id=self.id, is_active=True).count()

    @property
    def active_sessions_count(self):
        from app.models.session import Session
        return Session.query.filter_by(site_id=self.id, is_active=True).count()

    @property
    def tickets_count(self):
        from app.models.ticket import Ticket
        return Ticket.query.filter_by(site_id=self.id, is_active=True).count()

    @property
    def total_sessions(self):
        from app.models.session import Session
        return Session.query.filter_by(site_id=self.id).count()

    def stats(self):
        from app.models.user    import User
        from app.models.session import Session
        from app.models.log     import Log
        from datetime import timedelta

        depuis_24h = datetime.utcnow() - timedelta(hours=24)
        return {
            'users':            User.query.filter_by(site_id=self.id).count(),
            'users_active':     User.query.filter_by(site_id=self.id, is_active=True).count(),
            'sessions_active':  Session.query.filter_by(site_id=self.id, is_active=True).count(),
            'sessions_total':   Session.query.filter_by(site_id=self.id).count(),
            'failed_24h':       Log.query.filter(
                                    Log.site_id == self.id,
                                    Log.action == 'login_failed',
                                    Log.timestamp >= depuis_24h
                                ).count(),
            'success_24h':      Log.query.filter(
                                    Log.site_id == self.id,
                                    Log.action == 'login_success',
                                    Log.timestamp >= depuis_24h
                                ).count(),
        }

    def to_dict(self):
        return {
            'id':          self.id,
            'code':        self.code,
            'name':        self.name,
            'location':    self.location,
            'description': self.description,
            'timezone':    self.timezone,
            'is_active':   self.is_active,
            'color':       self.color,
            'icon':        self.icon,
            'created_at':  self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self):
        return f'<Site {self.code} · {self.name}>'
