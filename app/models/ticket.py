"""
═══════════════════════════════════════════════════════════════════════════════
 SecureNet — Modèles Ticket et TicketUse
═══════════════════════════════════════════════════════════════════════════════
"""

from datetime import datetime, timedelta
from app import db
import secrets
import string


class Ticket(db.Model):
    __tablename__ = 'tickets'

    id               = db.Column(db.Integer, primary_key=True)
    code             = db.Column(db.String(32), unique=True, nullable=False, index=True)
    description      = db.Column(db.String(255))
    duration_minutes = db.Column(db.Integer, default=60, nullable=False)
    bandwidth_kbps   = db.Column(db.Integer, default=512)
    max_uses         = db.Column(db.Integer, default=1)
    uses_count       = db.Column(db.Integer, default=0)
    created_by       = db.Column(db.Integer, db.ForeignKey('users.id'))
    site_id          = db.Column(db.Integer, db.ForeignKey('sites.id'), nullable=True)
    created_at       = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at       = db.Column(db.DateTime, nullable=False)
    is_active        = db.Column(db.Boolean, default=True)
    notes            = db.Column(db.Text)

    uses = db.relationship('TicketUse', backref='ticket',
                           lazy='dynamic', cascade='all, delete-orphan')

    @staticmethod
    def generate_code(length=8):
        """Génère un code de ticket lisible : ex AB12-CD34"""
        alphabet = string.ascii_uppercase + string.digits
        # Évite les caractères ambigus (0/O, 1/I)
        alphabet = alphabet.replace('0','').replace('O','').replace('1','').replace('I','')
        return ''.join(secrets.choice(alphabet) for _ in range(length))

    @classmethod
    def create_new(cls, duration_minutes=60, bandwidth_kbps=512,
                   max_uses=1, description=None, created_by=None,
                   valid_for_days=7):
        """Crée un nouveau ticket avec un code unique"""
        # Génère un code unique (retry si collision)
        for _ in range(10):
            code = cls.generate_code(8)
            if not cls.query.filter_by(code=code).first():
                break
        else:
            raise RuntimeError("Impossible de générer un code unique")

        expires = datetime.utcnow() + timedelta(days=valid_for_days)
        ticket = cls(
            code             = code,
            description      = description,
            duration_minutes = duration_minutes,
            bandwidth_kbps   = bandwidth_kbps,
            max_uses         = max_uses,
            created_by       = created_by,
            expires_at       = expires,
        )
        db.session.add(ticket)
        db.session.commit()
        return ticket

    def is_valid(self):
        """Vérifie si le ticket peut encore être utilisé"""
        if not self.is_active:
            return False, "Ticket désactivé"
        if datetime.utcnow() > self.expires_at:
            return False, "Ticket expiré"
        if self.uses_count >= self.max_uses:
            return False, "Toutes les utilisations consommées"
        return True, None

    def consume(self, ip_address, user_agent=None, mac_address=None):
        """Consomme une utilisation du ticket"""
        valid, error = self.is_valid()
        if not valid:
            return False, error

        self.uses_count += 1
        use = TicketUse(
            ticket_id   = self.id,
            ip_address  = ip_address,
            user_agent  = user_agent[:255] if user_agent else None,
            mac_address = mac_address
        )
        db.session.add(use)
        db.session.commit()
        return True, None

    @property
    def status(self):
        """Statut human-readable"""
        if not self.is_active:
            return 'disabled'
        if datetime.utcnow() > self.expires_at:
            return 'expired'
        if self.uses_count >= self.max_uses:
            return 'consumed'
        return 'active'

    @property
    def uses_remaining(self):
        return max(0, self.max_uses - self.uses_count)

    @property
    def duration_str(self):
        m = self.duration_minutes
        if m < 60:        return f'{m} min'
        if m % 60 == 0:   return f'{m // 60} h'
        return f'{m // 60}h{m % 60}'

    def format_code(self):
        """Formate le code en groupes lisibles : AB12-CD34"""
        c = self.code
        return c[:4] + '-' + c[4:]

    def to_dict(self):
        return {
            'id':               self.id,
            'code':             self.format_code(),
            'description':      self.description,
            'duration_minutes': self.duration_minutes,
            'duration_str':     self.duration_str,
            'bandwidth_kbps':   self.bandwidth_kbps,
            'max_uses':         self.max_uses,
            'uses_count':       self.uses_count,
            'uses_remaining':   self.uses_remaining,
            'status':           self.status,
            'expires_at':       self.expires_at.isoformat(),
            'created_at':       self.created_at.isoformat(),
        }

    def __repr__(self):
        return f'<Ticket {self.code} {self.status}>'


class TicketUse(db.Model):
    __tablename__ = 'ticket_uses'

    id          = db.Column(db.Integer, primary_key=True)
    ticket_id   = db.Column(db.Integer, db.ForeignKey('tickets.id'), nullable=False)
    ip_address  = db.Column(db.String(45), nullable=False)
    mac_address = db.Column(db.String(17))
    used_at     = db.Column(db.DateTime, default=datetime.utcnow)
    user_agent  = db.Column(db.String(255))
