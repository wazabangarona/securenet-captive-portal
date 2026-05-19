from datetime import datetime
from app import db
import bcrypt
import pyotp
import secrets
import json


class User(db.Model):
    __tablename__ = 'users'

    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    totp_secret       = db.Column(db.String(32), nullable=True)
    totp_enabled      = db.Column(db.Boolean, default=False)
    totp_backup_codes = db.Column(db.Text, nullable=True)
    email         = db.Column(db.String(100))
    full_name     = db.Column(db.String(100))
    role          = db.Column(
                       db.Enum('guest','student','staff','admin'),
                       default='guest', nullable=False)
    site_id       = db.Column(db.Integer, db.ForeignKey('sites.id'), nullable=True)
    is_active     = db.Column(db.Boolean, default=True, nullable=False)
    created_at    = db.Column(db.DateTime, default=datetime.utcnow)
    last_login    = db.Column(db.DateTime, nullable=True)

    sessions = db.relationship('Session', backref='user', lazy='dynamic')

    # ── Password ──

    def set_password(self, plain_password):
        salt = bcrypt.gensalt(rounds=12)
        self.password_hash = bcrypt.hashpw(
            plain_password.encode('utf-8'), salt
        ).decode('utf-8')

    def check_password(self, plain_password):
        return bcrypt.checkpw(
            plain_password.encode('utf-8'),
            self.password_hash.encode('utf-8')
        )

    # ── 2FA / TOTP ──

    def generate_totp_secret(self):
        """Génère un nouveau secret TOTP base32 (160 bits = sécurité élevée)"""
        self.totp_secret = pyotp.random_base32()
        return self.totp_secret

    def get_totp_uri(self, issuer='SecureNet'):
        """Retourne l'URI standard otpauth:// à encoder en QR code"""
        if not self.totp_secret:
            return None
        return pyotp.TOTP(self.totp_secret).provisioning_uri(
            name=self.username,
            issuer_name=issuer
        )

    def verify_totp(self, code):
        """Vérifie un code TOTP à 6 chiffres"""
        if not self.totp_secret:
            return False
        totp = pyotp.TOTP(self.totp_secret)
        # valid_window=1 → tolère 30s avant/après pour décalage d'horloge
        return totp.verify(code, valid_window=1)

    def generate_backup_codes(self, count=8):
        """Génère des codes de récupération si l'utilisateur perd son téléphone"""
        codes = [secrets.token_hex(4).upper() for _ in range(count)]
        self.totp_backup_codes = json.dumps([
            bcrypt.hashpw(c.encode(), bcrypt.gensalt(10)).decode()
            for c in codes
        ])
        return codes  # codes en clair retournés UNE FOIS à l'utilisateur

    def verify_backup_code(self, code):
        """Vérifie + consomme un code de récupération (à usage unique)"""
        if not self.totp_backup_codes:
            return False
        hashes = json.loads(self.totp_backup_codes)
        for i, h in enumerate(hashes):
            if bcrypt.checkpw(code.encode(), h.encode()):
                # Code valide → on le supprime
                hashes.pop(i)
                self.totp_backup_codes = json.dumps(hashes)
                return True
        return False

    def disable_2fa(self):
        self.totp_secret = None
        self.totp_enabled = False
        self.totp_backup_codes = None

    # ── Sérialisation ──

    def to_dict(self):
        return {
            'id':           self.id,
            'username':     self.username,
            'email':        self.email,
            'full_name':    self.full_name,
            'role':         self.role,
            'is_active':    self.is_active,
            'totp_enabled': self.totp_enabled,
            'created_at':   self.created_at.isoformat(),
            'last_login':   self.last_login.isoformat() if self.last_login else None,
        }

    def __repr__(self):
        return f'<User {self.username} ({self.role}) 2FA={self.totp_enabled}>'
