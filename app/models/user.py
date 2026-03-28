# app/models/user.py
from datetime import datetime
from app import db
import bcrypt

class User(db.Model):
    __tablename__ = 'users'

    id            = db.Column(db.Integer,     primary_key=True)
    username      = db.Column(db.String(50),  unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    email         = db.Column(db.String(100))
    full_name     = db.Column(db.String(100))
    role          = db.Column(
                       db.Enum('guest','student','staff','admin'),
                       default='guest', nullable=False)
    is_active     = db.Column(db.Boolean, default=True, nullable=False)
    created_at    = db.Column(db.DateTime, default=datetime.utcnow)
    last_login    = db.Column(db.DateTime, nullable=True)

    # Relation : un user a plusieurs sessions
    sessions = db.relationship('Session', backref='user', lazy='dynamic')

    def set_password(self, plain_password: str):
        """Hashe et stocke le mot de passe avec bcrypt"""
        salt = bcrypt.gensalt(rounds=12)
        self.password_hash = bcrypt.hashpw(
            plain_password.encode('utf-8'), salt
        ).decode('utf-8')

    def check_password(self, plain_password: str) -> bool:
        """Vérifie un mot de passe contre le hash stocké"""
        return bcrypt.checkpw(
            plain_password.encode('utf-8'),
            self.password_hash.encode('utf-8')
        )

    def to_dict(self) -> dict:
        """Sérialise l'objet pour l'API admin"""
        return {
            'id':         self.id,
            'username':   self.username,
            'email':      self.email,
            'full_name':  self.full_name,
            'role':       self.role,
            'is_active':  self.is_active,
            'created_at': self.created_at.isoformat(),
            'last_login': self.last_login.isoformat() if self.last_login else None,
        }

    def __repr__(self):
        return f'<User {self.username} ({self.role})>'
