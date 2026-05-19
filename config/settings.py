import os
from urllib.parse import quote_plus
from dotenv import load_dotenv

# Chemin explicite — fonctionne peu importe d'où on lance l'app
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(BASE_DIR, '.env'))

class Config:
    # ── Flask ──────────────────────────────────────────
    SECRET_KEY = os.getenv('FLASK_SECRET_KEY', 'dev-key')
    DEBUG      = os.getenv('FLASK_DEBUG', 'false').lower() == 'true'

    # ── Base de données ────────────────────────────────
    DB_HOST = os.getenv('DB_HOST', '127.0.0.1')
    DB_PORT = os.getenv('DB_PORT', '3306')
    DB_NAME = os.getenv('DB_NAME', 'captive_portal')
    DB_USER = os.getenv('DB_USER', 'portal_user')
    DB_PASS = os.getenv('DB_PASSWORD', '')

    SQLALCHEMY_DATABASE_URI = (
        f"mysql+pymysql://{DB_USER}:{quote_plus(DB_PASS)}"
        f"@{DB_HOST}:{DB_PORT}/{DB_NAME}?charset=utf8mb4"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        'pool_recycle': 280,
        'pool_pre_ping': True,
    }

    # ── RADIUS ─────────────────────────────────────────
    RADIUS_HOST   = os.getenv('RADIUS_HOST', '127.0.0.1')
    RADIUS_PORT   = int(os.getenv('RADIUS_PORT', '1812'))
    RADIUS_SECRET = os.getenv('RADIUS_SECRET', '').encode()

    # ── Sécurité ───────────────────────────────────────
    SESSION_COOKIE_HTTPONLY  = True
    SESSION_COOKIE_SAMESITE  = 'Lax'
    PERMANENT_SESSION_LIFETIME = 3600

    MAX_LOGIN_ATTEMPTS = 5
    LOCKOUT_DURATION   = 300

    # ── JWT API ────────────────────────────────────────
    JWT_SECRET_KEY            = os.getenv('JWT_SECRET_KEY', SECRET_KEY)
    JWT_ACCESS_TOKEN_EXPIRES  = 3600        # 1 heure
    JWT_REFRESH_TOKEN_EXPIRES = 30 * 86400  # 30 jours
    JWT_BLACKLIST_ENABLED     = True
    JWT_BLACKLIST_TOKEN_CHECKS = ['access', 'refresh']
