# app/__init__.py
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from config.settings import Config

# Extensions Flask — instanciées ici, initialisées dans create_app()
db      = SQLAlchemy()
csrf    = CSRFProtect()
limiter = Limiter(key_func=get_remote_address,
                  storage_uri="memory://")

def create_app() -> Flask:
    """
    Factory pattern : crée et configure l'application Flask.
    Ce pattern permet d'avoir plusieurs configs (test, prod, dev).
    """
    app = Flask(__name__,
                template_folder='templates',
                static_folder='static')

    app.config.from_object(Config)

    # Initialise les extensions avec l'app
    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    # Enregistre les blueprints (groupes de routes)
    from app.routes.auth  import auth_bp
    from app.routes.admin import admin_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp, url_prefix='/admin')

    # Crée les tables si elles n'existent pas
    with app.app_context():
        from app.models.user    import User
        from app.models.session import Session
        from app.models.log     import Log
        db.create_all()

    return app
