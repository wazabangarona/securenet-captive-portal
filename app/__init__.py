from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_jwt_extended import JWTManager
from config.settings import Config

db      = SQLAlchemy()
csrf    = CSRFProtect()
limiter = Limiter(key_func=get_remote_address, storage_uri="memory://")
jwt     = JWTManager()


def create_app() -> Flask:
    app = Flask(__name__,
                template_folder='templates',
                static_folder='static')

    app.config.from_object(Config)

    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    jwt.init_app(app)

    from app.routes.auth    import auth_bp
    from app.routes.admin   import admin_bp
    from app.routes.twofa   import twofa_bp
    from app.routes.tickets import tickets_bp
    from app.routes.sites   import sites_bp
    from app.routes.mobile  import mobile_bp
    from app.api            import api_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp, url_prefix='/admin')
    app.register_blueprint(twofa_bp)
    app.register_blueprint(tickets_bp)
    app.register_blueprint(sites_bp)
    app.register_blueprint(mobile_bp)
    app.register_blueprint(api_bp)

    from app.api.endpoints.auth import is_token_revoked
    @jwt.token_in_blocklist_loader
    def check_blocklist(jwt_header, jwt_payload):
        return is_token_revoked(jwt_payload['jti'])

    with app.app_context():
        from app.models.user          import User
        from app.models.session       import Session
        from app.models.log           import Log
        from app.models.firewall_rule import FirewallRule
        from app.models.ticket        import Ticket, TicketUse
        from app.models.site          import Site
        db.create_all()

    return app
