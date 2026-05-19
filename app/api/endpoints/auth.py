"""
API · Authentification JWT
"""

from flask_restx import Namespace, Resource, fields
from flask_jwt_extended import (
    create_access_token, create_refresh_token,
    jwt_required, get_jwt_identity, get_jwt
)
from flask import request
from datetime import datetime

from app import db
from app.models.user import User
from app.models.log  import Log

ns = Namespace('auth', description='Authentification JWT')

# ── Modèles de doc Swagger ────────────────────────────────────

login_model = ns.model('LoginRequest', {
    'username': fields.String(required=True, example='admin',
                              description='Identifiant utilisateur'),
    'password': fields.String(required=True, example='Admin@2025!',
                              description='Mot de passe'),
    'totp_code': fields.String(required=False, example='123456',
                               description='Code TOTP (si 2FA activée)'),
})

token_model = ns.model('TokenResponse', {
    'access_token':  fields.String(description='Token JWT, valide 1h'),
    'refresh_token': fields.String(description='Token de refresh, valide 30j'),
    'token_type':    fields.String(example='Bearer'),
    'expires_in':    fields.Integer(example=3600),
    'user':          fields.Raw(description='Infos utilisateur'),
})

error_model = ns.model('Error', {
    'error':   fields.String(example='invalid_credentials'),
    'message': fields.String(example='Identifiants incorrects'),
})


# ── Token blacklist (en mémoire pour l'exemple) ───────────────
_blacklisted_tokens = set()

def is_token_revoked(jti):
    return jti in _blacklisted_tokens

def revoke_token(jti):
    _blacklisted_tokens.add(jti)


# ── Endpoints ─────────────────────────────────────────────────

@ns.route('/login')
class Login(Resource):
    @ns.doc('login', security=None)
    @ns.expect(login_model, validate=True)
    @ns.response(200, 'Succès', token_model)
    @ns.response(401, 'Identifiants incorrects', error_model)
    def post(self):
        """Authentification et obtention d'un token JWT"""
        data = ns.payload
        username = data.get('username', '').strip().lower()
        password = data.get('password', '')
        totp_code = data.get('totp_code', '').strip()

        user = User.query.filter_by(username=username, is_active=True).first()
        if not user or not user.check_password(password):
            log = Log(ip_address=request.remote_addr,
                      action='api_login_failed',
                      details=f'username: {username}')
            db.session.add(log)
            db.session.commit()
            return {'error': 'invalid_credentials',
                    'message': 'Identifiants incorrects'}, 401

        # Vérif 2FA si activée
        if user.totp_enabled:
            if not totp_code:
                return {'error': '2fa_required',
                        'message': 'Code TOTP requis'}, 401
            if not user.verify_totp(totp_code):
                log = Log(user_id=user.id, ip_address=request.remote_addr,
                          action='api_2fa_failed', details='API')
                db.session.add(log)
                db.session.commit()
                return {'error': 'invalid_totp',
                        'message': 'Code TOTP incorrect'}, 401

        # Génère les tokens
        access  = create_access_token(identity=str(user.id),
                                      additional_claims={
                                          'role': user.role,
                                          'username': user.username
                                      })
        refresh = create_refresh_token(identity=str(user.id))

        user.last_login = datetime.utcnow()
        log = Log(user_id=user.id, ip_address=request.remote_addr,
                  action='api_login_success', details='JWT issued')
        db.session.add(log)
        db.session.commit()

        return {
            'access_token':  access,
            'refresh_token': refresh,
            'token_type':    'Bearer',
            'expires_in':    3600,
            'user':          user.to_dict(),
        }


@ns.route('/refresh')
class Refresh(Resource):
    @ns.doc('refresh')
    @jwt_required(refresh=True)
    @ns.response(200, 'Nouveau token émis')
    @ns.response(401, 'Refresh token invalide')
    def post(self):
        """Renouvelle un access token via un refresh token"""
        identity = get_jwt_identity()
        user = User.query.get(int(identity))
        if not user or not user.is_active:
            return {'error': 'user_inactive'}, 401

        new_access = create_access_token(
            identity=str(user.id),
            additional_claims={'role': user.role, 'username': user.username}
        )
        return {
            'access_token': new_access,
            'token_type':   'Bearer',
            'expires_in':   3600,
        }


@ns.route('/logout')
class Logout(Resource):
    @ns.doc('logout')
    @jwt_required()
    @ns.response(200, 'Token révoqué')
    def post(self):
        """Révoque le token JWT actuel"""
        jti = get_jwt()['jti']
        revoke_token(jti)
        return {'message': 'Token révoqué avec succès'}


@ns.route('/me')
class Me(Resource):
    @ns.doc('me')
    @jwt_required()
    @ns.response(200, 'Informations utilisateur')
    def get(self):
        """Retourne les infos de l'utilisateur authentifié"""
        identity = get_jwt_identity()
        user = User.query.get(int(identity))
        if not user:
            return {'error': 'user_not_found'}, 404
        return user.to_dict()
