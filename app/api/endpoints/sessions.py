"""
API · Sessions actives
"""

from flask_restx import Namespace, Resource, fields
from flask_jwt_extended import jwt_required, get_jwt
from datetime import datetime

from app import db
from app.models.session import Session

ns = Namespace('sessions', description='Sessions réseau')

session_model = ns.model('Session', {
    'id':              fields.Integer,
    'user_id':         fields.Integer,
    'username':        fields.String,
    'ip_address':      fields.String,
    'mac_address':     fields.String,
    'connected_at':    fields.DateTime,
    'disconnected_at': fields.DateTime,
    'duration_seconds':fields.Integer,
    'is_active':       fields.Boolean,
})


def admin_required():
    claims = get_jwt()
    if claims.get('role') not in ['admin', 'staff']:
        return {'error': 'forbidden'}, 403
    return None


def serialize_session(s):
    return {
        'id':              s.id,
        'user_id':         s.user_id,
        'username':        s.user.username if s.user else None,
        'ip_address':      s.ip_address,
        'mac_address':     s.mac_address,
        'connected_at':    s.connected_at.isoformat() if s.connected_at else None,
        'disconnected_at': s.disconnected_at.isoformat() if s.disconnected_at else None,
        'duration_seconds':s.duration_seconds,
        'is_active':       s.is_active,
    }


@ns.route('')
class SessionList(Resource):
    @ns.doc('list_sessions')
    @jwt_required()
    @ns.response(200, 'Liste des sessions')
    def get(self):
        """Liste les sessions (toutes ou actives uniquement)"""
        err = admin_required()
        if err: return err
        active_only = ns.parser().add_argument('active', type=bool,
                                               location='args').parse_args().get('active')
        query = Session.query
        if active_only:
            query = query.filter_by(is_active=True)
        sessions = query.order_by(Session.connected_at.desc()).limit(200).all()
        return [serialize_session(s) for s in sessions]


@ns.route('/active')
class ActiveSessions(Resource):
    @ns.doc('active_sessions')
    @jwt_required()
    def get(self):
        """Sessions actuellement actives"""
        err = admin_required()
        if err: return err
        sessions = Session.query.filter_by(is_active=True)\
            .order_by(Session.connected_at.desc()).all()
        return [serialize_session(s) for s in sessions]


@ns.route('/<int:session_id>/kick')
@ns.param('session_id', 'ID de la session')
class KickSession(Resource):
    @ns.doc('kick_session')
    @jwt_required()
    @ns.response(200, 'Session fermée')
    @ns.response(404, 'Session non trouvée')
    def post(self, session_id):
        """Force la déconnexion d'une session"""
        err = admin_required()
        if err: return err
        s = Session.query.get(session_id)
        if not s:
            return {'error': 'not_found'}, 404
        if s.is_active:
            s.close()
            db.session.commit()
        return {'message': f'Session {session_id} fermée'}
