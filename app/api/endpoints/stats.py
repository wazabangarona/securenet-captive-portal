"""
API · Statistiques globales
"""

from flask_restx import Namespace, Resource
from flask_jwt_extended import jwt_required
from datetime import datetime, timedelta
from sqlalchemy import func

from app import db
from app.models.user    import User
from app.models.session import Session
from app.models.log     import Log
from app.models.ticket  import Ticket

ns = Namespace('stats', description='Statistiques globales')


@ns.route('/overview')
class Overview(Resource):
    @ns.doc('overview')
    @jwt_required()
    def get(self):
        """Vue d'ensemble du système"""
        depuis_24h = datetime.utcnow() - timedelta(hours=24)
        depuis_7j  = datetime.utcnow() - timedelta(days=7)

        return {
            'users': {
                'total':       User.query.count(),
                'active':      User.query.filter_by(is_active=True).count(),
                'with_2fa':    User.query.filter_by(totp_enabled=True).count(),
                'new_7d':      User.query.filter(User.created_at >= depuis_7j).count(),
            },
            'sessions': {
                'active':      Session.query.filter_by(is_active=True).count(),
                'total':       Session.query.count(),
                'today':       Session.query.filter(Session.connected_at >= depuis_24h).count(),
            },
            'tickets': {
                'total':       Ticket.query.count(),
                'active':      Ticket.query.filter_by(is_active=True).count(),
            },
            'security': {
                'failed_logins_24h':  Log.query.filter(
                                          Log.action == 'login_failed',
                                          Log.timestamp >= depuis_24h
                                      ).count(),
                'successful_logins_24h': Log.query.filter(
                                          Log.action == 'login_success',
                                          Log.timestamp >= depuis_24h
                                      ).count(),
            },
            'timestamp': datetime.utcnow().isoformat(),
        }


@ns.route('/users-by-role')
class UsersByRole(Resource):
    @ns.doc('users_by_role')
    @jwt_required()
    def get(self):
        """Répartition des utilisateurs par rôle"""
        rows = db.session.query(User.role, func.count(User.id))\
            .group_by(User.role).all()
        return [{'role': r[0], 'count': r[1]} for r in rows]


@ns.route('/hourly-activity')
class HourlyActivity(Resource):
    @ns.doc('hourly_activity')
    @jwt_required()
    def get(self):
        """Activité par heure sur les dernières 24h"""
        now = datetime.utcnow()
        data = []
        for i in range(23, -1, -1):
            start = now - timedelta(hours=i+1)
            end = now - timedelta(hours=i)
            data.append({
                'hour':    end.strftime('%H:00'),
                'success': Log.query.filter(
                    Log.action == 'login_success',
                    Log.timestamp >= start, Log.timestamp < end).count(),
                'failed':  Log.query.filter(
                    Log.action == 'login_failed',
                    Log.timestamp >= start, Log.timestamp < end).count(),
            })
        return data
@ns.route('/behavior/<int:user_id>')
@ns.param('user_id', 'ID utilisateur')
class UserBehavior(Resource):
    @ns.doc('user_behavior')
    @jwt_required()
    def get(self, user_id):
        """Analyse comportementale d'un utilisateur"""
        from app.models.user import User
        from app.services.behavior_analyzer import analyzer
        user = User.query.get(user_id)
        if not user:
            return {'error': 'not_found'}, 404
        return analyzer.analyze_user(user)


@ns.route('/behavior/system')
class SystemBehavior(Resource):
    @ns.doc('system_behavior')
    @jwt_required()
    def get(self):
        """Vue d'ensemble du comportement système"""
        from app.services.behavior_analyzer import analyzer
        return analyzer.system_overview()
