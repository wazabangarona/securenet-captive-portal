"""
API · Tickets QR
"""

from flask_restx import Namespace, Resource, fields
from flask_jwt_extended import jwt_required, get_jwt, get_jwt_identity

from app import db
from app.models.ticket import Ticket

ns = Namespace('tickets', description='Tickets d\'accès invité')

ticket_model = ns.model('Ticket', {
    'id':               fields.Integer,
    'code':             fields.String,
    'description':      fields.String,
    'duration_minutes': fields.Integer,
    'bandwidth_kbps':   fields.Integer,
    'max_uses':         fields.Integer,
    'uses_count':       fields.Integer,
    'uses_remaining':   fields.Integer,
    'status':           fields.String,
    'expires_at':       fields.DateTime,
})

create_ticket_model = ns.model('TicketCreate', {
    'duration_minutes': fields.Integer(required=True, example=60),
    'bandwidth_kbps':   fields.Integer(example=512),
    'max_uses':         fields.Integer(example=1),
    'description':      fields.String(example='Conférence du 12/06'),
    'valid_for_days':   fields.Integer(example=7),
})


def admin_required():
    if get_jwt().get('role') != 'admin':
        return {'error': 'forbidden'}, 403
    return None


@ns.route('')
class TicketList(Resource):
    @ns.doc('list_tickets')
    @jwt_required()
    def get(self):
        """Liste tous les tickets"""
        err = admin_required()
        if err: return err
        tickets = Ticket.query.order_by(Ticket.created_at.desc()).limit(200).all()
        return [t.to_dict() for t in tickets]

    @ns.doc('create_ticket')
    @ns.expect(create_ticket_model, validate=True)
    @jwt_required()
    @ns.response(201, 'Ticket créé')
    def post(self):
        """Crée un nouveau ticket"""
        err = admin_required()
        if err: return err

        data = ns.payload
        ticket = Ticket.create_new(
            duration_minutes=data['duration_minutes'],
            bandwidth_kbps=data.get('bandwidth_kbps', 512),
            max_uses=data.get('max_uses', 1),
            description=data.get('description'),
            created_by=int(get_jwt_identity()),
            valid_for_days=data.get('valid_for_days', 7),
        )
        return ticket.to_dict(), 201


@ns.route('/<int:ticket_id>')
@ns.param('ticket_id', 'ID du ticket')
class TicketDetail(Resource):
    @ns.doc('get_ticket')
    @jwt_required()
    def get(self, ticket_id):
        """Détail d'un ticket"""
        err = admin_required()
        if err: return err
        ticket = Ticket.query.get(ticket_id)
        if not ticket:
            return {'error': 'not_found'}, 404
        return ticket.to_dict()

    @ns.doc('delete_ticket')
    @jwt_required()
    @ns.response(204, 'Ticket supprimé')
    def delete(self, ticket_id):
        """Supprime un ticket"""
        err = admin_required()
        if err: return err
        ticket = Ticket.query.get(ticket_id)
        if not ticket:
            return {'error': 'not_found'}, 404
        db.session.delete(ticket)
        db.session.commit()
        return '', 204
