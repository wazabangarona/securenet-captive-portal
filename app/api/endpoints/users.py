"""
API · Gestion des utilisateurs
"""

from flask_restx import Namespace, Resource, fields
from flask_jwt_extended import jwt_required, get_jwt
from flask import request

from app import db
from app.models.user import User

ns = Namespace('users', description='Gestion des utilisateurs')

user_model = ns.model('User', {
    'id':         fields.Integer(readonly=True),
    'username':   fields.String(required=True),
    'email':      fields.String,
    'full_name':  fields.String,
    'role':       fields.String(enum=['guest','student','staff','admin']),
    'is_active':  fields.Boolean,
    'totp_enabled': fields.Boolean(readonly=True),
    'created_at': fields.DateTime(readonly=True),
    'last_login': fields.DateTime(readonly=True),
})

create_model = ns.model('UserCreate', {
    'username':  fields.String(required=True, example='etudiant05'),
    'password':  fields.String(required=True, example='SecurePass@123'),
    'email':     fields.String(example='etudiant05@campus.sn'),
    'full_name': fields.String(example='Jean Dupont'),
    'role':      fields.String(example='student',
                  enum=['guest','student','staff','admin']),
})


def admin_required():
    claims = get_jwt()
    if claims.get('role') != 'admin':
        return {'error': 'forbidden',
                'message': 'Accès admin requis'}, 403
    return None


@ns.route('')
class UserList(Resource):
    @ns.doc('list_users')
    @jwt_required()
    @ns.marshal_list_with(user_model)
    def get(self):
        """Liste tous les utilisateurs (admin uniquement)"""
        err = admin_required()
        if err: return err
        role_filter = request.args.get('role')
        query = User.query
        if role_filter:
            query = query.filter_by(role=role_filter)
        return [u.to_dict() for u in query.order_by(User.created_at.desc()).all()]

    @ns.doc('create_user')
    @ns.expect(create_model, validate=True)
    @jwt_required()
    @ns.response(201, 'Utilisateur créé')
    @ns.response(409, 'Username déjà pris')
    def post(self):
        """Crée un nouvel utilisateur (admin uniquement)"""
        err = admin_required()
        if err: return err

        data = ns.payload
        username = data['username'].strip().lower()

        if User.query.filter_by(username=username).first():
            return {'error': 'username_taken',
                    'message': f'Username {username} déjà utilisé'}, 409

        user = User(
            username  = username,
            email     = data.get('email'),
            full_name = data.get('full_name'),
            role      = data.get('role', 'guest'),
        )
        user.set_password(data['password'])
        db.session.add(user)
        db.session.commit()
        return user.to_dict(), 201


@ns.route('/<int:user_id>')
@ns.param('user_id', 'ID de l\'utilisateur')
class UserDetail(Resource):
    @ns.doc('get_user')
    @jwt_required()
    @ns.response(200, 'Succès', user_model)
    @ns.response(404, 'Non trouvé')
    def get(self, user_id):
        """Détail d'un utilisateur"""
        err = admin_required()
        if err: return err
        user = User.query.get(user_id)
        if not user:
            return {'error': 'not_found'}, 404
        return user.to_dict()

    @ns.doc('delete_user')
    @jwt_required()
    @ns.response(204, 'Utilisateur supprimé')
    def delete(self, user_id):
        """Supprime un utilisateur (désactive)"""
        err = admin_required()
        if err: return err
        user = User.query.get(user_id)
        if not user:
            return {'error': 'not_found'}, 404
        user.is_active = False
        db.session.commit()
        return '', 204
