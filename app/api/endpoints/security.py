"""
API · Sécurité (firewall + IDS)
"""

from flask_restx import Namespace, Resource, fields
from flask_jwt_extended import jwt_required, get_jwt

from app.services.firewall          import firewall
from app.services.intrusion_detector import ids

ns = Namespace('security', description='Firewall et IDS')

block_model = ns.model('BlockRequest', {
    'ip':     fields.String(required=True, example='192.168.1.99'),
    'reason': fields.String(example='Activité suspecte'),
})


def admin_required():
    if get_jwt().get('role') != 'admin':
        return {'error': 'forbidden'}, 403
    return None


@ns.route('/firewall/rules')
class FirewallRules(Resource):
    @ns.doc('list_rules')
    @jwt_required()
    def get(self):
        """Liste toutes les règles firewall"""
        err = admin_required()
        if err: return err
        return {
            'stats': firewall.stats(),
            'rules': firewall.list_rules(),
        }


@ns.route('/firewall/block')
class BlockIP(Resource):
    @ns.doc('block_ip')
    @ns.expect(block_model, validate=True)
    @jwt_required()
    def post(self):
        """Bloque une IP via le firewall"""
        err = admin_required()
        if err: return err
        data = ns.payload
        rule = firewall.block(data['ip'], reason=data.get('reason', 'API'))
        return {'message': f'IP {data["ip"]} bloquée', 'rule': rule.to_dict()}, 201


@ns.route('/firewall/unblock/<path:ip>')
class UnblockIP(Resource):
    @ns.doc('unblock_ip')
    @jwt_required()
    def delete(self, ip):
        """Retire une règle firewall"""
        err = admin_required()
        if err: return err
        ok = firewall.revoke(ip)
        if not ok:
            return {'error': 'not_found'}, 404
        return {'message': f'Règle pour {ip} supprimée'}


@ns.route('/threats')
class Threats(Resource):
    @ns.doc('list_threats')
    @jwt_required()
    def get(self):
        """Liste des menaces détectées par l'IDS"""
        err = admin_required()
        if err: return err
        return {
            'stats':   ids.stats(),
            'threats': ids.get_threats(limit=100),
        }
