"""
SecureNet — Firewall (persiste en BDD)
"""

import threading
from datetime import datetime


class FirewallService:
    """
    Service firewall persiste en BDD.
    Les regles survivent aux reloads Flask.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._history = []

    def authorize(self, ip, user=None, reason='User authenticated'):
        from app import db
        from app.models.firewall_rule import FirewallRule
        with self._lock:
            rule = FirewallRule.query.filter_by(source_ip=ip).first()
            if rule:
                rule.action = 'ACCEPT'
                rule.reason = reason
                rule.username = user
            else:
                rule = FirewallRule(source_ip=ip, action='ACCEPT',
                                    reason=reason, username=user)
                db.session.add(rule)
            db.session.commit()
            self._log('AUTHORIZE', ip, reason)
            return rule

    def block(self, ip, reason='Blocked by admin'):
        from app import db
        from app.models.firewall_rule import FirewallRule
        with self._lock:
            rule = FirewallRule.query.filter_by(source_ip=ip).first()
            if rule:
                rule.action = 'DROP'
                rule.reason = reason
            else:
                rule = FirewallRule(source_ip=ip, action='DROP', reason=reason)
                db.session.add(rule)
            db.session.commit()
            self._log('BLOCK', ip, reason)
            return rule

    def revoke(self, ip):
        from app import db
        from app.models.firewall_rule import FirewallRule
        with self._lock:
            rule = FirewallRule.query.filter_by(source_ip=ip).first()
            if rule:
                old_action = rule.action
                db.session.delete(rule)
                db.session.commit()
                self._log('REVOKE', ip, f'Removed {old_action}')
                return True
            return False

    def is_authorized(self, ip):
        from app import db
        from app.models.firewall_rule import FirewallRule
        rule = FirewallRule.query.filter_by(source_ip=ip).first()
        if rule:
            rule.hit_count += 1
            db.session.commit()
            return rule.action == 'ACCEPT'
        return False

    def is_blocked(self, ip):
        from app.models.firewall_rule import FirewallRule
        rule = FirewallRule.query.filter_by(source_ip=ip).first()
        return rule is not None and rule.action == 'DROP'

    def list_rules(self):
        from app.models.firewall_rule import FirewallRule
        return [r.to_dict() for r in FirewallRule.query.order_by(
            FirewallRule.created_at.desc()).all()]

    def list_authorized(self):
        from app.models.firewall_rule import FirewallRule
        return [r.to_dict() for r in FirewallRule.query.filter_by(action='ACCEPT').all()]

    def list_blocked(self):
        from app.models.firewall_rule import FirewallRule
        return [r.to_dict() for r in FirewallRule.query.filter_by(action='DROP').all()]

    def stats(self):
        from app.models.firewall_rule import FirewallRule
        from sqlalchemy import func
        from app import db

        total = FirewallRule.query.count()
        accepted = FirewallRule.query.filter_by(action='ACCEPT').count()
        blocked = FirewallRule.query.filter_by(action='DROP').count()
        total_hits = db.session.query(func.coalesce(func.sum(FirewallRule.hit_count), 0)).scalar()

        return {
            'total_rules':     total,
            'authorized':      accepted,
            'blocked':         blocked,
            'total_hits':      int(total_hits or 0),
            'history_entries': len(self._history),
            'mode':            'SIMULATION (DB-persisted)',
        }

    def get_history(self, limit=50):
        with self._lock:
            return self._history[-limit:][::-1]

    def _log(self, action, ip, details):
        self._history.append({
            'timestamp': datetime.utcnow().isoformat(),
            'action':    action,
            'ip':        ip,
            'details':   details,
        })
        if len(self._history) > 500:
            self._history = self._history[-500:]


# Instance globale
firewall = FirewallService()
