from datetime import datetime
from app import db

class FirewallRule(db.Model):
    __tablename__ = 'firewall_rules'

    id         = db.Column(db.Integer, primary_key=True)
    source_ip  = db.Column(db.String(45), unique=True, nullable=False, index=True)
    action     = db.Column(db.Enum('ACCEPT','DROP','REJECT'), nullable=False)
    reason     = db.Column(db.String(255))
    username   = db.Column(db.String(50))
    hit_count  = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_iptables(self):
        if self.action == 'ACCEPT':
            return [
                f"iptables -t mangle -A PREROUTING -s {self.source_ip} -j MARK --set-mark 1",
                f"iptables -A FORWARD -s {self.source_ip} -j ACCEPT"
            ]
        elif self.action == 'DROP':
            return [
                f"iptables -A INPUT -s {self.source_ip} -j DROP",
                f"iptables -A FORWARD -s {self.source_ip} -j DROP"
            ]
        return [f"iptables -A INPUT -s {self.source_ip} -j REJECT --reject-with icmp-host-prohibited"]

    def to_dict(self):
        return {
            'id':         self.id,
            'source_ip':  self.source_ip,
            'action':     self.action,
            'reason':     self.reason,
            'user':       self.username,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'hit_count':  self.hit_count,
            'iptables':   self.to_iptables(),
        }
