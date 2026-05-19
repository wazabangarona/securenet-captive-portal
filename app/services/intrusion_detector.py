"""
═══════════════════════════════════════════════════════════════════════════════
 SecureNet — IDS (Intrusion Detection System)
═══════════════════════════════════════════════════════════════════════════════

Détecte des patterns suspects en temps réel en analysant la base de logs.
Persistance via MySQL — survit aux reloads Flask.
"""

import threading
from collections import defaultdict
from datetime import datetime, timedelta


class ThreatLevel:
    LOW      = 'low'
    MEDIUM   = 'medium'
    HIGH     = 'high'
    CRITICAL = 'critical'


class IntrusionDetector:
    """
    IDS basé sur l'analyse des logs en base de données.
    Cette approche garantit la persistance entre les reloads Flask.
    """

    BRUTE_FORCE_WINDOW = timedelta(minutes=5)
    BRUTE_FORCE_THRESHOLD_MED  = 5
    BRUTE_FORCE_THRESHOLD_HIGH = 10
    SHARING_THRESHOLD = 5

    def __init__(self):
        self._lock = threading.Lock()
        # Cache en mémoire pour les menaces actives détectées
        self._active_threats = []

    def _count_recent_failures(self, ip):
        """Compte les échecs récents depuis cette IP en base"""
        from app.models.log import Log
        cutoff = datetime.utcnow() - self.BRUTE_FORCE_WINDOW
        return Log.query.filter(
            Log.action == Log.LOGIN_FAILED,
            Log.ip_address == ip,
            Log.timestamp >= cutoff
        ).count()

    def _count_distinct_users(self, ip):
        """Compte les usernames distincts tentés depuis cette IP"""
        from app import db
        from app.models.log import Log
        cutoff = datetime.utcnow() - self.BRUTE_FORCE_WINDOW
        rows = db.session.query(Log.details).filter(
            Log.action == Log.LOGIN_FAILED,
            Log.ip_address == ip,
            Log.timestamp >= cutoff
        ).all()
        # Extrait les usernames depuis details
        users = set()
        for row in rows:
            if row[0] and ':' in row[0]:
                users.add(row[0].split(':')[-1].strip())
        return len(users)

    def record_login_failure(self, ip, username):
        """
        Évalue la menace après un échec.
        L'échec lui-même est enregistré en base par la route login (Log).
        On compte les échecs déjà en base + celui qui vient juste d'être loggé.
        """
        with self._lock:
            recent = self._count_recent_failures(ip)

            if recent >= self.BRUTE_FORCE_THRESHOLD_HIGH:
                self._add_threat('BRUTE_FORCE', ThreatLevel.HIGH, ip,
                                 f'{recent} échecs en 5 min')
                return ('block', f'Trop d\'échecs ({recent})')

            elif recent >= self.BRUTE_FORCE_THRESHOLD_MED:
                self._add_threat('BRUTE_FORCE', ThreatLevel.MEDIUM, ip,
                                 f'{recent} échecs en 5 min')
                return ('slow', None)

            users = self._count_distinct_users(ip)
            if users >= 3:
                self._add_threat('ACCOUNT_STUFFING', ThreatLevel.MEDIUM, ip,
                                 f'{users} comptes tentés')

            return ('ok', None)

    def record_login_success(self, ip, username):
        """Enregistre une connexion réussie pour détecter credential sharing"""
        from app import db
        from app.models.log import Log
        with self._lock:
            cutoff = datetime.utcnow() - timedelta(hours=2)
            from app.models.user import User
            user = User.query.filter_by(username=username).first()
            if not user:
                return

            distinct_ips = db.session.query(Log.ip_address).filter(
                Log.action == Log.LOGIN_SUCCESS,
                Log.user_id == user.id,
                Log.timestamp >= cutoff
            ).distinct().count()

            if distinct_ips >= self.SHARING_THRESHOLD:
                self._add_threat('CREDENTIAL_SHARING', ThreatLevel.MEDIUM,
                                 username,
                                 f'{username} utilisé sur {distinct_ips} IPs')

    def get_threats(self, level=None, limit=50):
        """Retourne les menaces détectées récemment"""
        with self._lock:
            threats = self._active_threats[-limit:][::-1]
            if level:
                threats = [t for t in threats if t['level'] == level]
            return threats

    def stats(self):
        """Stats live basées sur la base de données"""
        from app.models.log import Log
        cutoff_24h = datetime.utcnow() - timedelta(hours=24)
        cutoff_5min = datetime.utcnow() - timedelta(minutes=5)

        total_fails = Log.query.filter(
            Log.action == Log.LOGIN_FAILED,
            Log.timestamp >= cutoff_24h
        ).count()

        recent_fails = Log.query.filter(
            Log.action == Log.LOGIN_FAILED,
            Log.timestamp >= cutoff_5min
        ).count()

        with self._lock:
            return {
                'total_threats': len(self._active_threats),
                'critical':      sum(1 for t in self._active_threats if t['level'] == ThreatLevel.CRITICAL),
                'high':          sum(1 for t in self._active_threats if t['level'] == ThreatLevel.HIGH),
                'medium':        sum(1 for t in self._active_threats if t['level'] == ThreatLevel.MEDIUM),
                'tracked_ips':   0,  # calculé dynamiquement
                'unresolved':    len(self._active_threats),
                'fails_24h':     total_fails,
                'fails_5min':    recent_fails,
            }

    def clear_history(self):
        with self._lock:
            self._active_threats.clear()

    def _add_threat(self, threat_type, level, source, details):
        # Évite les doublons : si la même menace existe dans les 30 dernières secondes, on skip
        cutoff = datetime.utcnow() - timedelta(seconds=30)
        for existing in self._active_threats[-20:]:
            if (existing['type'] == threat_type
                and existing['source'] == source
                and existing['_dt'] > cutoff):
                # Met juste à jour les détails
                existing['details'] = details
                existing['_dt'] = datetime.utcnow()
                existing['timestamp'] = datetime.utcnow().isoformat()
                return

        threat = {
            'type':      threat_type,
            'level':     level,
            'source':    source,
            'details':   details,
            'timestamp': datetime.utcnow().isoformat(),
            'resolved':  False,
            '_dt':       datetime.utcnow(),
        }
        self._active_threats.append(threat)
        if len(self._active_threats) > 1000:
            self._active_threats = self._active_threats[-1000:]


# ── Instance globale ───────────────────────────────────────────
ids = IntrusionDetector()
