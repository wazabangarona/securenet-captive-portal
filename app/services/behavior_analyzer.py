"""
═══════════════════════════════════════════════════════════════════════════════
 SecureNet — Behavior Analyzer
═══════════════════════════════════════════════════════════════════════════════

Calcule un score de risque (0-100) par utilisateur basé sur :
  - Régularité des heures de connexion (cohérence horaire)
  - Diversité des IPs (impossible travel detection)
  - Ratio d'échecs récents
  - Patterns de sessions anormaux
  - Diversité des User-Agents (devices)

Sortie :
  - Score global : 0 (sain) → 100 (très suspect)
  - Décomposition : chaque dimension avec sa contribution
"""

from collections import Counter
from datetime import datetime, timedelta
import statistics


class BehaviorAnalyzer:
    """Moteur d'analyse comportementale par utilisateur"""

    # Pondérations (somme = 100)
    WEIGHT_FAILED_RATIO    = 25
    WEIGHT_IP_DIVERSITY    = 20
    WEIGHT_HOUR_CONSISTENCY = 15
    WEIGHT_DEVICE_DIVERSITY = 15
    WEIGHT_SESSION_PATTERN  = 15
    WEIGHT_IMPOSSIBLE_TRAVEL = 10

    @classmethod
    def analyze_user(cls, user):
        """
        Analyse complète d'un utilisateur.
        Retourne dict avec score 0-100 + décomposition + verdict.
        """
        from app.models.log     import Log
        from app.models.session import Session

        depuis_30j = datetime.utcnow() - timedelta(days=30)
        depuis_24h = datetime.utcnow() - timedelta(hours=24)

        # Tous les logs de cet user sur 30 jours
        logs = Log.query.filter(
            Log.user_id == user.id,
            Log.timestamp >= depuis_30j
        ).all()

        # Sessions de l'user
        sessions = Session.query.filter(
            Session.user_id == user.id,
            Session.connected_at >= depuis_30j
        ).all()

        # ── Dimensions ───────────────────────────────────────

        dim_failed = cls._score_failed_ratio(logs, depuis_24h)
        dim_ips    = cls._score_ip_diversity(logs, sessions)
        dim_hours  = cls._score_hour_consistency(logs)
        dim_dev    = cls._score_device_diversity(logs)
        dim_sess   = cls._score_session_pattern(sessions)
        dim_travel = cls._score_impossible_travel(logs, sessions)

        # Score pondéré (chaque dimension 0..1, pondération en %)
        total_score = (
            dim_failed['score']  * cls.WEIGHT_FAILED_RATIO +
            dim_ips['score']     * cls.WEIGHT_IP_DIVERSITY +
            dim_hours['score']   * cls.WEIGHT_HOUR_CONSISTENCY +
            dim_dev['score']     * cls.WEIGHT_DEVICE_DIVERSITY +
            dim_sess['score']    * cls.WEIGHT_SESSION_PATTERN +
            dim_travel['score']  * cls.WEIGHT_IMPOSSIBLE_TRAVEL
        )

        # Verdict basé sur le score
        if total_score >= 70:
            verdict, color = 'CRITIQUE',     'danger'
        elif total_score >= 50:
            verdict, color = 'ÉLEVÉ',         'warn'
        elif total_score >= 30:
            verdict, color = 'MOYEN',         'info'
        else:
            verdict, color = 'NORMAL',        'success'

        return {
            'user_id':    user.id,
            'username':   user.username,
            'role':       user.role,
            'risk_score': round(total_score, 1),
            'verdict':    verdict,
            'color':      color,
            'analyzed_at': datetime.utcnow().isoformat(),
            'sample_size': {
                'logs_30d':     len(logs),
                'sessions_30d': len(sessions),
            },
            'dimensions': {
                'failed_ratio':       {**dim_failed,  'weight': cls.WEIGHT_FAILED_RATIO},
                'ip_diversity':       {**dim_ips,     'weight': cls.WEIGHT_IP_DIVERSITY},
                'hour_consistency':   {**dim_hours,   'weight': cls.WEIGHT_HOUR_CONSISTENCY},
                'device_diversity':   {**dim_dev,     'weight': cls.WEIGHT_DEVICE_DIVERSITY},
                'session_pattern':    {**dim_sess,    'weight': cls.WEIGHT_SESSION_PATTERN},
                'impossible_travel':  {**dim_travel,  'weight': cls.WEIGHT_IMPOSSIBLE_TRAVEL},
            },
        }

    # ── Dimensions d'analyse ──────────────────────────────────

    @classmethod
    def _score_failed_ratio(cls, logs, since):
        """Score basé sur le ratio d'échecs récents"""
        recent = [l for l in logs if l.timestamp >= since]
        success = sum(1 for l in recent if l.action == 'login_success')
        failed  = sum(1 for l in recent if l.action == 'login_failed')
        total = success + failed

        if total == 0:
            return {'score': 0, 'label': 'Aucune activité 24h', 'value': '0%'}

        ratio = failed / total
        score = min(1.0, ratio * 1.5)   # 67% d'échecs = score max

        return {
            'score': score,
            'label': f'{failed} échecs / {total} tentatives',
            'value': f'{int(ratio*100)}%',
        }

    @classmethod
    def _score_ip_diversity(cls, logs, sessions):
        """Score basé sur le nombre d'IPs distinctes utilisées"""
        ips = set()
        for l in logs:
            if l.ip_address:
                ips.add(l.ip_address)
        for s in sessions:
            if s.ip_address:
                ips.add(s.ip_address)

        count = len(ips)
        # 1-2 IPs = normal, 3-5 = un peu, 6+ = suspect
        if count <= 2:    score = 0
        elif count <= 5:  score = 0.3
        elif count <= 10: score = 0.7
        else:             score = 1.0

        return {
            'score': score,
            'label': f'{count} IPs distinctes utilisées',
            'value': str(count),
        }

    @classmethod
    def _score_hour_consistency(cls, logs):
        """Score basé sur la cohérence des heures de connexion"""
        logins = [l for l in logs if l.action == 'login_success']
        if len(logins) < 3:
            return {'score': 0, 'label': 'Pas assez de données', 'value': 'N/A'}

        hours = [l.timestamp.hour for l in logins]
        # Plus l'écart-type est élevé, plus c'est dispersé
        try:
            stdev = statistics.stdev(hours)
        except statistics.StatisticsError:
            stdev = 0

        # stdev de 0-4 = très régulier, 4-8 = mixte, 8+ = chaotique
        if stdev < 4:    score = 0
        elif stdev < 8:  score = 0.3
        else:            score = 0.7

        # Bonus si connexions à des heures atypiques (1h-5h du matin)
        night_logins = sum(1 for h in hours if 1 <= h <= 5)
        if night_logins > 0:
            score = min(1.0, score + 0.3 * (night_logins / len(hours)))

        most_common = Counter(hours).most_common(1)[0][0]

        return {
            'score': score,
            'label': f'Heure préférée : {most_common}h · écart-type {stdev:.1f}',
            'value': f'σ={stdev:.1f}',
        }

    @classmethod
    def _score_device_diversity(cls, logs):
        """Score basé sur le nombre de User-Agents distincts"""
        agents = set()
        for l in logs:
            if l.user_agent:
                # Normalise : garde juste navigateur + OS
                ua = l.user_agent[:80]
                agents.add(ua)

        count = len(agents)
        if count <= 2:    score = 0
        elif count <= 4:  score = 0.3
        elif count <= 7:  score = 0.6
        else:             score = 1.0

        return {
            'score': score,
            'label': f'{count} appareils/navigateurs distincts',
            'value': str(count),
        }

    @classmethod
    def _score_session_pattern(cls, sessions):
        """Score basé sur la durée et fréquence des sessions"""
        if len(sessions) < 2:
            return {'score': 0, 'label': 'Pas assez de sessions', 'value': 'N/A'}

        closed = [s for s in sessions if s.duration_seconds is not None]
        if not closed:
            return {'score': 0, 'label': 'Aucune session terminée', 'value': 'N/A'}

        durations = [s.duration_seconds for s in closed]
        avg = sum(durations) / len(durations)

        # Sessions < 30s répétées = bot suspect
        very_short = sum(1 for d in durations if d < 30)
        ratio_short = very_short / len(durations)

        score = ratio_short * 0.8
        # Bonus si beaucoup de sessions courtes
        if very_short > 5: score = min(1.0, score + 0.2)

        return {
            'score': score,
            'label': f'Durée moyenne: {int(avg)}s · {very_short} sessions <30s',
            'value': f'{int(avg)}s',
        }

    @classmethod
    def _score_impossible_travel(cls, logs, sessions):
        """Détecte des connexions impossibles temporellement"""
        events = []
        for l in logs:
            if l.action == 'login_success' and l.ip_address:
                events.append((l.timestamp, l.ip_address))
        for s in sessions:
            if s.connected_at and s.ip_address:
                events.append((s.connected_at, s.ip_address))

        if len(events) < 2:
            return {'score': 0, 'label': 'Trop peu de connexions', 'value': '0'}

        events.sort()
        impossible_count = 0

        for i in range(1, len(events)):
            t1, ip1 = events[i-1]
            t2, ip2 = events[i]
            if ip1 != ip2:
                delta = (t2 - t1).total_seconds()
                # Changement d'IP en moins de 60s = suspect
                if delta < 60:
                    impossible_count += 1

        if impossible_count == 0: score = 0
        elif impossible_count <= 2: score = 0.4
        else: score = min(1.0, 0.4 + impossible_count * 0.1)

        return {
            'score': score,
            'label': f'{impossible_count} changements d\'IP rapides',
            'value': str(impossible_count),
        }

    # ── Analyse globale du système ────────────────────────────

    @classmethod
    def analyze_all_users(cls, limit=50):
        """Analyse tous les utilisateurs et retourne classés par risque"""
        from app.models.user import User
        users = User.query.filter_by(is_active=True).limit(limit).all()
        results = [cls.analyze_user(u) for u in users]
        results.sort(key=lambda r: r['risk_score'], reverse=True)
        return results

    @classmethod
    def system_overview(cls):
        """Vue globale : combien d'users à chaque niveau de risque"""
        results = cls.analyze_all_users()
        return {
            'total':    len(results),
            'critical': sum(1 for r in results if r['risk_score'] >= 70),
            'high':     sum(1 for r in results if 50 <= r['risk_score'] < 70),
            'medium':   sum(1 for r in results if 30 <= r['risk_score'] < 50),
            'normal':   sum(1 for r in results if r['risk_score'] < 30),
            'top_risks': results[:10],
        }


# Instance globale
analyzer = BehaviorAnalyzer()
