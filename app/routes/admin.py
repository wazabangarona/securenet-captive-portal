from flask import (Blueprint, render_template, session,
                   redirect, url_for, request, flash, jsonify)
from functools import wraps
from datetime import datetime, timedelta
from sqlalchemy import func

from app import db
from app.models.user    import User
from app.models.session import Session
from app.models.log     import Log
from app.services.firewall          import firewall
from app.services.intrusion_detector import ids

admin_bp = Blueprint('admin', __name__)

# ── Décorateur ──────────────────────────────────────────────────────────────

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session or session.get('role') != 'admin':
            flash('Accès réservé aux administrateurs.', 'error')
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated

# ── Helpers ─────────────────────────────────────────────────────────────────

def get_hourly_activity(hours=24):
    """Retourne les connexions/échecs par heure sur les N dernières heures"""
    now = datetime.utcnow()
    data = []
    for i in range(hours - 1, -1, -1):
        start = now - timedelta(hours=i+1)
        end   = now - timedelta(hours=i)
        success = Log.query.filter(
            Log.action == Log.LOGIN_SUCCESS,
            Log.timestamp >= start, Log.timestamp < end
        ).count()
        failed = Log.query.filter(
            Log.action == Log.LOGIN_FAILED,
            Log.timestamp >= start, Log.timestamp < end
        ).count()
        data.append({
            'hour':    end.strftime('%H'),
            'success': success,
            'failed':  failed
        })
    return data

def get_roles_distribution():
    """Compte d'utilisateurs par rôle"""
    rows = db.session.query(
        User.role, func.count(User.id)
    ).group_by(User.role).all()
    return [{'role': r[0], 'count': r[1]} for r in rows]

def get_active_ips():
    """Liste des IPs actives avec info utilisateur"""
    sessions = Session.query.filter_by(is_active=True)\
        .order_by(Session.connected_at.desc())\
        .limit(15).all()
    return [
        {'username': s.user.username, 'role': s.user.role, 'ip': s.ip_address}
        for s in sessions
    ]

# ── Dashboard ───────────────────────────────────────────────────────────────

@admin_bp.route('/dashboard')
@admin_required
def dashboard():
    depuis_24h = datetime.utcnow() - timedelta(hours=24)
    depuis_7j  = datetime.utcnow() - timedelta(days=7)

    return render_template('admin/dashboard.html',
        total_users      = User.query.count(),
        recent_users     = User.query.filter(User.created_at >= depuis_7j).count(),
        active_sessions  = Session.query.filter_by(is_active=True).count(),
        total_sessions   = Session.query.count(),
        failed_logins    = Log.query.filter(
                              Log.action == Log.LOGIN_FAILED,
                              Log.timestamp >= depuis_24h
                          ).count(),
        brute_force_count = Log.query.filter(
                              Log.action == Log.LOGIN_FAILED,
                              Log.timestamp >= depuis_24h
                          ).count(),
        active_list      = Session.query.filter_by(is_active=True)
                              .order_by(Session.connected_at.desc())
                              .limit(8).all(),
        recent_logs      = Log.query.order_by(Log.timestamp.desc())
                              .limit(20).all(),
        # Données pour les graphiques
        hourly_data      = get_hourly_activity(24),
        roles_data       = get_roles_distribution(),
        active_ips       = get_active_ips(),
    )

# ── API JSON pour rafraîchissement temps réel ──────────────────────────────

@admin_bp.route('/api/stats')
@admin_required
def api_stats():
    depuis_24h = datetime.utcnow() - timedelta(hours=24)
    return jsonify({
        'active_sessions': Session.query.filter_by(is_active=True).count(),
        'total_users':     User.query.count(),
        'failed_logins':   Log.query.filter(
                              Log.action == Log.LOGIN_FAILED,
                              Log.timestamp >= depuis_24h
                          ).count(),
        'timestamp':       datetime.utcnow().isoformat()
    })

@admin_bp.route('/api/logs')
@admin_required
def api_logs():
    since_id = request.args.get('since', 0, type=int)
    logs = Log.query.filter(Log.id > since_id)\
        .order_by(Log.timestamp.desc())\
        .limit(50).all()
    return jsonify([{
        'id':         l.id,
        'timestamp':  l.timestamp.isoformat(),
        'action':     l.action,
        'ip':         l.ip_address,
        'details':    l.details
    } for l in logs])

# ── Utilisateurs ────────────────────────────────────────────────────────────

@admin_bp.route('/users')
@admin_required
def users():
    all_users = User.query.order_by(User.created_at.desc()).all()
    return render_template('admin/users.html',
        users=all_users,
        brute_force_count=0
    )

@admin_bp.route('/users/toggle/<int:user_id>')
@admin_required
def toggle_user(user_id):
    user = User.query.get_or_404(user_id)
    if user.id == session.get('user_id'):
        flash('Vous ne pouvez pas désactiver votre propre compte.', 'error')
        return redirect(url_for('admin.users'))
    user.is_active = not user.is_active
    db.session.commit()
    action = 'activé' if user.is_active else 'désactivé'
    flash(f'Utilisateur {user.username} {action}.', 'success')
    return redirect(url_for('admin.users'))

@admin_bp.route('/users/create', methods=['GET', 'POST'])
@admin_required
def create_user():
    if request.method == 'POST':
        username  = request.form.get('username', '').strip().lower()
        password  = request.form.get('password', '')
        full_name = request.form.get('full_name', '').strip()
        email     = request.form.get('email', '').strip()
        role      = request.form.get('role', 'guest')

        if User.query.filter_by(username=username).first():
            flash(f"L'identifiant '{username}' existe déjà.", 'error')
            return redirect(url_for('admin.create_user'))

        new_user = User(
            username=username, full_name=full_name,
            email=email, role=role
        )
        new_user.set_password(password)
        db.session.add(new_user)
        db.session.commit()

        flash(f'Utilisateur {username} créé avec succès.', 'success')
        return redirect(url_for('admin.users'))

    return render_template('admin/create_user.html')

# ── Sessions ────────────────────────────────────────────────────────────────

@admin_bp.route('/sessions')
@admin_required
def sessions():
    all_sessions = Session.query\
        .order_by(Session.connected_at.desc())\
        .limit(100).all()
    return render_template('admin/sessions.html',
        sessions=all_sessions,
        active_count=Session.query.filter_by(is_active=True).count()
    )

@admin_bp.route('/sessions/kick/<int:session_id>')
@admin_required
def kick_session(session_id):
    s = Session.query.get_or_404(session_id)
    if s.is_active:
        s.close()
        db.session.commit()
        flash(f'Session de {s.user.username} fermée.', 'success')
    return redirect(url_for('admin.dashboard'))

# ── Logs ────────────────────────────────────────────────────────────────────

@admin_bp.route('/logs')
@admin_required
def logs():
    filter_action = request.args.get('action', '')
    filter_ip     = request.args.get('ip', '').strip()

    query = Log.query.order_by(Log.timestamp.desc())
    if filter_action:
        query = query.filter_by(action=filter_action)
    if filter_ip:
        query = query.filter(Log.ip_address.like(f'%{filter_ip}%'))

    all_logs = query.limit(300).all()

    return render_template('admin/logs.html',
        logs=all_logs,
        total=len(all_logs),
        filter_action=filter_action,
        filter_ip=filter_ip
    )
# ── PAGE SÉCURITÉ ───────────────────────────────────────────────────────────

@admin_bp.route('/security')
@admin_required
def security():
    return render_template('admin/security.html',
        firewall_stats = firewall.stats(),
        firewall_rules = firewall.list_rules(),
        firewall_history = firewall.get_history(30),
        ids_stats      = ids.stats(),
        threats        = ids.get_threats(limit=50),
    )

@admin_bp.route('/security/block-ip', methods=['POST'])
@admin_required
def block_ip():
    ip = request.form.get('ip', '').strip()
    reason = request.form.get('reason', 'Bloqué manuellement par admin')
    if ip:
        firewall.block(ip, reason=reason)
        flash(f'IP {ip} bloquée.', 'success')
    return redirect(url_for('admin.security'))

@admin_bp.route('/security/unblock-ip/<path:ip>')
@admin_required
def unblock_ip(ip):
    firewall.revoke(ip)
    flash(f'IP {ip} débloquée.', 'success')
    return redirect(url_for('admin.security'))

@admin_bp.route('/api/firewall')
@admin_required
def api_firewall():
    return jsonify({
        'stats':   firewall.stats(),
        'rules':   firewall.list_rules(),
        'history': firewall.get_history(20),
    })

@admin_bp.route('/api/threats')
@admin_required
def api_threats():
    return jsonify({
        'stats':   ids.stats(),
        'threats': ids.get_threats(limit=30),
    })
# ── ANALYTICS COMPORTEMENTAL ────────────────────────────────────────────────

from app.services.behavior_analyzer import analyzer

@admin_bp.route('/analytics')
@admin_required
def analytics():
    overview = analyzer.system_overview()
    return render_template('admin/analytics.html',
        overview=overview,
        users=overview['top_risks'],
    )

@admin_bp.route('/analytics/user/<int:user_id>')
@admin_required
def analytics_user(user_id):
    from app.models.user import User
    user = User.query.get_or_404(user_id)
    analysis = analyzer.analyze_user(user)
    return render_template('admin/analytics_user.html',
        user=user, analysis=analysis)

@admin_bp.route('/api/analytics/<int:user_id>')
@admin_required
def api_analytics_user(user_id):
    from app.models.user import User
    user = User.query.get_or_404(user_id)
    return jsonify(analyzer.analyze_user(user))
