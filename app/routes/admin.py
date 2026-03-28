from flask import (Blueprint, render_template, session,
                   redirect, url_for, request, flash)
from functools import wraps
from datetime import datetime, timedelta

from app import db
from app.models.user    import User
from app.models.session import Session
from app.models.log     import Log

admin_bp = Blueprint('admin', __name__)

# ── Décorateur de protection ────────────────────────────────────────────────

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session or session.get('role') != 'admin':
            flash('Accès réservé aux administrateurs.', 'error')
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated

# ── Dashboard ───────────────────────────────────────────────────────────────

@admin_bp.route('/dashboard')
@admin_required
def dashboard():
    depuis_24h = datetime.utcnow() - timedelta(hours=24)

    stats = {
        'total_users':     User.query.count(),
        'active_sessions': Session.query.filter_by(is_active=True).count(),
        'total_sessions':  Session.query.count(),
        'failed_logins':   Log.query.filter(
                               Log.action == Log.LOGIN_FAILED,
                               Log.timestamp >= depuis_24h
                           ).count(),
        'active_list':     Session.query.filter_by(is_active=True)
                               .order_by(Session.connected_at.desc())
                               .limit(10).all(),
        'recent_logs':     Log.query.order_by(Log.timestamp.desc())
                               .limit(15).all(),
    }
    return render_template('admin/dashboard.html', **stats)

# ── Utilisateurs ────────────────────────────────────────────────────────────

@admin_bp.route('/users')
@admin_required
def users():
    all_users = User.query.order_by(User.created_at.desc()).all()
    return render_template('admin/users.html', users=all_users)


@admin_bp.route('/users/toggle/<int:user_id>')
@admin_required
def toggle_user(user_id):
    user = User.query.get_or_404(user_id)

    # On ne peut pas se désactiver soi-même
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

        # Vérifie que le username n'existe pas déjà
        if User.query.filter_by(username=username).first():
            flash(f"L'identifiant '{username}' existe déjà.", 'error')
            return redirect(url_for('admin.create_user'))

        new_user = User(
            username  = username,
            full_name = full_name,
            email     = email,
            role      = role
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
        .limit(50).all()
    return render_template('admin/sessions.html', sessions=all_sessions)


@admin_bp.route('/sessions/kick/<int:session_id>')
@admin_required
def kick_session(session_id):
    s = Session.query.get_or_404(session_id)
    s.close()
    db.session.commit()
    flash(f'Session de {s.ip_address} fermée.', 'success')
    return redirect(url_for('admin.dashboard'))

# ── Logs ────────────────────────────────────────────────────────────────────

@admin_bp.route('/logs')
@admin_required
def logs():
    filter_action = request.args.get('action', '')

    query = Log.query.order_by(Log.timestamp.desc())
    if filter_action:
        query = query.filter_by(action=filter_action)

    all_logs = query.limit(200).all()

    return render_template('admin/logs.html',
                           logs=all_logs,
                           total=len(all_logs),
                           filter_action=filter_action)
