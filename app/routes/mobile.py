"""
═══════════════════════════════════════════════════════════════════════════════
 SecureNet — Routes Application Mobile (PWA)
═══════════════════════════════════════════════════════════════════════════════
"""

from flask import (Blueprint, render_template, request, session,
                   redirect, url_for, jsonify, send_from_directory, flash)
from functools import wraps
from datetime import datetime, timedelta

from app import db
from app.models.user    import User
from app.models.session import Session
from app.models.log     import Log
from app.models.ticket  import Ticket
from app.models.site    import Site

mobile_bp = Blueprint('mobile', __name__, url_prefix='/mobile')


def mobile_login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('mobile.login_page'))
        return f(*args, **kwargs)
    return decorated


# ── Service worker (doit être à la racine pour le scope) ─────

@mobile_bp.route('/sw.js')
def service_worker():
    """Le SW doit être servi depuis un scope racine"""
    return send_from_directory('static/pwa', 'sw.js',
                               mimetype='application/javascript')


# ── Pages ───────────────────────────────────────────────────

@mobile_bp.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('mobile.dashboard'))
    return redirect(url_for('mobile.login_page'))


@mobile_bp.route('/login')
def login_page():
    return render_template('mobile/login.html')


@mobile_bp.route('/dashboard')
@mobile_login_required
def dashboard():
    depuis_24h = datetime.utcnow() - timedelta(hours=24)

    stats = {
        'total_users':     User.query.count(),
        'active_sessions': Session.query.filter_by(is_active=True).count(),
        'failed_24h':      Log.query.filter(
                              Log.action == 'login_failed',
                              Log.timestamp >= depuis_24h
                          ).count(),
        'success_24h':     Log.query.filter(
                              Log.action == 'login_success',
                              Log.timestamp >= depuis_24h
                          ).count(),
        'active_tickets':  Ticket.query.filter_by(is_active=True).count(),
        'total_sites':     Site.query.filter_by(is_active=True).count(),
    }
    user = User.query.get(session['user_id'])
    return render_template('mobile/dashboard.html', stats=stats, user=user)


@mobile_bp.route('/sessions')
@mobile_login_required
def sessions_view():
    active = Session.query.filter_by(is_active=True)\
        .order_by(Session.connected_at.desc()).limit(50).all()
    return render_template('mobile/sessions.html', sessions=active)


@mobile_bp.route('/logs')
@mobile_login_required
def logs_view():
    logs = Log.query.order_by(Log.timestamp.desc()).limit(50).all()
    return render_template('mobile/logs.html', logs=logs)


@mobile_bp.route('/sites')
@mobile_login_required
def sites_view():
    sites = Site.query.filter_by(is_active=True).order_by(Site.name).all()
    return render_template('mobile/sites.html', sites=sites)


@mobile_bp.route('/profile')
@mobile_login_required
def profile():
    user = User.query.get(session['user_id'])
    return render_template('mobile/profile.html', user=user)


# ── API mobile ──────────────────────────────────────────────

@mobile_bp.route('/api/stats')
@mobile_login_required
def api_stats():
    depuis_24h = datetime.utcnow() - timedelta(hours=24)
    return jsonify({
        'active_sessions': Session.query.filter_by(is_active=True).count(),
        'total_users':     User.query.count(),
        'failed_24h':      Log.query.filter(
                              Log.action == 'login_failed',
                              Log.timestamp >= depuis_24h
                          ).count(),
        'timestamp':       datetime.utcnow().isoformat()
    })
