# app/routes/admin.py
from flask import Blueprint, render_template, session, redirect, url_for
from app.models.user    import User
from app.models.session import Session
from app.models.log     import Log
from app import db

admin_bp = Blueprint('admin', __name__)

def admin_required(f):
    """Décorateur : refuse l'accès si l'utilisateur n'est pas admin"""
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get('role') != 'admin':
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated


@admin_bp.route('/dashboard')
@admin_required
def dashboard():
    stats = {
        'total_users':       User.query.count(),
        'active_sessions':   Session.query.filter_by(is_active=True).count(),
        'total_sessions':    Session.query.count(),
        'recent_logs':       Log.query.order_by(Log.timestamp.desc()).limit(10).all(),
    }
    return render_template('admin/dashboard.html', **stats)
