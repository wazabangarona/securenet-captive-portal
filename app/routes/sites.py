"""
═══════════════════════════════════════════════════════════════════════════════
 SecureNet — Routes Multi-sites
═══════════════════════════════════════════════════════════════════════════════
"""

from flask import (Blueprint, render_template, request, session,
                   redirect, url_for, flash, jsonify)
from functools import wraps
from datetime import datetime, timedelta

from app import db
from app.models.site    import Site
from app.models.user    import User
from app.models.session import Session
from app.models.log     import Log
from app.models.ticket  import Ticket

sites_bp = Blueprint('sites', __name__, url_prefix='/admin/sites')


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session or session.get('role') != 'admin':
            flash('Accès réservé aux administrateurs.', 'error')
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated


# ── Vue d'ensemble multi-sites ──────────────────────────────────────────────

@sites_bp.route('/')
@admin_required
def list_sites():
    sites = Site.query.order_by(Site.name).all()
    overview = {
        'total_sites':       Site.query.count(),
        'active_sites':      Site.query.filter_by(is_active=True).count(),
        'total_users':       User.query.count(),
        'total_sessions':    Session.query.filter_by(is_active=True).count(),
    }
    return render_template('sites/list.html',
        sites=sites, overview=overview)


@sites_bp.route('/<int:site_id>')
@admin_required
def show_site(site_id):
    site = Site.query.get_or_404(site_id)
    stats = site.stats()

    # Activité 24h par heure pour ce site
    now = datetime.utcnow()
    hourly = []
    for i in range(23, -1, -1):
        start = now - timedelta(hours=i+1)
        end   = now - timedelta(hours=i)
        hourly.append({
            'hour':    end.strftime('%H'),
            'success': Log.query.filter(
                          Log.site_id == site_id,
                          Log.action == 'login_success',
                          Log.timestamp >= start, Log.timestamp < end).count(),
            'failed':  Log.query.filter(
                          Log.site_id == site_id,
                          Log.action == 'login_failed',
                          Log.timestamp >= start, Log.timestamp < end).count(),
        })

    # Top users du site
    top_users = User.query.filter_by(site_id=site_id, is_active=True)\
        .order_by(User.last_login.desc()).limit(10).all()

    # Sessions actives du site
    active_sessions = Session.query.filter_by(site_id=site_id, is_active=True)\
        .order_by(Session.connected_at.desc()).limit(10).all()

    # Logs récents du site
    recent_logs = Log.query.filter_by(site_id=site_id)\
        .order_by(Log.timestamp.desc()).limit(20).all()

    return render_template('sites/show.html',
        site=site, stats=stats, hourly=hourly,
        top_users=top_users, active_sessions=active_sessions,
        recent_logs=recent_logs)


@sites_bp.route('/create', methods=['GET', 'POST'])
@admin_required
def create_site():
    if request.method == 'POST':
        code     = request.form.get('code', '').strip().upper()
        name     = request.form.get('name', '').strip()
        location = request.form.get('location', '').strip()
        desc     = request.form.get('description', '').strip()
        color    = request.form.get('color', '#00ff88')
        icon     = request.form.get('icon', '🏢').strip()

        if not code or not name:
            flash('Code et nom requis.', 'error')
            return redirect(url_for('sites.create_site'))

        if Site.query.filter_by(code=code).first():
            flash(f'Le code "{code}" existe déjà.', 'error')
            return redirect(url_for('sites.create_site'))

        site = Site(code=code, name=name, location=location,
                    description=desc, color=color, icon=icon)
        db.session.add(site)
        db.session.commit()
        flash(f'Site "{name}" créé avec succès.', 'success')
        return redirect(url_for('sites.show_site', site_id=site.id))

    return render_template('sites/create.html')


@sites_bp.route('/<int:site_id>/edit', methods=['GET', 'POST'])
@admin_required
def edit_site(site_id):
    site = Site.query.get_or_404(site_id)

    if request.method == 'POST':
        site.name        = request.form.get('name', site.name).strip()
        site.location    = request.form.get('location', '').strip()
        site.description = request.form.get('description', '').strip()
        site.color       = request.form.get('color', site.color)
        site.icon        = request.form.get('icon', site.icon).strip()
        db.session.commit()
        flash('Site mis à jour.', 'success')
        return redirect(url_for('sites.show_site', site_id=site.id))

    return render_template('sites/edit.html', site=site)


@sites_bp.route('/<int:site_id>/toggle')
@admin_required
def toggle_site(site_id):
    site = Site.query.get_or_404(site_id)
    site.is_active = not site.is_active
    db.session.commit()
    flash(f'Site {site.name} {"activé" if site.is_active else "désactivé"}.',
          'success')
    return redirect(url_for('sites.list_sites'))


# ── API JSON pour le dashboard global ──

@sites_bp.route('/api/compare')
@admin_required
def api_compare():
    """Compare tous les sites pour le dashboard global"""
    sites = Site.query.filter_by(is_active=True).all()
    return jsonify([{
        'id':    s.id,
        'name':  s.name,
        'icon':  s.icon,
        'color': s.color,
        **s.stats()
    } for s in sites])
