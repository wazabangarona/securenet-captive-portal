"""
═══════════════════════════════════════════════════════════════════════════════
 SecureNet — Authentification 2 facteurs (TOTP)
═══════════════════════════════════════════════════════════════════════════════
"""

from flask import (Blueprint, render_template, request, session,
                   redirect, url_for, flash, jsonify, send_file)
from datetime import datetime
from functools import wraps
import qrcode
import io

from app import db
from app.models.user import User
from app.models.log  import Log

twofa_bp = Blueprint('twofa', __name__)


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Connexion requise.', 'error')
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated


# ── PAGE SETUP 2FA ──────────────────────────────────────────────────────────

@twofa_bp.route('/2fa/setup')
@login_required
def setup():
    """Affiche la page d'activation 2FA avec QR code"""
    user = User.query.get(session['user_id'])

    if user.totp_enabled:
        flash('La 2FA est déjà activée sur votre compte.', 'info')
        return redirect(url_for('twofa.status'))

    # Génère un secret temporaire (stocké en session jusqu'à confirmation)
    if 'pending_totp_secret' not in session:
        import pyotp
        session['pending_totp_secret'] = pyotp.random_base32()

    secret = session['pending_totp_secret']
    import pyotp
    totp_uri = pyotp.TOTP(secret).provisioning_uri(
        name=user.username, issuer_name='SecureNet'
    )

    return render_template('twofa/setup.html',
        secret=secret, totp_uri=totp_uri, user=user)


@twofa_bp.route('/2fa/qrcode')
@login_required
def qr_image():
    """Génère le QR code PNG en mémoire"""
    secret = session.get('pending_totp_secret')
    if not secret:
        return '', 404

    user = User.query.get(session['user_id'])
    import pyotp
    uri = pyotp.TOTP(secret).provisioning_uri(
        name=user.username, issuer_name='SecureNet'
    )

    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8, border=2
    )
    qr.add_data(uri)
    qr.make(fit=True)

    img = qr.make_image(fill_color="#00ff88", back_color="#0a0e1a")
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    buf.seek(0)
    return send_file(buf, mimetype='image/png')


@twofa_bp.route('/2fa/verify', methods=['POST'])
@login_required
def verify_setup():
    """Vérifie le premier code et active définitivement la 2FA"""
    user = User.query.get(session['user_id'])
    code = request.form.get('code', '').strip().replace(' ', '')
    secret = session.get('pending_totp_secret')

    if not secret:
        flash('Session expirée, recommencez l\'activation.', 'error')
        return redirect(url_for('twofa.setup'))

    import pyotp
    totp = pyotp.TOTP(secret)
    if not totp.verify(code, valid_window=1):
        flash('Code invalide. Réessayez avec un code récent.', 'error')
        return redirect(url_for('twofa.setup'))

    # Code valide → on active la 2FA
    user.totp_secret  = secret
    user.totp_enabled = True
    backup_codes      = user.generate_backup_codes(8)
    db.session.commit()
    session.pop('pending_totp_secret', None)

    # Log l'activation
    log = Log(user_id=user.id, ip_address=request.remote_addr,
              action='2fa_enabled', details='2FA TOTP activée')
    db.session.add(log)
    db.session.commit()

    return render_template('twofa/backup_codes.html',
        codes=backup_codes, user=user)


# ── 2FA AU LOGIN ────────────────────────────────────────────────────────────

@twofa_bp.route('/2fa/challenge', methods=['GET', 'POST'])
def challenge():
    """Page intermédiaire entre password OK et accès complet"""
    pending_user_id = session.get('pending_2fa_user')
    if not pending_user_id:
        return redirect(url_for('auth.login'))

    user = User.query.get(pending_user_id)
    if not user or not user.totp_enabled:
        return redirect(url_for('auth.login'))

    if request.method == 'GET':
        return render_template('twofa/challenge.html', user=user)

    # POST : vérification du code
    code = request.form.get('code', '').strip().replace(' ', '').replace('-', '')
    is_backup = request.form.get('use_backup', '0') == '1'

    if is_backup:
        ok = user.verify_backup_code(code)
        method = 'backup_code'
    else:
        ok = user.verify_totp(code)
        method = 'totp'

    if not ok:
        log = Log(user_id=user.id, ip_address=request.remote_addr,
                  action='2fa_failed', details=f'Method: {method}')
        db.session.add(log)
        db.session.commit()
        flash('Code incorrect.', 'error')
        return render_template('twofa/challenge.html', user=user), 401

    # ── 2FA réussie → finalise la session ──
    session.pop('pending_2fa_user', None)
    session.permanent  = True
    session['user_id'] = user.id
    session['username'] = user.username
    session['role']    = user.role
    session['client_ip'] = request.remote_addr
    session['2fa_verified'] = True

    user.last_login = datetime.utcnow()

    # Enregistre session BDD + firewall
    from app.models.session import Session as DBSession
    from app.services.firewall import firewall

    new_session = DBSession(user_id=user.id, ip_address=request.remote_addr)
    db.session.add(new_session)
    firewall.authorize(request.remote_addr, user=user.username,
                       reason=f'Auth + 2FA · {user.role}')

    log = Log(user_id=user.id, ip_address=request.remote_addr,
              action='login_success',
              details=f'2FA OK ({method})')
    db.session.add(log)
    db.session.commit()

    if is_backup:
        flash(f'Connexion réussie via code de secours. Pensez à régénérer vos codes !', 'info')
    return redirect(url_for('auth.success'))


# ── GESTION 2FA ─────────────────────────────────────────────────────────────

@twofa_bp.route('/2fa/status')
@login_required
def status():
    user = User.query.get(session['user_id'])
    backup_count = 0
    if user.totp_backup_codes:
        import json
        backup_count = len(json.loads(user.totp_backup_codes))
    return render_template('twofa/status.html',
        user=user, backup_count=backup_count)


@twofa_bp.route('/2fa/disable', methods=['POST'])
@login_required
def disable():
    user = User.query.get(session['user_id'])
    code = request.form.get('code', '').strip()

    if not user.verify_totp(code):
        flash('Code de confirmation invalide.', 'error')
        return redirect(url_for('twofa.status'))

    user.disable_2fa()
    db.session.commit()
    log = Log(user_id=user.id, ip_address=request.remote_addr,
              action='2fa_disabled', details='2FA désactivée par l\'utilisateur')
    db.session.add(log)
    db.session.commit()

    flash('2FA désactivée.', 'success')
    return redirect(url_for('twofa.status'))


@twofa_bp.route('/2fa/regenerate-backups', methods=['POST'])
@login_required
def regenerate_backups():
    user = User.query.get(session['user_id'])
    code = request.form.get('code', '').strip()

    if not user.verify_totp(code):
        flash('Code TOTP invalide.', 'error')
        return redirect(url_for('twofa.status'))

    new_codes = user.generate_backup_codes(8)
    db.session.commit()
    return render_template('twofa/backup_codes.html',
        codes=new_codes, user=user, regenerated=True)
