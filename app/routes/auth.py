from flask import (Blueprint, render_template, request,
                   redirect, url_for, session, flash)
from datetime import datetime
import pyrad.client, pyrad.packet, pyrad.dictionary

from app import db, limiter
from app.models.user    import User
from app.models.session import Session as DBSession
from app.models.log     import Log
from app.services.firewall          import firewall
from app.services.intrusion_detector import ids
from config.settings    import Config

auth_bp = Blueprint('auth', __name__)

# ── Helpers ────────────────────────────────────────────────────────────────

def get_client_ip():
    if request.headers.get('X-Forwarded-For'):
        return request.headers['X-Forwarded-For'].split(',')[0].strip()
    return request.remote_addr

def log_action(action, ip, user_id=None, details=None):
    entry = Log(
        user_id=user_id, ip_address=ip, action=action,
        details=details,
        user_agent=request.headers.get('User-Agent', '')[:255]
    )
    db.session.add(entry)
    db.session.commit()

def radius_authenticate(username, password):
    """Auth via FreeRADIUS"""
    try:
        srv = pyrad.client.Client(
            server=Config.RADIUS_HOST,
            authport=Config.RADIUS_PORT,
            secret=Config.RADIUS_SECRET,
            dict=pyrad.dictionary.Dictionary('/etc/freeradius/3.0/dictionary')
        )
        srv.timeout = 5
        req = srv.CreateAuthPacket(
            code=pyrad.packet.AccessRequest,
            User_Name=username
        )
        req['User-Password'] = req.PwCrypt(password)
        req['NAS-IP-Address'] = '127.0.0.1'
        reply = srv.SendPacket(req)
        return reply.code == pyrad.packet.AccessAccept
    except Exception as e:
        print(f"[RADIUS ERROR] {e}")
        return False

# ── Routes ──────────────────────────────────────────────────────────────────

@auth_bp.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('auth.success'))
    return redirect(url_for('auth.login'))


@auth_bp.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def login():
    if 'user_id' in session:
        return redirect(url_for('auth.success'))

    if request.method == 'GET':
        return render_template('login.html')

    username  = request.form.get('username', '').strip().lower()
    password  = request.form.get('password', '')
    client_ip = get_client_ip()

    # ── 1. IP déjà bloquée par l'IDS ? ──
    if firewall.is_blocked(client_ip):
        log_action(Log.ACCESS_DENIED, client_ip, details='IP bloquée par firewall')
        flash('Accès refusé : votre IP est temporairement bloquée.', 'error')
        return render_template('login.html'), 403

    # ── 2. Validation basique ──
    if not username or not password:
        log_action(Log.LOGIN_FAILED, client_ip, details='champs vides')
        flash('Veuillez remplir tous les champs.', 'error')
        return render_template('login.html'), 400

    if len(username) > 50 or len(password) > 128:
        log_action(Log.LOGIN_FAILED, client_ip, details='entrée trop longue')
        flash('Données invalides.', 'error')
        return render_template('login.html'), 400

    # ── 3. Vérif utilisateur en base ──
    user = User.query.filter_by(username=username, is_active=True).first()
    if not user:
        # IDS : enregistre l'échec
        verdict, msg = ids.record_login_failure(client_ip, username)
        log_action(Log.LOGIN_FAILED, client_ip,
                   details=f'user inconnu: {username}')

        if verdict == 'block':
            firewall.block(client_ip, reason=f'Brute force: {msg}')
            log_action(Log.ACCESS_DENIED, client_ip,
                       details='IP auto-bloquée par IDS')

        flash('Identifiants incorrects.', 'error')
        return render_template('login.html'), 401

    # ── 4. Authentification (RADIUS + fallback bcrypt) ──
    auth_ok = radius_authenticate(username, password)
    if not auth_ok:
        auth_ok = user.check_password(password)

    if not auth_ok:
        verdict, msg = ids.record_login_failure(client_ip, username)
        log_action(Log.LOGIN_FAILED, client_ip, user_id=user.id,
                   details='mauvais mot de passe')

        if verdict == 'block':
            firewall.block(client_ip, reason=f'Brute force: {msg}')
            log_action(Log.ACCESS_DENIED, client_ip,
                       details='IP auto-bloquée par IDS')
            flash('Trop de tentatives. Votre IP est bloquée.', 'error')
            return render_template('login.html'), 429

        flash('Identifiants incorrects.', 'error')
        return render_template('login.html'), 401

    # ── 5. Auth réussie ──

    # Si 2FA activée → redirection vers challenge
    if user.totp_enabled:
        session['pending_2fa_user'] = user.id
        log_action(Log.LOGIN_SUCCESS, client_ip, user_id=user.id,
                   details='Étape 1 OK · 2FA requise')
        db.session.commit()
        return redirect(url_for('twofa.challenge'))

    # Sinon : session complète immédiatement
    session.permanent  = True
    session['user_id'] = user.id
    session['username'] = user.username
    session['role'] = user.role
    session['client_ip'] = client_ip
    session['2fa_verified'] = False

    user.last_login = datetime.utcnow()

    new_session = DBSession(user_id=user.id, ip_address=client_ip)
    db.session.add(new_session)

    firewall.authorize(client_ip, user=username,
                       reason=f'Auth OK · {user.role}')

    ids.record_login_success(client_ip, username)

    log_action(Log.LOGIN_SUCCESS, client_ip, user_id=user.id)
    db.session.commit()

    flash(f'Bienvenue, {user.full_name or user.username} !', 'success')
    return redirect(url_for('auth.success'))

@auth_bp.route('/success')
def success():
    if 'user_id' not in session:
        return redirect(url_for('auth.login'))
    return render_template('success.html',
                           username=session.get('username'),
                           role=session.get('role'))


@auth_bp.route('/logout')
def logout():
    if 'user_id' in session:
        active = DBSession.query.filter_by(
            user_id=session['user_id'],
            ip_address=session.get('client_ip'),
            is_active=True
        ).first()
        if active:
            active.close()

        # Firewall : retire l'autorisation
        firewall.revoke(session.get('client_ip'))

        log_action(Log.LOGOUT, session.get('client_ip'),
                   user_id=session['user_id'])
        db.session.commit()

    session.clear()
    flash('Vous avez été déconnecté.', 'info')
    return redirect(url_for('auth.login'))
