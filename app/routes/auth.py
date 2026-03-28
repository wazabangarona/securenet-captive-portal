# app/routes/auth.py
from flask import (Blueprint, render_template, request,
                   redirect, url_for, session, flash)
from datetime import datetime
import pyrad.client, pyrad.packet, pyrad.dictionary
import socket

from app import db, limiter
from app.models.user    import User
from app.models.session import Session
from app.models.log     import Log
from config.settings    import Config

auth_bp = Blueprint('auth', __name__)

# ── Helpers ────────────────────────────────────────────────────────────────

def get_client_ip() -> str:
    """Récupère l'IP réelle du client"""
    if request.headers.get('X-Forwarded-For'):
        return request.headers['X-Forwarded-For'].split(',')[0].strip()
    return request.remote_addr

def log_action(action: str, ip: str, user_id=None, details=None):
    """Enregistre une action dans les logs"""
    entry = Log(
        user_id    = user_id,
        ip_address = ip,
        action     = action,
        details    = details,
        user_agent = request.headers.get('User-Agent', '')[:255]
    )
    db.session.add(entry)
    db.session.commit()

def radius_authenticate(username: str, password: str) -> bool:
    """
    Envoie un Access-Request à FreeRADIUS.
    Retourne True si Access-Accept, False sinon.
    """
    try:
        srv = pyrad.client.Client(
            server = Config.RADIUS_HOST,
            authport = Config.RADIUS_PORT,
            secret = Config.RADIUS_SECRET,
            dict   = pyrad.dictionary.Dictionary('/etc/freeradius/3.0/dictionary')
        )
        srv.timeout = 5  # secondes

        req = srv.CreateAuthPacket(
            code     = pyrad.packet.AccessRequest,
            User_Name = username,
        )
        req['User-Password'] = req.PwCrypt(password)
        req['NAS-IP-Address'] = '127.0.0.1'

        reply = srv.SendPacket(req)
        return reply.code == pyrad.packet.AccessAccept

    except Exception as e:
        # Si RADIUS est indisponible, on refuse par sécurité
        print(f"[RADIUS ERROR] {e}")
        return False

# ── Routes ──────────────────────────────────────────────────────────────────

@auth_bp.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('auth.success'))
    return redirect(url_for('auth.login'))


@auth_bp.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute")   # Anti brute-force : 10 tentatives/min max
def login():
    # Déjà connecté ?
    if 'user_id' in session:
        return redirect(url_for('auth.success'))

    if request.method == 'GET':
        return render_template('login.html')

    # ── Récupère et nettoie les données du formulaire ──
    username  = request.form.get('username', '').strip().lower()
    password  = request.form.get('password', '')
    client_ip = get_client_ip()

    # ── Validation basique ──
    if not username or not password:
        log_action(Log.LOGIN_FAILED, client_ip, details='champs vides')
        flash('Veuillez remplir tous les champs.', 'error')
        return render_template('login.html'), 400

    if len(username) > 50 or len(password) > 128:
        log_action(Log.LOGIN_FAILED, client_ip, details='champs trop longs')
        flash('Données invalides.', 'error')
        return render_template('login.html'), 400

    # ── Vérifie que l'utilisateur existe en base ──
    user = User.query.filter_by(username=username, is_active=True).first()
    if not user:
        log_action(Log.LOGIN_FAILED, client_ip, details=f'user inconnu: {username}')
        flash('Identifiants incorrects.', 'error')
        return render_template('login.html'), 401

    # ── Authentification via RADIUS ──
    auth_ok = radius_authenticate(username, password)

    # ── Fallback : vérifie aussi le hash bcrypt local ──
    # (utile si RADIUS est indisponible)
    if not auth_ok:
        auth_ok = user.check_password(password)

    if not auth_ok:
        log_action(Log.LOGIN_FAILED, client_ip, user_id=user.id,
                   details='mauvais mot de passe')
        flash('Identifiants incorrects.', 'error')
        return render_template('login.html'), 401

    # ── Authentification réussie ──
    # Met à jour la session Flask
    session.permanent = True
    session['user_id']   = user.id
    session['username']  = user.username
    session['role']      = user.role
    session['client_ip'] = client_ip

    # Met à jour last_login
    user.last_login = datetime.utcnow()

    # Crée une session en base
    new_session = Session(user_id=user.id, ip_address=client_ip)
    db.session.add(new_session)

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
        # Ferme la session active en base
        active = Session.query.filter_by(
            user_id   = session['user_id'],
            ip_address = session.get('client_ip'),
            is_active  = True
        ).first()
        if active:
            active.close()

        log_action(Log.LOGOUT, session.get('client_ip'),
                   user_id=session['user_id'])
        db.session.commit()

    session.clear()
    flash('Vous avez été déconnecté.', 'info')
    return redirect(url_for('auth.login'))
