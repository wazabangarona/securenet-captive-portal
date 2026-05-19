"""
═══════════════════════════════════════════════════════════════════════════════
 SecureNet — Routes Tickets (admin + utilisation)
═══════════════════════════════════════════════════════════════════════════════
"""

from flask import (Blueprint, render_template, request, session,
                   redirect, url_for, flash, send_file, jsonify, abort)
from datetime import datetime
from functools import wraps
import qrcode
import io
import csv

from app import db
from app.models.ticket  import Ticket, TicketUse
from app.models.log     import Log
from app.models.session import Session as DBSession
from app.services.firewall import firewall

tickets_bp = Blueprint('tickets', __name__)


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session or session.get('role') != 'admin':
            flash('Accès réservé aux administrateurs.', 'error')
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated


# ═══════════════════════════════════════════════════════════════════════════
#  PARTIE ADMIN — Gestion des tickets
# ═══════════════════════════════════════════════════════════════════════════

@tickets_bp.route('/admin/tickets')
@admin_required
def list_tickets():
    filter_status = request.args.get('status', '')
    query = Ticket.query.order_by(Ticket.created_at.desc())
    tickets = query.limit(200).all()

    if filter_status:
        tickets = [t for t in tickets if t.status == filter_status]

    stats = {
        'total':     Ticket.query.count(),
        'active':    sum(1 for t in tickets if t.status == 'active'),
        'consumed':  sum(1 for t in tickets if t.status == 'consumed'),
        'expired':   sum(1 for t in tickets if t.status == 'expired'),
        'disabled':  sum(1 for t in tickets if t.status == 'disabled'),
    }
    return render_template('tickets/list.html',
        tickets=tickets, stats=stats, filter_status=filter_status)


@tickets_bp.route('/admin/tickets/create', methods=['GET', 'POST'])
@admin_required
def create_ticket():
    if request.method == 'GET':
        return render_template('tickets/create.html')

    try:
        duration  = int(request.form.get('duration_minutes', 60))
        bandwidth = int(request.form.get('bandwidth_kbps', 512))
        max_uses  = int(request.form.get('max_uses', 1))
        days      = int(request.form.get('valid_for_days', 7))
        desc      = request.form.get('description', '').strip() or None
        batch     = int(request.form.get('batch', 1))

        if duration < 5 or duration > 86400:
            flash('Durée invalide (5 min à 60 jours).', 'error')
            return redirect(url_for('tickets.create_ticket'))

        batch = max(1, min(batch, 100))

        created = []
        for _ in range(batch):
            ticket = Ticket.create_new(
                duration_minutes = duration,
                bandwidth_kbps   = bandwidth,
                max_uses         = max_uses,
                description      = desc,
                created_by       = session['user_id'],
                valid_for_days   = days,
            )
            created.append(ticket)

        log = Log(user_id=session['user_id'], ip_address=request.remote_addr,
                  action='ticket_created',
                  details=f'{len(created)} ticket(s) - {duration}min')
        db.session.add(log)
        db.session.commit()

        if len(created) == 1:
            return redirect(url_for('tickets.show_ticket', ticket_id=created[0].id))
        else:
            ids = ','.join(str(t.id) for t in created)
            return redirect(url_for('tickets.batch_view') + f'?ids={ids}')

    except ValueError:
        flash('Valeurs numériques invalides.', 'error')
        return redirect(url_for('tickets.create_ticket'))


@tickets_bp.route('/admin/tickets/<int:ticket_id>')
@admin_required
def show_ticket(ticket_id):
    ticket = Ticket.query.get_or_404(ticket_id)
    return render_template('tickets/show.html',
        ticket=ticket, uses=ticket.uses.order_by(TicketUse.used_at.desc()).all())


@tickets_bp.route('/admin/tickets/batch')
@admin_required
def batch_view():
    ids_param = request.args.get('ids', '')
    ids = [int(x) for x in ids_param.split(',') if x.isdigit()]
    tickets = Ticket.query.filter(Ticket.id.in_(ids)).all()
    return render_template('tickets/batch.html', tickets=tickets)


@tickets_bp.route('/admin/tickets/<int:ticket_id>/qrcode')
@admin_required
def ticket_qrcode(ticket_id):
    ticket = Ticket.query.get_or_404(ticket_id)
    return _generate_qr(ticket)


@tickets_bp.route('/admin/tickets/<int:ticket_id>/toggle')
@admin_required
def toggle_ticket(ticket_id):
    ticket = Ticket.query.get_or_404(ticket_id)
    ticket.is_active = not ticket.is_active
    db.session.commit()
    flash(f'Ticket {ticket.format_code()} {"activé" if ticket.is_active else "désactivé"}.',
          'success')
    return redirect(url_for('tickets.show_ticket', ticket_id=ticket_id))


@tickets_bp.route('/admin/tickets/<int:ticket_id>/delete')
@admin_required
def delete_ticket(ticket_id):
    ticket = Ticket.query.get_or_404(ticket_id)
    code = ticket.format_code()
    db.session.delete(ticket)
    db.session.commit()
    flash(f'Ticket {code} supprimé.', 'success')
    return redirect(url_for('tickets.list_tickets'))


@tickets_bp.route('/admin/tickets/export')
@admin_required
def export_csv():
    tickets = Ticket.query.order_by(Ticket.created_at.desc()).all()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['Code', 'Description', 'Durée (min)', 'Bande passante (kbps)',
                     'Max usages', 'Usages', 'Statut', 'Créé le', 'Expire le'])
    for t in tickets:
        writer.writerow([
            t.format_code(), t.description or '',
            t.duration_minutes, t.bandwidth_kbps,
            t.max_uses, t.uses_count, t.status,
            t.created_at.strftime('%Y-%m-%d %H:%M'),
            t.expires_at.strftime('%Y-%m-%d %H:%M'),
        ])
    output.seek(0)
    return send_file(
        io.BytesIO(output.getvalue().encode('utf-8')),
        mimetype='text/csv',
        as_attachment=True,
        download_name=f'tickets-{datetime.utcnow().strftime("%Y%m%d")}.csv'
    )


# ═══════════════════════════════════════════════════════════════════════════
#  PARTIE PUBLIQUE — Utilisation des tickets
# ═══════════════════════════════════════════════════════════════════════════

@tickets_bp.route('/ticket')
def redeem_form():
    """Page de saisie d'un code de ticket"""
    code = request.args.get('code', '').strip().upper().replace('-', '')
    return render_template('tickets/redeem.html', code=code)


@tickets_bp.route('/ticket/redeem', methods=['POST'])
def redeem():
    """Valide un ticket et ouvre une session"""
    code = request.form.get('code', '').strip().upper().replace('-', '').replace(' ', '')
    client_ip = request.remote_addr

    if not code or len(code) != 8:
        flash('Code de ticket invalide.', 'error')
        return redirect(url_for('tickets.redeem_form'))

    ticket = Ticket.query.filter_by(code=code).first()
    if not ticket:
        flash('Ce ticket n\'existe pas.', 'error')
        log = Log(ip_address=client_ip, action='ticket_redeem_failed',
                  details=f'Code inconnu: {code}')
        db.session.add(log)
        db.session.commit()
        return redirect(url_for('tickets.redeem_form'))

    # Consomme le ticket
    ok, error = ticket.consume(
        ip_address=client_ip,
        user_agent=request.headers.get('User-Agent', '')[:255]
    )

    if not ok:
        flash(f'Ticket non utilisable : {error}', 'error')
        log = Log(ip_address=client_ip, action='ticket_redeem_failed',
                  details=f'{ticket.format_code()}: {error}')
        db.session.add(log)
        db.session.commit()
        return redirect(url_for('tickets.redeem_form'))

    # ── Succès : ouvre la session ──
    firewall.authorize(client_ip,
        user=f'ticket:{ticket.format_code()}',
        reason=f'Ticket {ticket.format_code()} · {ticket.duration_str}')

    log = Log(ip_address=client_ip, action='ticket_redeemed',
              details=f'{ticket.format_code()} ({ticket.duration_str})')
    db.session.add(log)
    db.session.commit()

    # Session limitée
    session['ticket_id']   = ticket.id
    session['ticket_code'] = ticket.format_code()
    session['ticket_expires'] = (datetime.utcnow().timestamp()
                                  + ticket.duration_minutes * 60)

    return redirect(url_for('tickets.redeem_success'))


@tickets_bp.route('/ticket/success')
def redeem_success():
    if 'ticket_id' not in session:
        return redirect(url_for('tickets.redeem_form'))
    ticket = Ticket.query.get(session['ticket_id'])
    if not ticket:
        return redirect(url_for('tickets.redeem_form'))
    return render_template('tickets/success.html',
        ticket=ticket,
        expires_ts=session.get('ticket_expires'))


# ── Helper QR code ─────────────────────────────────────────────────────────

def _generate_qr(ticket):
    """Génère le QR code d'un ticket pointant vers /ticket?code=XXXX"""
    base_url = request.host_url.rstrip('/')
    url = f'{base_url}/ticket?code={ticket.code}'

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_H,
        box_size=10,
        border=2
    )
    qr.add_data(url)
    qr.make(fit=True)

    img = qr.make_image(fill_color="#00ff88", back_color="#0a0e1a")
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    buf.seek(0)
    return send_file(buf, mimetype='image/png')
