"""Painel geral e varredura completa."""
import json

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from .. import scheduler
from ..config import DB_NAME
from ..db import get_db
from ..models import Change, Contact, Domain, Notification, User
from ..services import checker
from ..services.notifier import email_ready, telegram_ready
from ..web import csrf_protect, flash, render, require_user
from .common import redirect

router = APIRouter(dependencies=[Depends(csrf_protect)])


def _dashboard_ctx(db: Session, user: User) -> dict:
    domains = db.scalars(select(Domain).options(selectinload(Domain.contacts),
                                                selectinload(Domain.exclusive_contacts))
                         .where(Domain.user_id == user.id).order_by(Domain.name)).all()
    order = {"expired": 0, "critical": 1, "warning": 2, "unknown": 3, "ok": 4, "disabled": 5}
    domains = sorted(domains, key=lambda d: (order[d.health],
                                             d.days_left if d.days_left is not None else 10**6))
    stats = {k: 0 for k in order}
    for d in domains:
        stats[d.health] += 1
    recent_changes = db.scalars(
        select(Change).join(Domain).options(selectinload(Change.domain))
        .where(Domain.user_id == user.id).order_by(Change.created_at.desc()).limit(8)
    ).all()
    # Canais usados por algum domínio (contatos marcados ou exclusivos)
    kinds = set(db.scalars(
        select(Contact.kind).outerjoin(Contact.domains)
        .where(Contact.user_id == user.id, or_(Contact.domain_id.is_not(None), Domain.id.is_not(None)))
        .distinct()))
    channel_warnings = []
    if "email" in kinds and not email_ready(db, user.id):
        channel_warnings.append("e-mail (cadastre um remetente SMTP)")
    if "telegram" in kinds and not telegram_ready(db, user.id):
        channel_warnings.append("Telegram (cadastre um bot)")
    sent = dict(db.execute(
        select(Notification.success, func.count(Notification.id))
        .where(Notification.user_id == user.id).group_by(Notification.success)).all())
    chart = [{
        "id": d.id, "name": d.name, "health": d.health,
        "exp": d.expiration_date.isoformat() if d.expiration_date else None,
        "ssl": d.ssl_expires_at.isoformat() if d.ssl_expires_at and d.monitor_ssl else None,
        "days": d.days_left, "ssl_days": d.ssl_days_left if d.monitor_ssl else None,
    } for d in domains]
    mine = {d.id for d in domains}
    return {
        "domains_json": json.dumps(chart).replace("</", "<\\/"),
        "db_name": DB_NAME,
        "domains": domains, "stats": stats, "total": len(domains),
        "paused_count": sum(1 for d in domains if d.alerts_paused),
        "channel_warnings": channel_warnings,
        "recent_changes": recent_changes, "sent_ok": sent.get(True, 0), "sent_fail": sent.get(False, 0),
        "next_run": scheduler.next_run(user.id), "running_all": scheduler.is_running_all(user.id),
        "running": checker.running_ids() & mine,
    }


@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    return render(request, "dashboard.html", {"user": user, "nav": "dashboard", **_dashboard_ctx(db, user)})


@router.get("/partials/fleet", response_class=HTMLResponse)
def fleet_partial(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    ctx = _dashboard_ctx(db, user)
    resp = render(request, "partials/fleet.html", ctx)
    # Varredura terminou: recarrega a página para atualizar indicadores e gráficos
    if request.query_params.get("was") == "1" and not (ctx["running_all"] or ctx["running"]):
        resp.headers["HX-Refresh"] = "true"
    return resp


@router.post("/check-all")
def check_all(request: Request, user: User = Depends(require_user)):
    if scheduler.run_all_in_background(user.id):
        flash(request, "Varredura completa iniciada. Os cartões serão atualizados automaticamente.")
    else:
        flash(request, "Já existe uma varredura em andamento.", "warn")
    return redirect("/")
