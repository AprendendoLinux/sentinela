"""Cadastro, panorama, verificação e pausa de alertas de cada domínio."""
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import scheduler
from ..db import get_db
from ..forms import DomainForm, errors_of
from ..models import Check, Contact, Domain, SmtpSender, TelegramBot, User, utcnow
from ..services import lifecycle
from ..web import csrf_protect, flash, render, require_user
from .common import domain_or_404, is_checking, redirect, safe_next

router = APIRouter(prefix="/domains", dependencies=[Depends(csrf_protect)])

SUMMARY_FIELDS = ("expiration_date", "creation_date", "registrar", "whois_status", "nameservers", "dnssec",
                  "ssl_expires_at", "ssl_issuer", "ssl_valid", "http_status", "http_ms", "email_score",
                  "last_checked_at", "last_error", "lifecycle", "lifecycle_since")


def _form_ctx(db: Session, user: User, domain: Domain | None, **extra) -> dict:
    # Só os contatos cadastrados (os exclusivos de outros domínios não aparecem aqui)
    contacts = db.scalars(select(Contact).where(Contact.user_id == user.id, Contact.domain_id.is_(None))
                          .order_by(Contact.kind, Contact.name, Contact.value)).all()
    smtp = db.scalars(select(SmtpSender).where(SmtpSender.user_id == user.id).order_by(SmtpSender.name)).all()
    bots = db.scalars(select(TelegramBot).where(TelegramBot.user_id == user.id).order_by(TelegramBot.name)).all()
    own = domain.exclusive_contacts if domain is not None else []
    return {"domain": domain, "contacts": contacts, "smtp_senders": smtp, "bots": bots,
            "own_emails": "\n".join(c.value for c in own if c.kind == "email"),
            "own_telegrams": "\n".join(c.value for c in own if c.kind == "telegram"),
            "nav": "dashboard" if domain else "domains", **extra}


def _owned_id(db: Session, model, obj_id: int | None, user: User) -> int | None:
    if obj_id is None:
        return None
    obj = db.get(model, obj_id)
    return obj.id if obj is not None and obj.user_id == user.id else None


def _sync_exclusive(d: Domain, user: User, kind: str, values: list[str]) -> None:
    wanted = list(dict.fromkeys(values))
    current = [c for c in d.exclusive_contacts if c.kind == kind]
    for c in current:
        if c.value not in wanted:
            d.exclusive_contacts.remove(c)
    have = {c.value for c in current}
    for v in wanted:
        if v not in have:
            d.exclusive_contacts.append(Contact(user_id=user.id, kind=kind, value=v, name=""))


def _apply(db: Session, user: User, d: Domain, data: DomainForm) -> list[str]:
    clash = db.scalar(select(Domain.id).where(Domain.user_id == user.id, Domain.name == data.name,
                                              Domain.id != (d.id or 0)))
    if clash:
        return [f"O domínio {data.name} já está cadastrado."]
    d.user_id = user.id
    d.name = data.name
    d.days_threshold, d.ssl_threshold = data.days_threshold, data.ssl_threshold
    d.enabled, d.monitor_ssl, d.notes = data.enabled, data.monitor_ssl, data.notes
    d.smtp_sender_id = _owned_id(db, SmtpSender, data.smtp_sender_id, user)
    d.telegram_bot_id = _owned_id(db, TelegramBot, data.telegram_bot_id, user)
    d.contacts = list(db.scalars(select(Contact).where(
        Contact.id.in_(data.contact_ids), Contact.user_id == user.id, Contact.domain_id.is_(None)))) \
        if data.contact_ids else []
    _sync_exclusive(d, user, "email", data.own_emails)
    _sync_exclusive(d, user, "telegram", data.own_telegrams)
    return []


def _form_error(request: Request, db: Session, user: User, domain: Domain | None, form, errors: list[str]):
    ctx = _form_ctx(db, user, domain)
    ctx.update(own_emails=form.get("own_emails", ""), own_telegrams=form.get("own_telegrams", ""))
    return render(request, "domain_form.html", {"user": user, "errors": errors, "form": form, **ctx}, 400)


@router.get("/new", response_class=HTMLResponse)
def domain_new(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    return render(request, "domain_form.html", {"user": user, **_form_ctx(db, user, None)})


@router.post("/new")
async def domain_create(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    form = await request.form()
    try:
        data = DomainForm.from_form(form)
    except ValidationError as e:
        return _form_error(request, db, user, None, form, errors_of(e))
    d = Domain()
    with db.no_autoflush:
        errors = _apply(db, user, d, data)
    if errors:
        db.rollback()
        return _form_error(request, db, user, None, form, errors)
    db.add(d)
    db.commit()
    scheduler.run_one_in_background(d.id)
    flash(request, f"{d.name} cadastrado. A primeira varredura já começou.")
    return redirect(f"/domains/{d.id}")


@router.get("/{domain_id}", response_class=HTMLResponse)
def domain_detail(domain_id: int, request: Request, user: User = Depends(require_user),
                  db: Session = Depends(get_db)):
    d = domain_or_404(db, domain_id, user)
    checks = db.scalars(
        select(Check).where(Check.domain_id == d.id).order_by(Check.created_at.desc()).limit(60)
    ).all()
    latest = next((c for c in checks), None)
    last_ok = next((c for c in checks if c.success), None)
    return render(request, "domain_detail.html", {
        "user": user, "nav": "dashboard", "d": d, "latest": latest, "last_ok": last_ok,
        "checks": checks, "checking": is_checking(d.id),
        "changes": d.changes[:50], "notifications": d.notifications[:50],
        "stage_label": lifecycle.label(d.lifecycle) if d.lifecycle else None,
        "stage_info": lifecycle.STAGES.get(d.lifecycle or ""),
    })


@router.get("/{domain_id}/status", response_class=HTMLResponse)
def domain_status(domain_id: int, request: Request, user: User = Depends(require_user),
                  db: Session = Depends(get_db)):
    d = domain_or_404(db, domain_id, user)
    checking = is_checking(d.id)
    resp = render(request, "partials/check_button.html", {"d": d, "checking": checking})
    # Quando terminar, recarrega a página para mostrar os dados novos
    if not checking and request.query_params.get("was") == "1":
        resp.headers["HX-Refresh"] = "true"
    return resp


@router.post("/{domain_id}/check", response_class=HTMLResponse)
def domain_check(domain_id: int, request: Request, user: User = Depends(require_user),
                 db: Session = Depends(get_db)):
    d = domain_or_404(db, domain_id, user)
    if not is_checking(d.id):
        scheduler.run_one_in_background(d.id)
    if request.headers.get("HX-Request"):
        return render(request, "partials/check_button.html", {"d": d, "checking": True})
    return redirect(f"/domains/{d.id}")


@router.post("/{domain_id}/pause")
def domain_pause(domain_id: int, request: Request, next: str = Form(""),
                  user: User = Depends(require_user), db: Session = Depends(get_db)):
    d = domain_or_404(db, domain_id, user)
    d.alerts_paused = True
    d.paused_at = utcnow()
    db.commit()
    flash(request, f"Alertas de {d.name} pausados. Você só será avisado quando o status do domínio mudar.")
    return redirect(safe_next(next, f"/domains/{d.id}"))


@router.post("/{domain_id}/resume")
def domain_resume(domain_id: int, request: Request, next: str = Form(""),
                  user: User = Depends(require_user), db: Session = Depends(get_db)):
    d = domain_or_404(db, domain_id, user)
    d.alerts_paused = False
    d.paused_at = None
    db.commit()
    flash(request, f"Alertas de {d.name} retomados.")
    return redirect(safe_next(next, f"/domains/{d.id}"))


@router.get("/{domain_id}/edit", response_class=HTMLResponse)
def domain_edit(domain_id: int, request: Request, user: User = Depends(require_user),
                db: Session = Depends(get_db)):
    d = domain_or_404(db, domain_id, user)
    return render(request, "domain_form.html", {"user": user, **_form_ctx(db, user, d)})


@router.post("/{domain_id}/edit")
async def domain_update(domain_id: int, request: Request, user: User = Depends(require_user),
                        db: Session = Depends(get_db)):
    d = domain_or_404(db, domain_id, user)
    old_name = d.name
    form = await request.form()
    try:
        data = DomainForm.from_form(form)
    except ValidationError as e:
        return _form_error(request, db, user, d, form, errors_of(e))
    with db.no_autoflush:
        errors = _apply(db, user, d, data)
    if errors:
        db.rollback()
        return _form_error(request, db, user, domain_or_404(db, domain_id, user), form, errors)
    renamed = d.name != old_name
    if renamed:
        # Dados antigos pertencem a outro domínio
        for attr in SUMMARY_FIELDS:
            setattr(d, attr, None)
        d.alerts_paused, d.paused_at = False, None
        for c in list(d.checks):
            db.delete(c)
    db.commit()
    if renamed:
        scheduler.run_one_in_background(d.id)
    flash(request, "Alterações salvas.")
    return redirect(f"/domains/{d.id}")


@router.post("/{domain_id}/delete")
def domain_delete(domain_id: int, request: Request, user: User = Depends(require_user),
                  db: Session = Depends(get_db)):
    d = domain_or_404(db, domain_id, user)
    name = d.name
    db.delete(d)
    db.commit()
    flash(request, f"{name} removido do monitoramento.")
    return redirect("/")
