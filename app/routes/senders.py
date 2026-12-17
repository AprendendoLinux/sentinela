"""Remetentes de cada usuário: servidores SMTP e bots do Telegram."""
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..forms import BotForm, SmtpSenderForm, errors_of
from ..models import SmtpSender, TelegramBot, User
from ..utils import CHAT_RE
from ..web import csrf_protect, flash, render, require_user
from .common import own_or_404, redirect
from .contacts import send_test

router = APIRouter(prefix="/senders", dependencies=[Depends(csrf_protect)])


def _make_default(db: Session, model, user: User, keep) -> None:
    for row in db.scalars(select(model).where(model.user_id == user.id)):
        row.is_default = row is keep


def _ensure_default(db: Session, model, user: User, obj) -> None:
    if not db.scalar(select(model.id).where(model.user_id == user.id, model.is_default.is_(True))):
        obj.is_default = True


def _delete_keeping_default(db: Session, model, user: User, obj) -> None:
    was_default = obj.is_default
    db.delete(obj)
    db.flush()
    if was_default:
        nxt = db.scalars(select(model).where(model.user_id == user.id)).first()
        if nxt:
            nxt.is_default = True


@router.get("", response_class=HTMLResponse)
def senders_page(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    smtp = db.scalars(select(SmtpSender).where(SmtpSender.user_id == user.id)
                      .order_by(SmtpSender.is_default.desc(), SmtpSender.name)).all()
    bots = db.scalars(select(TelegramBot).where(TelegramBot.user_id == user.id)
                      .order_by(TelegramBot.is_default.desc(), TelegramBot.name)).all()
    return render(request, "senders.html", {"user": user, "nav": "senders", "smtp": smtp, "bots": bots})


@router.post("/smtp")
@router.post("/smtp/{sender_id}")
def smtp_save(request: Request, sender_id: int | None = None, name: str = Form(...),
              server: str = Form(...), port: str = Form("587"), security: str = Form("starttls"),
              username: str = Form(""), password: str = Form(""), from_email: str = Form(...),
              from_name: str = Form("Sentinela"), clear_password: str = Form(""),
              user: User = Depends(require_user), db: Session = Depends(get_db)):
    try:
        data = SmtpSenderForm(name=name, server=server, port=port, security=security, username=username,
                              password=password, from_email=from_email, from_name=from_name,
                              clear_password=clear_password == "on")
    except ValidationError as e:
        flash(request, " ".join(errors_of(e)), "err")
        return redirect("/senders")
    s = own_or_404(db, SmtpSender, sender_id, user) if sender_id else SmtpSender(user_id=user.id)
    s.name, s.server, s.port, s.security = data.name, data.server, data.port, data.security
    s.username, s.from_email, s.from_name = data.username, data.from_email, data.from_name
    if data.clear_password:
        s.password = ""
    elif password:  # senha não passa pelo strip: espaços podem fazer parte dela
        s.password = password
    if not sender_id:
        db.add(s)
        db.flush()
        _ensure_default(db, SmtpSender, user, s)
    db.commit()
    flash(request, "Remetente SMTP salvo.")
    return redirect("/senders")


@router.post("/smtp/{sender_id}/default")
def smtp_default(sender_id: int, user: User = Depends(require_user), db: Session = Depends(get_db)):
    _make_default(db, SmtpSender, user, own_or_404(db, SmtpSender, sender_id, user))
    db.commit()
    return redirect("/senders")


@router.post("/smtp/{sender_id}/test")
def smtp_test(sender_id: int, request: Request, user: User = Depends(require_user),
              db: Session = Depends(get_db)):
    s = own_or_404(db, SmtpSender, sender_id, user)
    send_test(request, db, user, "email", user.email, smtp_id=s.id)
    return redirect("/senders")


@router.post("/smtp/{sender_id}/delete")
def smtp_delete(sender_id: int, request: Request, user: User = Depends(require_user),
                db: Session = Depends(get_db)):
    _delete_keeping_default(db, SmtpSender, user, own_or_404(db, SmtpSender, sender_id, user))
    db.commit()
    flash(request, "Remetente removido.")
    return redirect("/senders")


@router.post("/telegram")
@router.post("/telegram/{bot_id}")
def bot_save(request: Request, bot_id: int | None = None, name: str = Form(...), token: str = Form(""),
             user: User = Depends(require_user), db: Session = Depends(get_db)):
    try:
        data = BotForm(name=name, editing=bool(bot_id), token=token)
    except ValidationError as e:
        flash(request, " ".join(errors_of(e)), "err")
        return redirect("/senders")
    b = own_or_404(db, TelegramBot, bot_id, user) if bot_id else TelegramBot(user_id=user.id)
    b.name = data.name
    if data.token:
        b.token = data.token
    if not bot_id:
        db.add(b)
        db.flush()
        _ensure_default(db, TelegramBot, user, b)
    db.commit()
    flash(request, "Bot do Telegram salvo.")
    return redirect("/senders")


@router.post("/telegram/{bot_id}/default")
def bot_default(bot_id: int, user: User = Depends(require_user), db: Session = Depends(get_db)):
    _make_default(db, TelegramBot, user, own_or_404(db, TelegramBot, bot_id, user))
    db.commit()
    return redirect("/senders")


@router.post("/telegram/{bot_id}/test")
def bot_test(bot_id: int, request: Request, chat_id: str = Form(...), user: User = Depends(require_user),
             db: Session = Depends(get_db)):
    b = own_or_404(db, TelegramBot, bot_id, user)
    chat_id = chat_id.strip()
    if not CHAT_RE.match(chat_id):
        flash(request, "Chat ID inválido.", "err")
    else:
        send_test(request, db, user, "telegram", chat_id, bot_id=b.id)
    return redirect("/senders")


@router.post("/telegram/{bot_id}/delete")
def bot_delete(bot_id: int, request: Request, user: User = Depends(require_user),
               db: Session = Depends(get_db)):
    _delete_keeping_default(db, TelegramBot, user, own_or_404(db, TelegramBot, bot_id, user))
    db.commit()
    flash(request, "Bot removido.")
    return redirect("/senders")
