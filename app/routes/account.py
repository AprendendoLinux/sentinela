"""Eventos e configurações da conta do usuário."""
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from .. import auth, scheduler
from ..db import get_db
from ..forms import UserSettingsForm, errors_of
from ..models import Change, Domain, Notification, User
from ..services import settings as cfg
from ..utils import EMAIL_RE
from ..web import csrf_protect, flash, render, require_user
from .common import password_error, redirect

router = APIRouter(dependencies=[Depends(csrf_protect)])


@router.get("/notifications", response_class=HTMLResponse)
def notifications_page(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    items = db.scalars(
        select(Notification).options(selectinload(Notification.domain))
        .where(Notification.user_id == user.id)
        .order_by(Notification.created_at.desc()).limit(300)
    ).all()
    changes = db.scalars(
        select(Change).join(Domain).options(selectinload(Change.domain))
        .where(Domain.user_id == user.id).order_by(Change.created_at.desc()).limit(100)
    ).all()
    return render(request, "notifications.html",
                  {"user": user, "nav": "notifications", "items": items, "changes": changes})


@router.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    return render(request, "settings.html", {
        "user": user, "nav": "settings", "s": cfg.user_snapshot(db, user.id),
        "next_run": scheduler.next_run(user.id),
    })


@router.post("/settings")
async def settings_save(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    form = await request.form()
    try:
        data = UserSettingsForm(check_time=str(form.get("check_time", "")), milestones=form.get("milestones", ""),
                                daily_below=form.get("daily_below"), history_days=form.get("history_days"),
                                alert_on_changes=form.get("alert_on_changes") == "on")
    except ValidationError as e:
        flash(request, " ".join(errors_of(e)), "err")
        return redirect("/settings")
    cfg.set_value(db, user.id, "check_time", data.check_time)
    cfg.set_value(db, user.id, "milestones", data.milestones)
    cfg.set_value(db, user.id, "alert_on_changes", "1" if data.alert_on_changes else "0")
    cfg.set_value(db, user.id, "daily_below", str(data.daily_below))
    cfg.set_value(db, user.id, "history_days", str(data.history_days))
    db.commit()
    scheduler.schedule_user(user.id)
    flash(request, "Configurações salvas.")
    return redirect("/settings")


@router.post("/settings/email")
def settings_email(request: Request, email: str = Form(...), current: str = Form(...),
                   user: User = Depends(require_user), db: Session = Depends(get_db)):
    email = email.strip().lower()
    if not auth.verify_password(current, user.password_hash):
        flash(request, "Senha atual incorreta.", "err")
    elif not EMAIL_RE.match(email):
        flash(request, "E-mail inválido.", "err")
    elif db.scalar(select(User.id).where(func.lower(User.email) == email, User.id != user.id)):
        flash(request, "Este e-mail já está em uso por outro usuário.", "err")
    else:
        user.email = email
        db.commit()
        flash(request, "E-mail atualizado.")
    return redirect("/settings")


@router.post("/settings/password")
def settings_password(request: Request, current: str = Form(...), new: str = Form(...),
                      new2: str = Form(...), user: User = Depends(require_user),
                      db: Session = Depends(get_db)):
    if not auth.verify_password(current, user.password_hash):
        error = "Senha atual incorreta."
    else:
        error = password_error(new, new2)
    if error:
        flash(request, error, "err")
    else:
        user.password_hash = auth.hash_password(new)
        user.must_change_password = False
        db.commit()
        auth.login_session(request, user)
        flash(request, "Senha alterada.")
    return redirect("/settings")
