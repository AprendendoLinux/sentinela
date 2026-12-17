"""Login, saída, recuperação de senha e troca obrigatória de senha."""
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from .. import auth
from ..db import get_db
from ..models import PLACEHOLDER_EMAIL_DOMAIN, PasswordReset, User, utcnow
from ..services.notifier import Alert, send_system_mail
from ..utils import EMAIL_RE
from ..web import csrf_protect, flash, render, require_user_any
from .common import client_ip, password_error, public_base, redirect

router = APIRouter(dependencies=[Depends(csrf_protect)])


@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request, db: Session = Depends(get_db)):
    if auth.current_user(request, db):
        return redirect("/")
    return render(request, "login.html")


@router.post("/login")
def login_submit(request: Request, username: str = Form(...), password: str = Form(...),
                 db: Session = Depends(get_db)):
    username = username.strip()
    key = f"{client_ip(request)}|{username.lower()}"
    ip_key = f"ip|{client_ip(request)}"
    if auth.too_many_attempts(key) or auth.too_many_attempts(ip_key, auth.MAX_FAILS_PER_IP):
        return render(request, "login.html", {"error": "Muitas tentativas. Aguarde alguns minutos.",
                                              "username": username}, 429)
    user = db.scalar(select(User).where(User.username == username))
    if user is None:
        auth.burn_password_time(password)
        ok = False
    else:
        ok = auth.verify_password(password, user.password_hash)
    if not ok:
        auth.register_failure(key)
        auth.register_failure(ip_key)
        return render(request, "login.html", {"error": "Usuário ou senha inválidos.",
                                              "username": username}, 401)
    if not user.is_active:
        return render(request, "login.html", {"error": "Este usuário está desativado."}, 403)
    auth.clear_failures(key)
    user.last_login_at = utcnow()
    db.commit()
    auth.login_session(request, user)
    return redirect("/")


@router.post("/logout")
def logout(request: Request):
    request.session.clear()
    return redirect("/login")


@router.get("/forgot", response_class=HTMLResponse)
def forgot_form(request: Request):
    return render(request, "forgot.html")


@router.post("/forgot")
def forgot_submit(request: Request, email: str = Form(...), db: Session = Depends(get_db)):
    email = email.strip().lower()
    key = f"forgot|{client_ip(request)}"
    if auth.too_many_attempts(key):
        return render(request, "forgot.html", {"error": "Muitas tentativas. Aguarde alguns minutos."}, 429)
    auth.register_failure(key)
    user = db.scalar(select(User).where(func.lower(User.email) == email, User.is_active.is_(True)))
    if user and not user.needs_email:
        token = auth.create_reset_token(db, user)
        if token:
            link = f"{public_base(request, db)}/reset/{token}"
            alert = Alert(
                subject="Redefinição de senha", header="Redefinição de senha", severity="info",
                intro=f"Recebemos um pedido para redefinir a senha do usuário **{user.username}**. "
                      "O link abaixo vale por 1 hora e só pode ser usado uma vez.",
                box_title="", box_sub="", rows=[],
                footer="Se você não fez este pedido, ignore este e-mail: sua senha continua a mesma.",
                action=("Criar nova senha", link),
            )
            try:
                send_system_mail(db, alert, user.email, fallback_user_id=user.id)
            except Exception as e:  # noqa: BLE001
                print(f"[!] Falha ao enviar e-mail de recuperação para {user.username}: {e}", flush=True)
                db.execute(delete(PasswordReset).where(PasswordReset.user_id == user.id))
                db.commit()
    return render(request, "forgot.html", {"sent": True})


@router.get("/reset/{token}", response_class=HTMLResponse)
def reset_form(token: str, request: Request, db: Session = Depends(get_db)):
    if auth.find_reset(db, token) is None:
        return render(request, "forgot.html", {"error": "Link inválido ou expirado. Solicite um novo."}, 400)
    return render(request, "reset.html", {"token": token})


@router.post("/reset/{token}")
def reset_submit(token: str, request: Request, password: str = Form(...), password2: str = Form(...),
                 db: Session = Depends(get_db)):
    row = auth.find_reset(db, token)
    if row is None:
        return render(request, "forgot.html", {"error": "Link inválido ou expirado. Solicite um novo."}, 400)
    error = password_error(password, password2)
    if error:
        return render(request, "reset.html", {"token": token, "error": error}, 400)
    user = db.get(User, row.user_id)
    user.password_hash = auth.hash_password(password)
    user.must_change_password = False
    row.used = True
    db.commit()
    request.session.clear()
    flash(request, "Senha redefinida. Entre com a nova senha.")
    return redirect("/login")


@router.get("/account/required", response_class=HTMLResponse)
def required_form(request: Request, user: User = Depends(require_user_any)):
    if not (user.must_change_password or user.needs_email):
        return redirect("/")
    return render(request, "password_required.html", {"user": user})


@router.post("/account/required")
def required_submit(request: Request, password: str = Form(...), password2: str = Form(...),
                    email: str = Form(""), user: User = Depends(require_user_any),
                    db: Session = Depends(get_db)):
    ctx = {"user": user}
    error = password_error(password, password2)
    if not error and auth.verify_password(password, user.password_hash):
        error = "A nova senha deve ser diferente da senha temporária."
    new_email = user.email
    if not error and user.needs_email:
        new_email = email.strip().lower()
        if not EMAIL_RE.match(new_email) or new_email.endswith(PLACEHOLDER_EMAIL_DOMAIN):
            error = "Informe um e-mail válido (obrigatório)."
        elif db.scalar(select(User.id).where(func.lower(User.email) == new_email, User.id != user.id)):
            error = "Este e-mail já está em uso por outro usuário."
    if error:
        return render(request, "password_required.html", {**ctx, "error": error}, 400)
    user.password_hash = auth.hash_password(password)
    user.email = new_email
    user.must_change_password = False
    db.commit()
    auth.login_session(request, user)
    flash(request, "Senha alterada. Bem-vindo!")
    return redirect("/")
