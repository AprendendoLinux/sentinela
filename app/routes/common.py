"""Funções compartilhadas pelas rotas."""
from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from .. import scheduler
from ..models import Domain, User
from ..services import checker
from ..services import settings as cfg


def redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "-"


def public_base(request: Request, db: Session) -> str:
    configured = cfg.sys_get(db, "public_url").strip().rstrip("/")
    return configured or str(request.base_url).rstrip("/")


def password_error(password: str, password2: str) -> str | None:
    if len(password) < 8:
        return "A senha precisa de pelo menos 8 caracteres."
    if password != password2:
        return "As senhas não conferem."
    return None


def is_checking(domain_id: int) -> bool:
    return checker.is_running(domain_id) or scheduler.scheduler.get_job(f"check_{domain_id}") is not None


def own_or_404(db: Session, model, obj_id: int, user: User, what: str = "Registro"):
    obj = db.get(model, obj_id)
    if obj is None or obj.user_id != user.id:
        raise HTTPException(404, f"{what} não encontrado")
    return obj


def domain_or_404(db: Session, domain_id: int, user: User) -> Domain:
    return own_or_404(db, Domain, domain_id, user, "Domínio")


def safe_next(value: str | None, default: str) -> str:
    """Só aceita caminhos internos (evita redirecionamento para outro site)."""
    v = (value or "").strip()
    return v if v.startswith("/") and not v.startswith("//") and "\\" not in v else default
