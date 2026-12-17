"""Contatos cadastrados (reutilizáveis em vários domínios) e mensagens de teste."""
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from ..db import get_db
from ..forms import ContactForm, errors_of
from ..models import Contact, Domain, User
from ..services.notifier import Alert, dispatch, email_ready, telegram_ready
from ..web import csrf_protect, flash, render, require_user
from .common import redirect

router = APIRouter(dependencies=[Depends(csrf_protect)])


def _own_shared(db: Session, contact_id: int, user: User) -> Contact | None:
    c = db.get(Contact, contact_id)
    return c if c is not None and c.user_id == user.id and c.domain_id is None else None


def send_test(request: Request, db: Session, user: User, channel: str, target: str,
              smtp_id: int | None = None, bot_id: int | None = None) -> None:
    alert = Alert(
        subject="Teste de notificação", header="Teste de notificação", severity="info",
        intro="Se você recebeu esta mensagem, o canal está configurado corretamente no **Sentinela**.",
        box_title="Tudo certo!", box_sub="Mensagem de teste enviada pela interface",
        rows=[("Canal", "E-mail" if channel == "email" else "Telegram"), ("Destino", target)],
    )
    if channel == "email" and not email_ready(db, user.id):
        flash(request, "Cadastre um remetente SMTP em Remetentes antes de testar o e-mail.", "err")
        return
    if channel == "telegram" and not telegram_ready(db, user.id):
        flash(request, "Cadastre um bot do Telegram em Remetentes antes de testar.", "err")
        return
    probe = Domain(smtp_sender_id=smtp_id, telegram_bot_id=bot_id) if (smtp_id or bot_id) else None
    res = dispatch(db, user.id, probe, alert, "test",
                   emails=[target] if channel == "email" else [],
                   chats=[target] if channel == "telegram" else [])
    if res and res[0].success:
        flash(request, f"Mensagem de teste enviada para {target}.")
    else:
        flash(request, f"Falha ao enviar para {target}: {res[0].error if res else 'sem resultado'}", "err")


@router.get("/contacts", response_class=HTMLResponse)
def contacts_page(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    contacts = db.scalars(
        select(Contact).options(selectinload(Contact.domains))
        .where(Contact.user_id == user.id, Contact.domain_id.is_(None))
        .order_by(Contact.kind, Contact.name, Contact.value)
    ).all()
    exclusive = db.scalars(
        select(Contact).options(selectinload(Contact.owner_domain))
        .where(Contact.user_id == user.id, Contact.domain_id.is_not(None))
        .order_by(Contact.kind, Contact.value)
    ).all()
    return render(request, "contacts.html", {"user": user, "nav": "contacts", "contacts": contacts,
                                             "exclusive": exclusive})


@router.post("/contacts")
def contacts_create(request: Request, kind: str = Form(...), value: str = Form(...), name: str = Form(""),
                    user: User = Depends(require_user), db: Session = Depends(get_db)):
    try:
        data = ContactForm(kind=kind, value=value, name=name)
    except ValidationError as e:
        flash(request, " ".join(errors_of(e)), "err")
        return redirect("/contacts")
    c = db.scalar(select(Contact).where(Contact.user_id == user.id, Contact.domain_id.is_(None),
                                        Contact.kind == data.kind, Contact.value == data.value))
    if c is None:
        c = Contact(user_id=user.id, kind=data.kind, value=data.value, name=data.name)
        db.add(c)
    elif data.name:
        c.name = data.name
    db.commit()
    flash(request, "Contato salvo.")
    return redirect("/contacts")


@router.post("/contacts/{contact_id}/rename")
def contacts_rename(contact_id: int, request: Request, name: str = Form(""),
                    user: User = Depends(require_user), db: Session = Depends(get_db)):
    c = _own_shared(db, contact_id, user)
    if c:
        c.name = name.strip()[:120]
        db.commit()
        flash(request, "Contato atualizado.")
    return redirect("/contacts")


@router.post("/contacts/{contact_id}/test")
def contacts_test(contact_id: int, request: Request, user: User = Depends(require_user),
                  db: Session = Depends(get_db)):
    c = db.get(Contact, contact_id)
    if c is not None and c.user_id == user.id:
        send_test(request, db, user, c.kind, c.value)
    return redirect("/contacts")


@router.post("/contacts/{contact_id}/share")
def contacts_share(contact_id: int, request: Request, user: User = Depends(require_user),
                   db: Session = Depends(get_db)):
    """Transforma um contato exclusivo em contato cadastrado (continua marcado no domínio)."""
    c = db.get(Contact, contact_id)
    if c is None or c.user_id != user.id or c.domain_id is None:
        return redirect("/contacts")
    dom = c.owner_domain
    existing = db.scalar(select(Contact).where(Contact.user_id == user.id, Contact.domain_id.is_(None),
                                               Contact.kind == c.kind, Contact.value == c.value))
    if existing:
        db.delete(c)
        target = existing
    else:
        c.domain_id = None
        target = c
    db.flush()
    if dom is not None and target not in dom.contacts:
        dom.contacts.append(target)
    db.commit()
    flash(request, f"{target.value} agora está em Contatos e pode ser usado em outros domínios.")
    return redirect("/contacts")


@router.post("/contacts/{contact_id}/delete")
def contacts_delete(contact_id: int, request: Request, user: User = Depends(require_user),
                    db: Session = Depends(get_db)):
    c = db.get(Contact, contact_id)
    if c is not None and c.user_id == user.id:
        db.delete(c)
        db.commit()
        flash(request, "Contato removido.")
    return redirect("/contacts")
