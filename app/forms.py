"""Validação dos formulários com Pydantic (mensagens em português)."""
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from .utils import CHAT_RE, DOMAIN_RE, EMAIL_RE, normalize_domain

TOKEN_RE = re.compile(r"\d{5,}:[A-Za-z0-9_-]{20,}")


def errors_of(exc: ValidationError) -> list[str]:
    """Mensagens limpas para a tela (sem o prefixo 'Value error, ' do Pydantic)."""
    out = []
    for e in exc.errors():
        msg = str(e.get("msg", ""))
        out.append(msg.removeprefix("Value error, ") if msg.startswith("Value error") else
                   f"Campo inválido: {'.'.join(str(x) for x in e.get('loc', []))}")
    return out


def split_list(raw: str | None) -> list[str]:
    return [p.strip() for p in re.split(r"[,;\s]+", raw or "") if p.strip()]


def _int(value, default: int, lo: int, hi: int, label: str) -> int:
    if value in (None, ""):
        return default
    try:
        return max(lo, min(int(str(value).strip()), hi))
    except ValueError:
        raise ValueError(f"{label} deve ser um número inteiro.") from None


class _Form(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)


class DomainForm(_Form):
    name: str
    days_threshold: int = 30
    ssl_threshold: int = 14
    enabled: bool = False
    monitor_ssl: bool = False
    notes: str = ""
    smtp_sender_id: int | None = None
    telegram_bot_id: int | None = None
    contact_ids: list[int] = []
    own_emails: list[str] = []
    own_telegrams: list[str] = []

    @field_validator("name", mode="before")
    @classmethod
    def _name(cls, v):
        name = normalize_domain(str(v or ""))
        if not DOMAIN_RE.match(name):
            raise ValueError("Nome de domínio inválido (ex.: suaempresa.com.br).")
        return name

    @field_validator("days_threshold", mode="before")
    @classmethod
    def _dt(cls, v):
        return _int(v, 30, 1, 3650, "O alerta de expiração")

    @field_validator("ssl_threshold", mode="before")
    @classmethod
    def _st(cls, v):
        return _int(v, 14, 1, 365, "O alerta de SSL")

    @field_validator("notes", mode="before")
    @classmethod
    def _notes(cls, v):
        return str(v or "").strip()[:2000]

    @field_validator("smtp_sender_id", "telegram_bot_id", mode="before")
    @classmethod
    def _opt_id(cls, v):
        return int(v) if str(v or "").isdigit() else None

    @field_validator("contact_ids", mode="before")
    @classmethod
    def _ids(cls, v):
        return sorted({int(i) for i in (v or []) if str(i).isdigit()})

    @field_validator("own_emails", mode="before")
    @classmethod
    def _emails(cls, v):
        items = split_list(v) if isinstance(v, str) else list(v or [])
        bad = [e for e in items if not EMAIL_RE.match(e)]
        if bad:
            raise ValueError(f"E-mail inválido: {', '.join(bad)}")
        return list(dict.fromkeys(e.lower() for e in items))

    @field_validator("own_telegrams", mode="before")
    @classmethod
    def _chats(cls, v):
        items = split_list(v) if isinstance(v, str) else list(v or [])
        bad = [c for c in items if not CHAT_RE.match(c)]
        if bad:
            raise ValueError(f"Chat ID do Telegram inválido: {', '.join(bad)}")
        return list(dict.fromkeys(items))

    @classmethod
    def from_form(cls, form) -> "DomainForm":
        return cls(
            name=form.get("name", ""), days_threshold=form.get("days_threshold"),
            ssl_threshold=form.get("ssl_threshold"), enabled=form.get("enabled") == "on",
            monitor_ssl=form.get("monitor_ssl") == "on", notes=form.get("notes", ""),
            smtp_sender_id=form.get("smtp_sender_id"), telegram_bot_id=form.get("telegram_bot_id"),
            contact_ids=form.getlist("contact_ids"), own_emails=form.get("own_emails", ""),
            own_telegrams=form.get("own_telegrams", ""),
        )


class ContactForm(_Form):
    kind: Literal["email", "telegram"]
    value: str
    name: str = ""

    @field_validator("name", mode="before")
    @classmethod
    def _name(cls, v):
        return str(v or "").strip()[:120]

    @field_validator("value")
    @classmethod
    def _value(cls, v, info):
        kind = info.data.get("kind")
        if kind == "email" and EMAIL_RE.match(v):
            return v.lower()
        if kind == "telegram" and CHAT_RE.match(v):
            return v
        raise ValueError("Contato inválido. Use um e-mail ou um Chat ID numérico do Telegram.")


class SmtpSenderForm(_Form):
    name: str
    server: str
    port: int = 587
    security: Literal["starttls", "ssl", "none"] = "starttls"
    username: str = ""
    password: str = ""
    from_email: str
    from_name: str = "Sentinela"
    clear_password: bool = False

    @field_validator("name", "server")
    @classmethod
    def _required(cls, v):
        if not v:
            raise ValueError("Preencha o nome e o servidor.")
        return v[:255]

    @field_validator("port", mode="before")
    @classmethod
    def _port(cls, v):
        try:
            port = int(str(v).strip())
        except ValueError:
            raise ValueError("Porta inválida.") from None
        if not 1 <= port <= 65535:
            raise ValueError("Porta inválida.")
        return port

    @field_validator("from_email")
    @classmethod
    def _from(cls, v):
        if not EMAIL_RE.match(v):
            raise ValueError("Informe um e-mail de remetente válido.")
        return v

    @field_validator("from_name", mode="before")
    @classmethod
    def _from_name(cls, v):
        return (str(v or "").strip() or "Sentinela")[:120]


class BotForm(_Form):
    name: str
    token: str = ""
    editing: bool = False

    @field_validator("name")
    @classmethod
    def _name(cls, v):
        if not v:
            raise ValueError("Informe um nome para o bot.")
        return v[:120]

    @field_validator("token")
    @classmethod
    def _token(cls, v, info):
        if (v or not info.data.get("editing")) and not TOKEN_RE.fullmatch(v):
            raise ValueError("Informe um token de bot válido (123456789:ABC...).")
        return v


class UserSettingsForm(_Form):
    check_time: str
    milestones: str = ""
    daily_below: int = 7
    history_days: int = 365
    alert_on_changes: bool = False

    @field_validator("check_time")
    @classmethod
    def _time(cls, v):
        if not re.fullmatch(r"([01]?\d|2[0-3]):[0-5]\d", v):
            raise ValueError("Horário inválido. Use HH:MM.")
        return v

    @field_validator("milestones", mode="before")
    @classmethod
    def _milestones(cls, v):
        nums = {int(p) for p in split_list(str(v or "")) if p.isdigit()}
        return ",".join(str(n) for n in sorted(nums, reverse=True))

    @field_validator("daily_below", mode="before")
    @classmethod
    def _daily(cls, v):
        return _int(v, 7, 0, 365, "A reta final")

    @field_validator("history_days", mode="before")
    @classmethod
    def _hist(cls, v):
        return _int(v, 365, 0, 3650, "O histórico")
