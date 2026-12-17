"""Estágio do ciclo de vida do domínio, a partir do WHOIS e da lista de liberação do registro.br.

gTLDs (.com, .net...):  ativo → expirado → resgate (redemptionPeriod) → exclusão pendente
                        (pendingDelete) → disponível
.br (registro.br):      ativo → expirado/congelado → processo de liberação → disponível
"""
from datetime import UTC, datetime

# chave: (rótulo, severidade do alerta ao ENTRAR no estágio, explicação)
STAGES: dict[str, tuple[str, str, str]] = {
    "active": ("Ativo", "info", "O domínio está registrado e dentro da validade."),
    "hold": ("Suspenso (on-hold)", "critical",
             "O domínio está suspenso e não é publicado no DNS: sites e e-mails param de funcionar."),
    "expired": ("Expirado", "critical",
                "A data de expiração passou. Ainda é possível renovar com o registrador."),
    "redemption": ("Em resgate (redemption)", "critical",
                   "O domínio expirou e está no período de resgate: a renovação ainda é possível, "
                   "mas costuma ter taxa extra."),
    "pending_delete": ("Exclusão pendente", "critical",
                       "O domínio será apagado nos próximos dias e ficará disponível para qualquer pessoa."),
    "release": ("Em processo de liberação", "critical",
                "O registro.br colocou o domínio no processo de liberação: ele será oferecido a "
                "outros interessados."),
    "available": ("Disponível para registro", "critical",
                  "O domínio não está mais registrado: qualquer pessoa pode registrá-lo agora."),
}

HOLD = {"clienthold", "serverhold", "on-hold", "onhold", "suspended", "inactive"}
REDEMPTION = {"redemptionperiod", "pendingrestore"}
PENDING_DELETE = {"pendingdelete"}


def label(stage: str | None) -> str:
    return STAGES.get(stage or "", ("Desconhecido",))[0]


def classify(whois: dict | None, expiration: datetime | None, release: dict | None,
             now: datetime | None = None) -> str | None:
    """Devolve o estágio atual ou None quando não há dados suficientes."""
    if release:
        return "release"
    if whois is None:
        return None
    if whois.get("available"):
        return "available"
    if whois.get("release_hint"):
        return "release"
    status = {str(s).lower().replace(" ", "") for s in whois.get("status") or []}
    if status & PENDING_DELETE:
        return "pending_delete"
    if status & REDEMPTION:
        return "redemption"
    now = now or datetime.now(UTC)
    if expiration and expiration < now:
        return "expired"
    if status & HOLD:
        return "hold"
    return "active"


def transition_alert_needed(old: str | None, new: str | None) -> bool:
    """Alerta só em mudança real de estágio (a primeira classificação não alerta)."""
    return bool(old and new and old != new)
