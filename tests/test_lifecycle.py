from datetime import UTC, datetime, timedelta

from app.services.lifecycle import classify, label, transition_alert_needed

NOW = datetime(2026, 12, 17, tzinfo=UTC)
FUTURO = NOW + timedelta(days=100)
PASSADO = NOW - timedelta(days=3)


def w(status=(), **extra):
    return {"available": False, "status": list(status), **extra}


def test_ativo():
    assert classify(w(["clientTransferProhibited"]), FUTURO, None, NOW) == "active"


def test_expirado():
    assert classify(w(), PASSADO, None, NOW) == "expired"


def test_suspenso():
    assert classify(w(["clientHold"]), FUTURO, None, NOW) == "hold"
    assert classify(w(["on-hold"]), FUTURO, None, NOW) == "hold"


def test_expirado_vence_suspenso():
    assert classify(w(["on-hold"]), PASSADO, None, NOW) == "expired"


def test_resgate_e_exclusao():
    assert classify(w(["redemptionPeriod"]), PASSADO, None, NOW) == "redemption"
    assert classify(w(["pendingDelete", "redemptionPeriod"]), PASSADO, None, NOW) == "pending_delete"


def test_disponivel():
    assert classify({"available": True}, None, None, NOW) == "available"


def test_liberacao_pela_lista_do_registro_br():
    assert classify(None, PASSADO, {"start": "x"}, NOW) == "release"
    assert classify(w(), PASSADO, {"start": "x"}, NOW) == "release"


def test_liberacao_pelo_texto_do_whois():
    assert classify(w(release_hint=True), PASSADO, None, NOW) == "release"


def test_sem_dados():
    assert classify(None, None, None, NOW) is None


def test_transicao():
    assert transition_alert_needed("active", "expired")
    assert not transition_alert_needed(None, "expired")  # primeira classificação não alerta
    assert not transition_alert_needed("active", "active")
    assert label("release") == "Em processo de liberação"
