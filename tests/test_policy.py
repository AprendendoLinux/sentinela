"""Política de alertas: marcos, limite diário, pausa e mudança de estágio."""
from datetime import timedelta

import pytest

from app.models import Change, Contact, Domain, Notification, SmtpSender, utcnow
from app.services import checker


@pytest.fixture()
def domain(db, user):
    s = SmtpSender(user_id=user.id, name="smtp", server="smtp.exemplo", from_email="a@exemplo.com.br",
                   is_default=True)
    d = Domain(user_id=user.id, name="exemplo.com.br", days_threshold=30, ssl_threshold=14,
               monitor_ssl=False, lifecycle="active", expiration_date=utcnow() + timedelta(days=20, hours=1))
    db.add_all([s, d])
    db.flush()
    d.exclusive_contacts.append(Contact(user_id=user.id, kind="email", value="so-este@exemplo.com.br"))
    db.commit()
    return d


@pytest.fixture()
def sent(monkeypatch):
    calls = []

    def fake_dispatch(db, user_id, domain, alert, kind, **kw):
        calls.append((kind, alert.subject, kw.get("emails")))
        n = Notification(user_id=user_id, domain_id=domain.id, kind=kind, channel="email",
                         target="x", success=True, days_left=kw.get("days_left"), ref_date=kw.get("ref_date"),
                         subject=alert.subject)
        db.add(n)
        db.commit()
        return [n]

    monkeypatch.setattr(checker, "dispatch", fake_dispatch)
    return calls


def test_contato_exclusivo_recebe_alerta(db, domain, sent):
    checker._notify(db, domain, [])
    assert sent == [("domain_expiry", sent[0][1], ["so-este@exemplo.com.br"])]


def test_no_maximo_um_aviso_por_dia(db, domain, sent):
    checker._notify(db, domain, [])
    checker._notify(db, domain, [])
    assert len(sent) == 1


def test_pausado_nao_manda_lembrete(db, domain, sent):
    domain.alerts_paused = True
    db.commit()
    checker._notify(db, domain, [Change(domain_id=domain.id, field="Registros MX", old_value="a",
                                        new_value="b", severity="warning")])
    assert sent == []


def test_pausado_avisa_mudanca_de_estagio(db, domain, sent):
    domain.alerts_paused = True
    domain.lifecycle = "release"
    db.commit()
    checker._notify(db, domain, [], "expired", "release")
    assert [k for k, *_ in sent] == ["lifecycle"]
    assert "processo de liberação" in sent[0][1]


def test_pausado_avisa_mudanca_de_status(db, domain, sent):
    domain.alerts_paused = True
    db.commit()
    ch = Change(domain_id=domain.id, field="Status do domínio", old_value="published", new_value="on-hold",
                severity="critical")
    checker._notify(db, domain, [ch])
    assert [k for k, *_ in sent] == ["lifecycle"]


def test_disponivel_nao_repete_lembrete_de_expiracao(db, domain, sent):
    domain.expiration_date = utcnow() - timedelta(days=60)
    domain.lifecycle = "available"
    db.commit()
    checker._notify(db, domain, [], "pending_delete", "available")
    assert [k for k, *_ in sent] == ["lifecycle"]
    assert "DISPONÍVEL" in sent[0][1]


def test_detecta_estagio_no_run_check(db, domain, monkeypatch, sent):
    """Ciclo completo com WHOIS simulado: domínio que estava ativo aparece livre (e é confirmado)."""
    domain.alerts_paused = True
    db.commit()
    livre = {"available": True, "status": [], "nameservers": [], "registrar": None,
             "expiration_date": None, "creation_date": None}
    monkeypatch.setattr(checker.whois_service, "lookup", lambda name: (dict(livre), "% No match"))
    monkeypatch.setattr(checker.dns_service, "lookup", lambda name: (_ for _ in ()).throw(LookupError("x")))
    monkeypatch.setattr(checker.http_service, "lookup", lambda name: {"online": False})
    monkeypatch.setattr(checker.registrobr.release_list, "info", lambda name: None)
    monkeypatch.setattr(checker.time, "sleep", lambda s: None)
    checker.run_check(domain.id)
    db.commit()  # nova transação: no REPEATABLE READ a anterior não vê o que o app gravou
    db.expire_all()
    d = db.get(Domain, domain.id)
    assert d.lifecycle == "available"
    assert d.expiration_date is not None  # mantém a última data conhecida
    assert [k for k, *_ in sent] == ["lifecycle"]
