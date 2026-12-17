import pytest
from pydantic import ValidationError

from app.forms import DomainForm, SmtpSenderForm, UserSettingsForm, errors_of
from app.routes.common import safe_next
from app.services.netguard import is_public_ip


class FakeForm(dict):
    def getlist(self, k):
        v = self.get(k, [])
        return v if isinstance(v, list) else [v]


def test_domain_form_limpa_url_e_contatos():
    f = DomainForm.from_form(FakeForm(name="https://www.Exemplo.com.br/x", days_threshold="40",
                                      own_emails="A@x.com.br, b@x.com.br\na@x.com.br", own_telegrams="-100123456",
                                      contact_ids=["3", "x", "3"], enabled="on"))
    assert f.name == "exemplo.com.br"
    assert f.own_emails == ["a@x.com.br", "b@x.com.br"]
    assert f.own_telegrams == ["-100123456"]
    assert f.contact_ids == [3]
    assert f.enabled and not f.monitor_ssl


def test_domain_form_erros_em_portugues():
    with pytest.raises(ValidationError) as e:
        DomainForm.from_form(FakeForm(name="nada", own_emails="nao-e-email"))
    msgs = errors_of(e.value)
    assert "Nome de domínio inválido (ex.: suaempresa.com.br)." in msgs
    assert any(m.startswith("E-mail inválido") for m in msgs)


def test_smtp_form():
    with pytest.raises(ValidationError):
        SmtpSenderForm(name="x", server="smtp", port="99999", from_email="a@b.com")
    s = SmtpSenderForm(name="x", server="smtp", port="465", security="ssl", from_email="a@b.com", from_name="")
    assert s.port == 465 and s.from_name == "Sentinela"


def test_settings_form():
    s = UserSettingsForm(check_time="7:30", milestones="7, 30;30 x 60", daily_below="900", history_days="")
    assert s.milestones == "60,30,7" and s.daily_below == 365 and s.history_days == 365


@pytest.mark.parametrize("ip,public", [("8.8.8.8", True), ("127.0.0.1", False), ("10.1.2.3", False),
                                       ("172.20.0.1", False), ("169.254.169.254", False), ("::1", False),
                                       ("::ffff:127.0.0.1", False), ("2606:4700::1", True)])
def test_ssrf(ip, public):
    assert is_public_ip(ip) is public


def test_safe_next():
    assert safe_next("/domains/3", "/") == "/domains/3"
    assert safe_next("https://mal.com", "/") == "/"
    assert safe_next("//mal.com", "/") == "/"
