from app.services import whois_service as ws
from app.services.registrobr import ReleaseList

BR_RAW = """% Copyright (c) Nic.br
domain:      exemplo.com.br
owner:       Empresa Exemplo LTDA
ownerid:     00.000.000/0001-00
country:     BR
owner-c:     ABC12
tech-c:      ABC12
nserver:     a.dns.br
nsstat:      20261215 AA
nserver:     b.dns.br
dsrecord:    123 ECDSA-SHA-256 AAAA
created:     20100101 #1
changed:     20250101
expires:     20270101
status:      published

nic-hdl-br:  ABC12
person:      Fulano de Tal
e-mail:      fulano@exemplo.com.br
created:     20100101
"""


def test_parse_br():
    info = ws._parse_br("exemplo.com.br", BR_RAW)
    assert info["owner"] == "Empresa Exemplo LTDA"
    assert info["nservers"] == ["a.dns.br", "b.dns.br"]
    assert info["contacts"][0]["role"] == "Titular / Técnico"
    assert ("E-mail", "fulano@exemplo.com.br") in info["contacts"][0]["fields"]


def test_lookup_br_usa_uma_consulta(monkeypatch):
    calls = []
    monkeypatch.setattr(ws.registrobr, "raw_query", lambda q: calls.append(q) or BR_RAW)
    data, raw = ws.lookup("exemplo.com.br")
    assert calls == ["exemplo.com.br"]  # contatos já vieram na resposta: nenhuma consulta extra
    assert data["expiration_date"].startswith("2027-01-01")
    assert data["status"] == ["published"]
    assert data["dnssec"] == "signedDelegation"
    assert data["available"] is False and data["release_hint"] is False


def test_nao_encontrado():
    assert ws.looks_not_found("% No match for naoexiste.com.br")
    assert ws.looks_not_found('No match for "NAOEXISTE.COM".')
    assert ws.looks_not_found("Domain not found.")
    assert ws.looks_not_found("NOT FOUND")
    assert not ws.looks_not_found(BR_RAW)


def test_disponivel_confirmado_pelo_rdap(monkeypatch):
    monkeypatch.setattr(ws.registrobr, "raw_query", lambda q: "% No match for livre.com.br")
    monkeypatch.setattr(ws, "rdap_exists", lambda d: False)
    data, _ = ws.lookup("livre.com.br")
    assert data["available"] is True and data["rdap_confirmed"] is True


def test_rdap_contradiz_whois(monkeypatch):
    monkeypatch.setattr(ws.registrobr, "raw_query", lambda q: "% No match for x.com.br")
    monkeypatch.setattr(ws, "rdap_exists", lambda d: True)
    try:
        ws.lookup("x.com.br")
    except ValueError as e:
        assert "RDAP" in str(e)
    else:
        raise AssertionError("deveria falhar quando WHOIS e RDAP discordam")


def test_lista_de_liberacao():
    text = ("# Processo de liberação no período de 2026-12-09T15:00:00-03:00 a 2026-12-16T15:00:00-03:00\n"
            "# Mais informações em https://registro.br\n001teste.com.br\nOutro.Com.Br\n")
    domains, start, end = ReleaseList.parse(text)
    assert domains == {"001teste.com.br", "outro.com.br"}
    assert start.day == 9 and end.day == 16
