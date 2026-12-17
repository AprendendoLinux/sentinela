"""Fluxos da interface: contatos exclusivos, pausa, proxy e senha temporária fora do cookie."""
import base64
import json

from sqlalchemy import select

from app.config import APP_VERSION
from app.models import Contact, Domain

from .helpers import csrf_of, login


def _new_domain(client, csrf, name, **extra):
    data = {"csrf": csrf, "name": name, "days_threshold": "30", "ssl_threshold": "14", "enabled": "on", **extra}
    return client.post("/domains/new", data=data, follow_redirects=False)


def test_contatos_do_formulario_sao_exclusivos(client, user, db):
    csrf = login(client)
    r = _new_domain(client, csrf, "um.com.br", own_emails="infra@um.com.br", own_telegrams="123456789")
    assert r.status_code == 303
    r = _new_domain(client, csrf, "dois.com.br")
    assert r.status_code == 303
    um = db.scalar(select(Domain).where(Domain.name == "um.com.br"))
    dois = db.scalar(select(Domain).where(Domain.name == "dois.com.br"))
    # O formulário do outro domínio não mostra o contato exclusivo
    page = client.get(f"/domains/{dois.id}/edit").text
    assert "infra@um.com.br" not in page
    # O do próprio domínio mostra, já preenchido no campo de texto
    page = client.get(f"/domains/{um.id}/edit").text
    assert "infra@um.com.br" in page and "123456789" in page
    excl = db.scalars(select(Contact).where(Contact.domain_id == um.id)).all()
    assert {c.value for c in excl} == {"infra@um.com.br", "123456789"}
    # Apagar o texto remove o contato exclusivo
    r = client.post(f"/domains/{um.id}/edit", data={"csrf": csrf, "name": "um.com.br", "days_threshold": "30",
                                                     "ssl_threshold": "14", "own_emails": "", "own_telegrams": ""},
                    follow_redirects=False)
    assert r.status_code == 303
    db.commit()  # nova transação: no REPEATABLE READ a anterior não vê o que o app gravou
    db.expire_all()
    assert db.scalars(select(Contact).where(Contact.domain_id == um.id)).all() == []


def test_mesmo_email_exclusivo_em_dois_dominios(client, user, db):
    csrf = login(client)
    assert _new_domain(client, csrf, "a.com.br", own_emails="x@x.com.br").status_code == 303
    assert _new_domain(client, csrf, "b.com.br", own_emails="x@x.com.br").status_code == 303
    assert len(db.scalars(select(Contact).where(Contact.value == "x@x.com.br")).all()) == 2


def test_pausar_e_retomar(client, user, db):
    csrf = login(client)
    _new_domain(client, csrf, "pausa.com.br")
    d = db.scalar(select(Domain).where(Domain.name == "pausa.com.br"))
    page = client.get(f"/domains/{d.id}").text
    assert "Pausar alertas" in page
    r = client.post(f"/domains/{d.id}/pause", data={"csrf": csrf, "next": "https://mal.com"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"/domains/{d.id}"
    db.commit()  # nova transação: no REPEATABLE READ a anterior não vê o que o app gravou
    db.expire_all()
    assert db.get(Domain, d.id).alerts_paused
    assert "Retomar alertas" in client.get(f"/domains/{d.id}").text
    client.post(f"/domains/{d.id}/resume", data={"csrf": csrf})
    db.commit()  # nova transação: no REPEATABLE READ a anterior não vê o que o app gravou
    db.expire_all()
    assert not db.get(Domain, d.id).alerts_paused


def test_outro_usuario_nao_pausa(client, user, db):
    from app.auth import hash_password
    from app.models import User
    outro = User(username="bia", email="bia@x.com.br", password_hash=hash_password("senha-forte-2"))
    d = Domain(user_id=user.id, name="dela.com.br")
    db.add_all([outro, d])
    db.commit()
    csrf = login(client, "bia", "senha-forte-2")
    r = client.post(f"/domains/{d.id}/pause", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 404


def test_xff_forjado_nao_burla_limite_de_login(client, user):
    page = client.get("/login")
    csrf = csrf_of(page.text)
    codes = []
    for i in range(10):
        r = client.post("/login", data={"username": "ana", "password": "errada", "csrf": csrf},
                        headers={"X-Forwarded-For": f"203.0.113.{i}"})
        codes.append(r.status_code)
    # O TestClient conecta como "testclient" (não confiável): o cabeçalho é ignorado e o limite vale
    assert codes[-1] == 429


def test_rodape_padrao(client, user):
    login(client)
    html = client.get("/").text
    assert f"Sentinela - Versão {APP_VERSION} - Desenvolvido por" in html
    assert 'href="https://henrique.tec.br"' in html


def test_senha_temporaria_nao_vai_para_o_cookie(client, db, clean_tables):
    from app.auth import hash_password
    from app.models import User
    db.add(User(username="root1", email="r@x.com.br", is_admin=True, password_hash=hash_password("senha-forte-1")))
    db.commit()
    csrf = login(client, "root1")
    r = client.post("/admin/users", data={"csrf": csrf, "username": "novo", "email": "novo@x.com.br",
                                          "password": "TempSenha99"})
    assert r.status_code == 200 and "TempSenha99" in r.text
    cookie = client.cookies.get("sentinela_session")
    payload = base64.b64decode(cookie.split(".")[0] + "==").decode()
    assert "TempSenha99" not in json.dumps(payload)
