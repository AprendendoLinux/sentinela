"""Configuração dos testes: banco MySQL de teste (DB_* no ambiente) e app sem rede externa."""
import os
import tempfile

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="sentinela-test-"))
os.environ.setdefault("DB_NAME", "sentinela_test")

import pytest  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app import db as dbmod  # noqa: E402


def _reset_schema() -> None:
    with dbmod.engine.begin() as conn:
        conn.execute(text("SET FOREIGN_KEY_CHECKS = 0"))
        for (name,) in conn.execute(text("SHOW TABLES")).all():
            conn.execute(text(f"DROP TABLE `{name}`"))
        conn.execute(text("SET FOREIGN_KEY_CHECKS = 1"))


@pytest.fixture(scope="session", autouse=True)
def database():
    dbmod.wait_for_db(retries=30, delay=1)
    _reset_schema()
    dbmod.migrate()
    yield


@pytest.fixture()
def db():
    s = dbmod.SessionLocal()
    try:
        yield s
    finally:
        s.rollback()
        s.close()


@pytest.fixture()
def clean_tables():
    """Apaga os dados (mantém o schema) entre testes que usam a aplicação inteira."""
    def _clean():
        with dbmod.engine.begin() as conn:
            conn.execute(text("SET FOREIGN_KEY_CHECKS = 0"))
            for (name,) in conn.execute(text("SHOW TABLES")).all():
                if name != "alembic_version":
                    conn.execute(text(f"DELETE FROM `{name}`"))
            conn.execute(text("SET FOREIGN_KEY_CHECKS = 1"))
    _clean()
    yield
    _clean()


@pytest.fixture()
def user(db, clean_tables):
    from app.auth import hash_password
    from app.models import User
    u = User(username="ana", email="ana@exemplo.com.br", password_hash=hash_password("senha-forte-1"))
    db.add(u)
    db.commit()
    return u


@pytest.fixture()
def client(monkeypatch, clean_tables):
    """Cliente HTTP da aplicação com agendador e verificações em segundo plano desligados."""
    from fastapi.testclient import TestClient

    from app import auth, scheduler
    from app.main import app

    monkeypatch.setattr(scheduler, "start", lambda run_now=True: None)
    monkeypatch.setattr(scheduler, "run_one_in_background", lambda domain_id: None)
    monkeypatch.setattr(scheduler, "schedule_user", lambda user_id: None)
    auth._FAILS.clear()
    with TestClient(app, base_url="http://testserver") as c:
        yield c
