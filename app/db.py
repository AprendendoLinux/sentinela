"""Engine MySQL, sessão e migrações (Alembic)."""
import time
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import DATABASE_URL

engine = create_engine(
    DATABASE_URL, pool_pre_ping=True, pool_recycle=1800, pool_size=10, max_overflow=20,
)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
BASE_REVISION = "0001"  # schema da 3.0.4, criado sem Alembic


class Base(DeclarativeBase):
    pass


def _alembic_config():
    from alembic.config import Config
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    return cfg


def wait_for_db(retries: int = 90, delay: float = 2.0) -> None:
    last = None
    for attempt in range(1, retries + 1):
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return
        except Exception as e:  # noqa: BLE001
            last = e
            print(f"[~] Aguardando o banco de dados ({attempt}/{retries}): {type(e).__name__}", flush=True)
            time.sleep(delay)
    raise RuntimeError(f"Banco de dados indisponível: {last}")


def migrate() -> None:
    """Leva o banco até a última versão do schema.

    Banco vazio: cria tudo pelas migrações. Banco da 3.x (sem tabela do Alembic): carimba a
    revisão base, que corresponde exatamente ao schema antigo, e aplica as seguintes.
    """
    from alembic import command

    cfg = _alembic_config()
    with engine.begin() as conn:
        tables = set(inspect(conn).get_table_names())
        cfg.attributes["connection"] = conn
        if "users" in tables and "alembic_version" not in tables:
            print(f"[*] Banco da versão 3.x encontrado: marcando a revisão base {BASE_REVISION}.", flush=True)
            command.stamp(cfg, BASE_REVISION)
        command.upgrade(cfg, "head")


def init_db(retries: int = 90, delay: float = 2.0) -> None:
    from . import models  # noqa: F401 — registra as tabelas
    wait_for_db(retries, delay)
    migrate()


@contextmanager
def session_scope():
    s = SessionLocal()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()


def get_db():
    """Dependência do FastAPI."""
    s = SessionLocal()
    try:
        yield s
    finally:
        s.close()
