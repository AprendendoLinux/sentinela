"""Configuração de infraestrutura: banco de dados, proxies, chaves e fuso (o resto fica na interface)."""
import os
import secrets
from pathlib import Path
from urllib.parse import quote_plus
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("DATA_DIR", "/app/data"))
try:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
except OSError:
    DATA_DIR = BASE_DIR.parent / "data"
    DATA_DIR.mkdir(parents=True, exist_ok=True)

APP_NAME = "Sentinela"
APP_TAGLINE = "Vigilância de domínios"
APP_VERSION = "4.0.1"
APP_URL = "https://sentinela.henrique.tec.br"
REPO_URL = "https://github.com/AprendendoLinux/sentinela"

DB_HOST = os.getenv("DB_HOST", "db")
DB_PORT = os.getenv("DB_PORT", "3306")
DB_NAME = os.getenv("DB_NAME", "sentinela")
DB_USER = os.getenv("DB_USER", "sentinela")
DB_PASSWORD = os.getenv("DB_PASSWORD", "")

DATABASE_URL = os.getenv("DATABASE_URL") or (
    f"mysql+pymysql://{quote_plus(DB_USER)}:{quote_plus(DB_PASSWORD)}"
    f"@{DB_HOST}:{DB_PORT}/{DB_NAME}?charset=utf8mb4"
)

# Proxies confiáveis (NPM, Traefik...): só deles aceitamos X-Forwarded-For/Proto.
# Padrão: loopback e redes privadas (onde ficam as redes Docker).
TRUSTED_PROXIES = os.getenv(
    "TRUSTED_PROXIES", "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"
)
# Atrás do proxy da Cloudflare: considera as faixas oficiais dela como proxies confiáveis.
TRUST_CLOUDFLARE = os.getenv("TRUST_CLOUDFLARE", "1").strip().lower() not in ("0", "false", "no", "nao", "não")
# Permite monitorar domínios que apontam para IPs internos (desligado: evita SSRF).
ALLOW_PRIVATE_TARGETS = os.getenv("ALLOW_PRIVATE_TARGETS", "0").strip().lower() in ("1", "true", "yes", "sim")

DEFAULT_TZ = "America/Sao_Paulo"
_tz = ZoneInfo(DEFAULT_TZ)


def valid_tz(name: str) -> bool:
    try:
        ZoneInfo(name)
        return True
    except (ZoneInfoNotFoundError, ValueError):
        return False


def set_tz(name: str) -> None:
    global _tz
    _tz = ZoneInfo(name) if valid_tz(name) else ZoneInfo("UTC")


def local_tz() -> ZoneInfo:
    return _tz


def _persisted_key(filename: str) -> str:
    key_file = DATA_DIR / filename
    if key_file.exists():
        return key_file.read_text().strip()
    key = secrets.token_urlsafe(48)
    key_file.write_text(key)
    try:
        key_file.chmod(0o600)
    except OSError:
        pass
    return key


SECRET_KEY = _persisted_key(".secret_key")
