"""Registro.br: consultas WHOIS com intervalo mínimo e lista pública do processo de liberação.

O registro.br limita consultas por IP. Por isso as consultas passam por uma fila com intervalo
mínimo, e os contatos (nic-hdl-br) ficam em cache por um dia.

Domínios .br expirados e não renovados entram no "processo de liberação", publicado em
https://registro.br/dominio/lista-processo-liberacao.txt alguns dias antes de começar.
"""
import re
import threading
import time
from datetime import UTC, datetime, timedelta

import httpx

from ..config import DATA_DIR
from . import netguard

WHOIS_SERVER = "whois.registro.br"
RELEASE_URL = "https://registro.br/dominio/lista-processo-liberacao.txt"
MIN_INTERVAL = 1.5  # segundos entre consultas WHOIS ao registro.br
HANDLE_TTL = 86400
RELEASE_TTL = 6 * 3600

_query_lock = threading.Lock()
_last_query = 0.0
_handle_cache: dict[str, tuple[float, str]] = {}


def _connect(timeout: float):
    """IPv6 primeiro (o registro.br omite contatos para alguns IPv4), depois IPv4."""
    import socket
    infos = socket.getaddrinfo(WHOIS_SERVER, 43, type=socket.SOCK_STREAM)
    infos.sort(key=lambda i: i[0] != socket.AF_INET6)
    last: OSError | None = None
    for family, stype, proto, _, addr in infos:
        s = socket.socket(family, stype, proto)
        s.settimeout(timeout)
        try:
            s.connect(addr)
            return s
        except OSError as e:
            last = e
            s.close()
    raise last or OSError(f"sem endereço para {WHOIS_SERVER}")


def raw_query(query: str, timeout: float = 10.0) -> str:
    global _last_query
    with _query_lock:
        wait = MIN_INTERVAL - (time.monotonic() - _last_query)
        if wait > 0:
            time.sleep(wait)
        try:
            with _connect(timeout) as s:
                s.sendall((query + "\r\n").encode())
                chunks = []
                while True:
                    data = s.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
        finally:
            _last_query = time.monotonic()
    raw = b"".join(chunks)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def handle_query(handle: str) -> str:
    now = time.time()
    hit = _handle_cache.get(handle)
    if hit and now - hit[0] < HANDLE_TTL:
        return hit[1]
    text = raw_query(handle)
    _handle_cache[handle] = (now, text)
    return text


# ------------------------------------------------- Processo de liberação --
class ReleaseList:
    def __init__(self):
        self.lock = threading.Lock()
        self.fetched = 0.0
        self.domains: set[str] = set()
        self.start: datetime | None = None
        self.end: datetime | None = None
        self.cache_file = DATA_DIR / "registrobr_liberacao.txt"

    @staticmethod
    def parse(text: str) -> tuple[set[str], datetime | None, datetime | None]:
        start = end = None
        m = re.search(r"per\S*odo de (\S+) a (\S+)", text.split("\n", 1)[0])
        if m:
            try:
                start, end = datetime.fromisoformat(m[1]), datetime.fromisoformat(m[2])
            except ValueError:
                pass
        domains = {ln.strip().lower() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")}
        return domains, start, end

    def _load(self, text: str) -> None:
        self.domains, self.start, self.end = self.parse(text)

    def refresh(self) -> None:
        with self.lock:
            if time.time() - self.fetched < RELEASE_TTL:
                return
            text = None
            try:
                netguard.resolve_public("registro.br", 443)
                r = httpx.get(RELEASE_URL, timeout=30, follow_redirects=True)
                r.raise_for_status()
                text = r.content.decode("latin-1")
                self.cache_file.write_text(text, encoding="latin-1")
            except (httpx.HTTPError, OSError) as e:
                print(f"[~] Lista de liberação do registro.br indisponível: {e}", flush=True)
                if self.cache_file.exists() and not self.domains:
                    text = self.cache_file.read_text(encoding="latin-1")
            if text:
                self._load(text)
            self.fetched = time.time()

    def info(self, domain: str) -> dict | None:
        """Se o domínio está na lista, devolve o período do processo."""
        self.refresh()
        if domain.lower() not in self.domains:
            return None
        now = datetime.now(UTC)
        # A lista continua publicada após o fim: depois dele, o WHOIS é quem diz o resultado
        if self.end and now > self.end + timedelta(days=1):
            return None
        return {
            "start": self.start.isoformat() if self.start else None,
            "end": self.end.isoformat() if self.end else None,
            "ongoing": bool(self.start and self.start <= now),
        }


release_list = ReleaseList()
