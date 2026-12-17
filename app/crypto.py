"""Criptografia de segredos (senhas SMTP e tokens) com chave gerada no primeiro boot."""
import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from .config import _persisted_key

_fernet = Fernet(base64.urlsafe_b64encode(hashlib.sha256(_persisted_key(".enc_key").encode()).digest()))
_warned = False

CANARY_PLAIN = "sentinela-ok"


def encrypt(value: str) -> str:
    return _fernet.encrypt(value.encode()).decode() if value else ""


def decrypt(token: str | None) -> str:
    """Devolve "" quando não consegue decifrar, mas avisa no log (chave trocada ou perdida)."""
    global _warned
    if not token:
        return ""
    try:
        return _fernet.decrypt(token.encode()).decode()
    except InvalidToken:
        if not _warned:
            _warned = True
            print("[!] Não foi possível decifrar um segredo salvo no banco. A chave /app/data/.enc_key "
                  "mudou ou se perdeu: as senhas SMTP e os tokens do Telegram precisam ser cadastrados "
                  "de novo (ou restaure o arquivo .enc_key do backup).", flush=True)
        return ""


def key_matches(canary: str | None) -> bool | None:
    """Confere o canário gravado no banco. None: ainda não existe canário."""
    if not canary:
        return None
    try:
        return _fernet.decrypt(canary.encode()).decode() == CANARY_PLAIN
    except InvalidToken:
        return False
