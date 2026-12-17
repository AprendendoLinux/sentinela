"""Proteção contra SSRF: não conecta em endereços internos a partir de domínios cadastrados.

Um usuário poderia cadastrar um domínio que aponta para 127.0.0.1 ou para a rede interna
e usar as verificações de SSL/HTTP para sondar serviços do servidor. Bloqueamos endereços
privados, de loopback, link-local, reservados e multicast (ALLOW_PRIVATE_TARGETS=1 libera).
"""
import ipaddress
import socket

from .. import config


class BlockedTarget(ConnectionError):
    pass


def is_public_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value.split("%")[0])
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def resolve_public(host: str, port: int) -> list[tuple]:
    """Resolve o host e devolve os endereços (getaddrinfo) se todos forem públicos."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if config.ALLOW_PRIVATE_TARGETS:
        return infos
    bad = sorted({i[4][0] for i in infos if not is_public_ip(i[4][0])})
    if bad:
        raise BlockedTarget(f"{host} aponta para endereço interno ({', '.join(bad)}); conexão bloqueada")
    return infos


def connect_public(host: str, port: int, timeout: float) -> socket.socket:
    """Conecta usando exatamente os IPs validados (evita trocar de IP entre checagem e conexão)."""
    last: OSError | None = None
    for family, stype, proto, _, addr in resolve_public(host, port):
        s = socket.socket(family, stype, proto)
        s.settimeout(timeout)
        try:
            s.connect(addr)
            return s
        except OSError as e:
            last = e
            s.close()
    raise last or OSError(f"sem endereço para {host}")
