"""IP real do cliente atrás de proxy reverso (NPM, Traefik) e/ou da Cloudflare.

Só aceitamos X-Forwarded-For e X-Forwarded-Proto quando a conexão vem de um proxy confiável.
O X-Forwarded-For é lido da direita para a esquerda, pulando os proxies confiáveis e as faixas
da Cloudflare: o primeiro endereço que sobra é o cliente. Assim, um X-Forwarded-For inventado
pelo próprio cliente (que fica sempre à esquerda) nunca é usado.
"""
import ipaddress
from collections.abc import Iterable

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

# https://www.cloudflare.com/ips/ (atualize se a Cloudflare publicar faixas novas)
CLOUDFLARE_RANGES = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32",
)


def parse_networks(items: Iterable[str]) -> list[Network]:
    out = []
    for item in items:
        item = item.strip()
        if not item:
            continue
        try:
            out.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            print(f"[!] Proxy confiável inválido ignorado: {item}", flush=True)
    return out


def _ip(value: str):
    value = value.strip().strip('"')
    if value.startswith("[") and "]" in value:  # [2001:db8::1]:443
        value = value[1:value.index("]")]
    elif value.count(":") == 1:  # 203.0.113.5:443
        value = value.split(":")[0]
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _within(ip, nets: list[Network]) -> bool:
    if ip is None:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip.version == n.version and ip in n for n in nets)


def real_client(peer: str | None, xff: str | None, trusted: list[Network], cloudflare: list[Network]) -> str | None:
    """Devolve o IP do cliente a partir do par TCP e do cabeçalho X-Forwarded-For."""
    if peer is None or not _within(_ip(peer), trusted):
        return peer
    hops = [h for h in (xff or "").split(",") if h.strip()]
    skip = trusted + cloudflare
    for hop in reversed(hops):
        ip = _ip(hop)
        if ip is None:
            return peer  # cabeçalho malformado: não confiamos em nada dele
        if not _within(ip, skip):
            return str(ip)
    # Todos os saltos são proxies: fica o mais à esquerda (ou o próprio par)
    first = _ip(hops[0]) if hops else None
    return str(first) if first else peer


class ProxyHeadersMiddleware:
    def __init__(self, app, trusted: str, trust_cloudflare: bool = True):
        self.app = app
        self.trusted = parse_networks(trusted.split(","))
        self.cloudflare = parse_networks(CLOUDFLARE_RANGES) if trust_cloudflare else []

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket") and scope.get("client"):
            peer_host, peer_port = scope["client"]
            if _within(_ip(peer_host), self.trusted):
                headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
                client = real_client(peer_host, headers.get("x-forwarded-for"), self.trusted, self.cloudflare)
                proto = (headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
                # Altera o próprio scope (como o middleware do uvicorn), para o log de acesso
                # também registrar o IP real do visitante.
                scope["client"] = (client, peer_port)
                if proto in ("http", "https"):
                    scope["scheme"] = proto if scope["type"] == "http" else ("wss" if proto == "https" else "ws")
        return await self.app(scope, receive, send)
