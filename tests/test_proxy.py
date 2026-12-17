"""IP real do cliente atrás de NPM e Cloudflare, sem aceitar X-Forwarded-For forjado."""
from app.proxy import CLOUDFLARE_RANGES, parse_networks, real_client

TRUSTED = parse_networks("127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16".split(","))
CF = parse_networks(CLOUDFLARE_RANGES)


def test_conexao_direta_ignora_cabecalho_forjado():
    # Cliente da internet falando direto com o app: o X-Forwarded-For dele não vale nada
    assert real_client("203.0.113.9", "1.1.1.1", TRUSTED, CF) == "203.0.113.9"


def test_atras_do_npm():
    assert real_client("172.18.0.5", "203.0.113.9", TRUSTED, CF) == "203.0.113.9"


def test_atras_do_npm_com_cabecalho_forjado_pelo_cliente():
    # O cliente manda "X-Forwarded-For: 6.6.6.6"; o NPM acrescenta o IP real à direita
    assert real_client("172.18.0.5", "6.6.6.6, 203.0.113.9", TRUSTED, CF) == "203.0.113.9"


def test_cloudflare_e_npm():
    # Cloudflare põe o cliente; o NPM acrescenta o IP da borda da Cloudflare
    assert real_client("172.18.0.5", "203.0.113.9, 172.70.10.1", TRUSTED, CF) == "203.0.113.9"


def test_cloudflare_com_cabecalho_forjado():
    assert real_client("172.18.0.5", "6.6.6.6, 203.0.113.9, 162.158.1.1", TRUSTED, CF) == "203.0.113.9"


def test_sem_confiar_na_cloudflare_o_ip_da_borda_e_o_cliente():
    assert real_client("172.18.0.5", "203.0.113.9, 172.70.10.1", TRUSTED, []) == "172.70.10.1"


def test_cabecalho_malformado_fica_com_o_par():
    assert real_client("172.18.0.5", "lixo", TRUSTED, CF) == "172.18.0.5"


def test_ipv6():
    assert real_client("172.18.0.5", "2001:db8::1, 2606:4700::1", TRUSTED, CF) == "2001:db8::1"


def test_middleware_altera_o_scope_original_para_o_log_de_acesso():
    import asyncio

    from app.proxy import ProxyHeadersMiddleware

    visto = {}

    async def app(scope, receive, send):
        visto["client"] = scope["client"]

    mw = ProxyHeadersMiddleware(app, "172.16.0.0/12")
    scope = {
        "type": "http",
        "client": ("172.18.0.5", 5000),
        "scheme": "http",
        "headers": [(b"x-forwarded-for", b"200.1.2.3, 172.70.1.1"), (b"x-forwarded-proto", b"https")],
    }
    asyncio.run(mw(scope, None, None))
    assert visto["client"] == ("200.1.2.3", 5000)
    assert scope["client"] == ("200.1.2.3", 5000)  # o uvicorn registra o acesso a partir deste scope
    assert scope["scheme"] == "https"
