"""Consulta WHOIS normalizada, com detecção de domínio livre (confirmada por RDAP)."""
import re
import threading
import time
from datetime import UTC, date, datetime

import httpx
import whois
from whois.exceptions import PywhoisError

from . import registrobr

# Respostas de "domínio não encontrado" dos principais registros
NOT_FOUND_RE = re.compile(
    r"(^|\n)\s*%?\s*(no match for|not found|no data found|no entries found|domain not found|"
    r"no object found|object does not exist|the queried object does not exist|status:\s*(free|available))"
    r"|is available for registration|^\s*available\s*$",
    re.I | re.M,
)


def _to_dt(v) -> datetime | None:
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=UTC)
    if isinstance(v, date):
        return datetime(v.year, v.month, v.day, tzinfo=UTC)
    return None


def _dates(v) -> list[datetime]:
    items = v if isinstance(v, list) else [v]
    return [d for d in (_to_dt(x) for x in items) if d]


def _br_date(v: str | None) -> datetime | None:
    m = re.match(r"(\d{4})(\d{2})(\d{2})", v or "")
    return datetime(int(m[1]), int(m[2]), int(m[3]), tzinfo=UTC) if m else None


def _first(v):
    if isinstance(v, list):
        return v[0] if v else None
    return v


def _str_list(v) -> list[str]:
    if not v:
        return []
    items = v if isinstance(v, list) else [v]
    return [str(x).strip() for x in items if str(x).strip()]


def _clean_status(v) -> list[str]:
    out = []
    for s in _str_list(v):
        token = s.split()[0]
        # Linhas do .br do tipo "20261108 DSOK" não são status de domínio
        if token.isdigit():
            continue
        if token not in out:
            out.append(token)
    return out


def _clean_ns(v) -> list[str]:
    out = []
    for s in _str_list(v):
        ns = s.split()[0].lower().rstrip(".")
        if ns and ns not in out:
            out.append(ns)
    return sorted(out)


_BR_ROLES = {"owner-c": "Titular", "admin-c": "Administrativo", "tech-c": "Técnico", "billing-c": "Cobrança"}
_BR_LABELS = {
    "person": "Nome", "e-mail": "E-mail", "country": "País", "created": "Criado em", "changed": "Alterado em",
    "nic-hdl-br": "Handle", "phone": "Telefone", "address": "Endereço", "org": "Organização",
}
_GENERIC_ROLES = {
    "registrant": "Titular", "admin": "Administrativo", "administrative": "Administrativo",
    "tech": "Técnico", "technical": "Técnico", "billing": "Cobrança",
}
_GENERIC_RE = re.compile(
    r"^\s*(Registrant|Administrative|Admin|Technical|Tech|Billing)\s+([A-Za-z][A-Za-z /]*?)\s*:\s*(.*?)\s*$", re.I)
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def _blocks(raw: str) -> list[list[tuple[str, str]]]:
    out, cur = [], []
    for line in raw.splitlines():
        if not line.strip():
            if cur:
                out.append(cur)
                cur = []
            continue
        if line.startswith(("%", "#")) or ":" not in line:
            continue
        k, v = line.split(":", 1)
        cur.append((k.strip().lower(), v.strip()))
    if cur:
        out.append(cur)
    return out


def _parse_br(domain: str, raw: str) -> dict:
    """Interpreta a resposta do registro.br: titular, responsável e contatos (nic-hdl-br)."""
    blocks = _blocks(raw)
    info: dict = {}
    handles: dict[str, list[tuple[str, str]]] = {}
    for b in blocks:
        keys = [k for k, _ in b]
        if "nic-hdl-br" in keys:
            handles[dict(b)["nic-hdl-br"]] = b
        elif "domain" in keys:
            for k, v in b:
                info.setdefault(k, v)
            info["nservers"] = [v.split()[0] for k, v in b if k == "nserver" and v]
    roles: dict[str, list[str]] = {}
    for k, label in _BR_ROLES.items():
        for b in blocks:
            for kk, v in b:
                if kk == k and v:
                    roles.setdefault(v, []).append(label)
    for h in list(roles)[:6]:
        if h not in handles:
            try:
                extra = _blocks(registrobr.handle_query(h))
            except OSError:
                continue
            for b in extra:
                if "nic-hdl-br" in [k for k, _ in b]:
                    handles[dict(b)["nic-hdl-br"]] = b
    contacts = []
    for h, b in handles.items():
        fields = [(_BR_LABELS.get(k, k.capitalize()), re.sub(r"^(\d{4})(\d{2})(\d{2})$", r"\3/\2/\1", v))
                  for k, v in b if v and k != "nic-hdl-br"]
        contacts.append({"role": " / ".join(dict.fromkeys(roles.get(h, ["Contato"]))), "handle": h, "fields": fields})
    info["contacts"] = contacts
    return info


def _parse_generic(raw: str) -> list[dict]:
    """Contatos de TLDs genéricos: linhas 'Registrant Name:', 'Admin Email:', 'Tech Phone:'..."""
    groups: dict[str, list[tuple[str, str]]] = {}
    for line in raw.splitlines():
        m = _GENERIC_RE.match(line)
        if not m or not m.group(3):
            continue
        role = _GENERIC_ROLES[m.group(1).lower()]
        item = (m.group(2).strip().title(), m.group(3))
        if item not in groups.setdefault(role, []):
            groups[role].append(item)
    return [{"role": r, "handle": None, "fields": f} for r, f in groups.items()]


# -------------------------------------------------------------------- RDAP --
_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_bootstrap: dict[str, str] = {}
_bootstrap_at = 0.0
_bootstrap_lock = threading.Lock()


def _rdap_base(domain: str) -> str | None:
    global _bootstrap_at
    with _bootstrap_lock:
        if time.time() - _bootstrap_at > 86400:
            try:
                data = httpx.get(_BOOTSTRAP_URL, timeout=15).json()
                _bootstrap.clear()
                for tlds, urls in data.get("services", []):
                    url = next((u for u in urls if u.startswith("https://")), urls[0] if urls else None)
                    for tld in tlds:
                        if url:
                            _bootstrap[tld.lower()] = url if url.endswith("/") else url + "/"
                _bootstrap_at = time.time()
            except (httpx.HTTPError, ValueError) as e:
                print(f"[~] Bootstrap RDAP indisponível: {e}", flush=True)
    labels = domain.lower().split(".")
    for i in range(1, len(labels)):
        base = _bootstrap.get(".".join(labels[i:]))
        if base:
            return base
    return None


def rdap_exists(domain: str) -> bool | None:
    """True: registrado; False: não existe (404); None: não foi possível saber."""
    base = _rdap_base(domain)
    if not base:
        return None
    try:
        r = httpx.get(f"{base}domain/{domain}", timeout=15, follow_redirects=True,
                      headers={"Accept": "application/rdap+json"})
    except httpx.HTTPError:
        return None
    if r.status_code == 404:
        return False
    if r.status_code == 200:
        return True
    return None


def looks_not_found(text: str) -> bool:
    return bool(NOT_FOUND_RE.search(text or ""))


def _available(domain: str, raw: str) -> tuple[dict, str]:
    """Resposta de domínio livre: confirma no RDAP antes de afirmar (evita falso alarme)."""
    exists = rdap_exists(domain)
    if exists is True:
        raise ValueError("O WHOIS disse que o domínio não existe, mas o RDAP o encontrou; consulta ignorada")
    data = {
        "domain": domain, "available": True, "registrar": None, "registrar_url": None,
        "whois_server": None, "expiration_date": None, "creation_date": None, "updated_date": None,
        "status": [], "nameservers": [], "dnssec": None, "registrant": None, "registrant_id": None,
        "responsible": None, "country": None, "emails": [], "contacts": [],
        "rdap_confirmed": exists is False,
    }
    return data, raw


def _lookup_br(domain: str) -> tuple[dict, str]:
    """.br: consulta direta ao registro.br (uma consulta, sem passar pelo python-whois)."""
    raw = registrobr.raw_query(domain)
    if looks_not_found(raw):
        return _available(domain, raw)
    br = _parse_br(domain, raw)
    exp = _dates(_br_date(br.get("expires")))
    created = _dates(_br_date(br.get("created")))
    updated = _dates(_br_date(br.get("changed")))
    contacts = br.get("contacts") or []
    emails: list[str] = []
    for c in contacts:
        for _, v in c["fields"]:
            for e in _EMAIL_RE.findall(v):
                if e.lower() not in {x.lower() for x in emails}:
                    emails.append(e)
    status = _clean_status(br.get("status"))
    data = {
        "domain": str(br.get("domain") or domain).lower(),
        "available": False,
        "registrar": "Registro.br",
        "registrar_url": "https://registro.br",
        "whois_server": registrobr.WHOIS_SERVER,
        "expiration_date": min(exp).isoformat() if exp else None,
        "creation_date": created[0].isoformat() if created else None,
        "updated_date": updated[0].isoformat() if updated else None,
        "status": status,
        "nameservers": _clean_ns(br.get("nservers")),
        "dnssec": "signedDelegation" if br.get("dsrecord") else None,
        "registrant": br.get("owner"),
        "registrant_id": br.get("ownerid"),
        "responsible": br.get("responsible"),
        "country": br.get("country"),
        "emails": emails,
        "contacts": contacts,
        # Aviso de liberação no próprio WHOIS (além da lista pública do registro.br)
        "release_hint": bool(re.search(r"libera[cç][aã]o|release process", raw, re.I)),
    }
    if not data["nameservers"] and not data["status"] and not data["expiration_date"]:
        raise ValueError("Resposta do registro.br sem dados do domínio")
    return data, raw


def lookup(domain: str) -> tuple[dict, str | None]:
    """Retorna (dados normalizados, texto bruto). Lança exceção em falha.

    Domínio livre não é erro: volta com data["available"] = True.
    """
    if domain.endswith(".br"):
        return _lookup_br(domain)
    try:
        w = whois.whois(domain)
    except PywhoisError as e:
        text = str(e)
        if looks_not_found(text):
            return _available(domain, text)
        raise
    raw = getattr(w, "text", None) or ""
    if not w.get("domain_name") and looks_not_found(raw):
        return _available(domain, raw)

    exp = _dates(w.get("expiration_date"))
    created = _dates(w.get("creation_date"))
    updated = _dates(w.get("updated_date"))
    registrant = _first(w.get("registrant_name")) or _first(w.get("org")) or _first(w.get("name"))
    if registrant and "REDACTED" in str(registrant).upper():
        registrant = "Oculto (privacidade)"

    contacts = _parse_generic(raw)
    emails = _str_list(w.get("emails") or w.get("email"))
    for c in contacts:
        for _, v in c["fields"]:
            for e in _EMAIL_RE.findall(v):
                if e.lower() not in {x.lower() for x in emails}:
                    emails.append(e)

    data = {
        "domain": str(_first(w.get("domain_name")) or domain).lower(),
        "available": False,
        "registrar": _first(w.get("registrar")),
        "registrar_url": _first(w.get("registrar_url")),
        "whois_server": _first(w.get("whois_server")),
        # Se houver mais de uma data de expiração, usamos a mais próxima (conservador)
        "expiration_date": min(exp).isoformat() if exp else None,
        "creation_date": created[0].isoformat() if created else None,
        "updated_date": updated[0].isoformat() if updated else None,
        "status": _clean_status(w.get("status")),
        "nameservers": _clean_ns(w.get("name_servers")),
        "dnssec": str(_first(w.get("dnssec")) or "").strip() or None,
        "registrant": registrant,
        "registrant_id": _first(w.get("registrant_id")),
        "responsible": None,
        "country": _first(w.get("country")),
        "emails": emails,
        "contacts": contacts,
    }
    if not data["expiration_date"] and not data["nameservers"] and not data["status"]:
        raise ValueError("Resposta WHOIS vazia (domínio inexistente ou TLD não suportado)")
    return data, raw
