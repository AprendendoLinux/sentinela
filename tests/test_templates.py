"""A interface usa o modal do sistema, nunca os diálogos do navegador."""
import re
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parent.parent / "app" / "templates"
JS = Path(__file__).resolve().parent.parent / "app" / "static" / "js"


def test_sem_dialogos_do_navegador():
    padrao = re.compile(r"\b(confirm|alert|prompt)\s*\(")
    achados = [f"{p.name}: {m.group(0)}" for p in [*TEMPLATES.rglob("*.html"), *JS.glob("*.js")]
               for m in padrao.finditer(p.read_text(encoding="utf-8"))]
    assert not achados, achados


def test_formularios_com_confirmacao_tem_texto_e_titulo():
    for p in TEMPLATES.rglob("*.html"):
        for tag in re.findall(r"<form[^>]*data-confirm[^>]*>", p.read_text(encoding="utf-8"), re.S):
            assert 'data-confirm="' in tag and "data-confirm-title=" in tag, (p.name, tag)
