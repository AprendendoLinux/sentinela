"""Gera site/assets/img/og-card.jpg a partir de site/og/card.html (rodar no contêiner do Playwright)."""
from pathlib import Path

from playwright.sync_api import sync_playwright

aqui = Path(__file__).resolve().parent
with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page(viewport={"width": 1200, "height": 630}, device_scale_factor=1)
    pg.goto((aqui / "card.html").as_uri())
    pg.evaluate("document.fonts.ready")
    pg.wait_for_timeout(500)
    pg.screenshot(path=str(aqui.parent / "assets/img/og-card.jpg"), type="jpeg", quality=90)
    b.close()
