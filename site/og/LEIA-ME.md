# Card das redes sociais

`card.html` é a fonte da imagem `site/assets/img/og-card.jpg` (1200×630), usada nas prévias de
WhatsApp, Telegram, LinkedIn, Facebook e X. Esta pasta não vai para a imagem do site.

Para gerar de novo depois de editar o `card.html` (na raiz do repositório):

```bash
docker run --rm -v "$PWD/site":/site mcr.microsoft.com/playwright/python:v1.58.0-noble \
  sh -c "pip install -q playwright==1.58.0 && python /site/og/render.py"
```

Mantenha o JPEG abaixo de ~300 KB: o WhatsApp não mostra prévias com imagem maior.
