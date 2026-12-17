# Site do Sentinela (sentinela.henrique.tec.br): páginas estáticas servidas pelo Nginx
FROM nginx:1.29-alpine
LABEL org.opencontainers.image.title="Sentinela - site" \
      org.opencontainers.image.source="https://github.com/AprendendoLinux/sentinela" \
      org.opencontainers.image.url="https://sentinela.henrique.tec.br" \
      org.opencontainers.image.licenses="MIT"
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY index.html /usr/share/nginx/html/
COPY assets /usr/share/nginx/html/assets
EXPOSE 80
HEALTHCHECK --interval=30s --timeout=3s CMD wget -q -O /dev/null http://127.0.0.1/ || exit 1
