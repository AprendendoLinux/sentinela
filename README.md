# 🛡️ Sentinela

[![Imagem Docker](https://img.shields.io/badge/ghcr.io-aprendendolinux%2Fsentinela-00e5ff?logo=docker)](https://github.com/AprendendoLinux/sentinela/pkgs/container/sentinela)
[![Testes](https://github.com/AprendendoLinux/sentinela/actions/workflows/testes.yml/badge.svg)](https://github.com/AprendendoLinux/sentinela/actions/workflows/testes.yml)
[![Licença: MIT](https://img.shields.io/badge/Licen%C3%A7a-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**Sentinela** vigia os seus domínios e avisa antes que algo dê errado: expiração do registro, certificado
SSL vencendo, mudança suspeita de nameserver ou registrador, domínio suspenso, em processo de liberação ou
disponível para qualquer pessoa registrar. Tem painel web, vários usuários e alertas por **e-mail** e **Telegram**.

Site: **https://sentinela.henrique.tec.br**

---

## Índice

1. [Novidades da versão 4](#-novidades-da-versão-4)
2. [Funcionalidades](#-funcionalidades)
3. [Instalação](#-instalação)
4. [Proxy reverso (NPM) e Cloudflare](#-proxy-reverso-npm-e-cloudflare)
5. [Atualizando da versão 3.x](#-atualizando-da-versão-3x)
6. [Variáveis de ambiente](#-variáveis-de-ambiente)
7. [Política de alertas](#-política-de-alertas)
8. [Estágios do domínio](#-estágios-do-domínio)
9. [Segurança](#-segurança)
10. [Desenvolvimento](#-desenvolvimento)
11. [Solução de problemas](#-solução-de-problemas)

---

## 🆕 Novidades da versão 4

* **Novo nome: Sentinela.** A imagem é `ghcr.io/aprendendolinux/sentinela`.
* **Estágios do domínio:** o Sentinela sabe quando o domínio está ativo, expirado, suspenso (*on-hold*), em
  resgate (*redemption*), com exclusão pendente (*pendingDelete*), **em processo de liberação** (registro.br) ou
  **disponível para registro**, e avisa a cada mudança.
* **Pausar alertas:** quando o domínio entra na reta final e os avisos viram diários, o botão **Pausar alertas**
  silencia os lembretes. Domínio pausado só manda mensagem quando o **status muda**.
* **Contatos exclusivos por domínio:** e-mails e chats digitados no formulário do domínio valem só para ele.
  Os contatos que servem para vários domínios ficam em **Contatos**.
* **Migrações automáticas (Alembic):** o banco é atualizado sozinho na subida, inclusive vindo da 3.x.
* **Segurança:** IP real do cliente só é aceito de proxies confiáveis (NPM e Cloudflare), proteção contra SSRF,
  limite de tentativas por IP, login com tempo constante e senha temporária fora do cookie.
* **Menos carga no registro.br:** uma consulta por domínio `.br` (antes eram duas ou mais), intervalo mínimo entre
  consultas e cache dos contatos. Reiniciar o contêiner não dispara mais uma varredura completa.
* **Testes automatizados** (pytest + ruff) na CI e imagem para `amd64` e `arm64`.

---

## ✨ Funcionalidades

* **Panorama por domínio:** WHOIS (registrador, titular, datas, status EPP, nameservers, DNSSEC e contatos),
  DNS (A, AAAA, NS, MX, TXT, CAA, SOA), segurança de e-mail (SPF, DMARC, DKIM, nota de 0 a 100), certificado
  TLS e HTTP (status, tempo de resposta, redirecionamentos e cabeçalhos de segurança).
* **Detecção de mudanças:** nameservers, registrador, status, MX, registros A/AAAA, DNSSEC e emissor do
  certificado. Mudança de nameserver ou registrador é **confirmada com uma segunda consulta** antes de virar
  alerta (evita falso alarme de sequestro).
* **Multiusuário:** cada usuário tem seus domínios, contatos, remetentes SMTP, bots do Telegram, agendamento e
  histórico. Um usuário nunca vê os dados de outro.
* **Remetentes e contatos:** vários servidores SMTP e bots do Telegram, com um padrão e a opção de escolher outro
  em cada domínio. Cada contato tem um botão **Testar**.
* **Registro de eventos:** todo envio, com sucesso ou falha, fica registrado.

---

## 🚀 Instalação

Requisitos: Linux com Docker Engine 20.10+ e Docker Compose V2.

```bash
sudo mkdir -p /srv/sentinela/app /srv/sentinela/mysql
```

Use o [`docker-compose.yml`](docker-compose.yml) do repositório (troque as senhas) e suba pelo **Portainer**
(Stacks) ou com `docker compose up -d`. Ele já liga o Sentinela à rede externa `echelon`, onde fica o proxy
reverso, e **não publica porta** no servidor.

Sem proxy reverso, para testar, troque a seção `networks` do serviço `sentinela` por:

```yaml
    ports:
      - "8000:8000"
```

**Primeiro acesso:** a senha do `admin` aparece nos logs.

```bash
docker logs sentinela 2>&1 | grep -A4 "PRIMEIRO ACESSO"
```

Entre como `admin`, informe seu e-mail e troque a senha. Depois, em **Sistema**, configure o SMTP do sistema
(recuperação de senha), o fuso horário e a URL pública. Em **Usuários**, crie as contas das demais pessoas.

> **Importante:** o agendador roda dentro do processo da aplicação. Mantenha **um único contêiner** por banco.

---

## 🌐 Proxy reverso (NPM) e Cloudflare

**Não é preciso API nem token da Cloudflare.** O Sentinela descobre o IP real do visitante sozinho:

1. Ele só lê `X-Forwarded-For` e `X-Forwarded-Proto` quando a conexão vem de um **proxy confiável**
   (`TRUSTED_PROXIES`; o padrão cobre as redes privadas, onde ficam as redes Docker e o NPM).
2. O `X-Forwarded-For` é lido da direita para a esquerda, pulando os proxies confiáveis e as **faixas de IP
   oficiais da Cloudflare** (`TRUST_CLOUDFLARE=1`). O primeiro endereço que sobra é o visitante.
3. Um `X-Forwarded-For` inventado pelo visitante fica sempre à esquerda, então nunca é usado. Isso mantém o
   limite de tentativas de login funcionando.

No **Nginx Proxy Manager**: crie o *proxy host* apontando para `http://sentinela:8000`, com SSL e "Force SSL".
Não precisa de configuração avançada.

Na **Cloudflare**: o registro pode ficar com a nuvem laranja (proxy) ligada. Use o modo SSL
**Full (strict)**. As faixas da Cloudflare vêm embutidas no código (`app/proxy.py`). Se um dia a Cloudflare
publicar faixas novas em <https://www.cloudflare.com/ips/>, basta atualizar a lista.

> Se você publicar a porta 8000 direto (sem proxy), restrinja `TRUSTED_PROXIES` a `127.0.0.1/32`.

---

## ⬆️ Atualizando da versão 3.x

1. **Faça backup** do banco (`mysqldump`) e da pasta de dados (`.secret_key` e `.enc_key`).
2. No Portainer, edite a stack e troque **só a imagem** por `ghcr.io/aprendendolinux/sentinela:4.0.0`.
   Mantenha as variáveis `DB_*` e os volumes que você já usa: os nomes padrão mudaram (`sentinela`), mas os
   valores informados no compose continuam valendo.
3. Ao subir, o Sentinela reconhece o banco da 3.x, marca a revisão base e aplica a migração da 4.0:
   ```
   [*] Banco da versão 3.x encontrado: marcando a revisão base 0001.
   [*] Migração 0002: N contato(s) passaram a ser exclusivos do seu domínio.
   ```
4. Contatos **sem nome** usados por **um único domínio** passam a ser exclusivos dele (vieram do formulário do
   domínio). Os que têm nome ou estão em vários domínios continuam em **Contatos**. Em **Contatos**, o botão
   **Tornar cadastrado** devolve um contato exclusivo à lista geral.
5. Todos vão precisar entrar de novo: o cookie de sessão mudou de nome.
6. Tire o `--forwarded-allow-ips` se você o colocou em algum `command:` próprio: agora o app cuida disso.

---

## 🔧 Variáveis de ambiente

| Variável | Padrão | Descrição |
|---|---|---|
| `DB_HOST` | `db` | Host do MySQL |
| `DB_PORT` | `3306` | Porta do MySQL |
| `DB_NAME` | `sentinela` | Nome do banco |
| `DB_USER` | `sentinela` | Usuário do banco |
| `DB_PASSWORD` | — | Senha do banco |
| `TRUSTED_PROXIES` | redes privadas e loopback | Proxies dos quais o app aceita `X-Forwarded-*` (CIDRs separados por vírgula) |
| `TRUST_CLOUDFLARE` | `1` | Considera as faixas da Cloudflare como proxies ao ler o `X-Forwarded-For` |
| `ALLOW_PRIVATE_TARGETS` | `0` | `1` permite monitorar domínios que apontam para IPs internos (desliga a proteção contra SSRF) |

Todo o resto (SMTP, Telegram, fuso, agendamento) é configurado pela interface.

---

## 🚨 Política de alertas

Para a expiração do domínio e a do certificado SSL:

1. **Fora da janela** (dias restantes acima do limite do domínio): nenhum alerta.
2. **Ao entrar na janela:** o primeiro alerta sai na hora.
3. **Marcos** (padrão `60, 45, 30, 15, 7`): um alerta a cada marco cruzado.
4. **Reta final** (padrão: 7 dias ou menos) e **depois de expirado:** um alerta por dia.
5. **Nunca** mais de um alerta do mesmo tipo por dia. Quando o domínio é renovado, o ciclo recomeça.

**Mudança de status ou de estágio** (ex.: `published` → `on-hold`, ativo → expirado → liberação → disponível)
sempre gera alerta, **mesmo com os alertas pausados**.

### ⏸️ Pausar alertas

O botão **Pausar alertas**, no panorama do domínio, suspende os lembretes de expiração, de SSL e de mudanças
técnicas (NS, MX...). O domínio continua sendo verificado todo dia, e você só recebe mensagem quando o status
dele mudar. **Retomar alertas** volta ao normal.

---

## 🧭 Estágios do domínio

| Estágio | Como é detectado |
|---|---|
| Ativo | Registrado e dentro da validade |
| Suspenso (on-hold) | Status `clientHold`, `serverHold`, `on-hold`... |
| Expirado | Data de expiração no passado (no `.br`: "congelado") |
| Em resgate | Status `redemptionPeriod` / `pendingRestore` (gTLDs) |
| Exclusão pendente | Status `pendingDelete`: o domínio será apagado em poucos dias |
| Em processo de liberação | Domínio presente na [lista pública do registro.br](https://registro.br/dominio/lista-processo-liberacao.txt) |
| Disponível para registro | WHOIS responde "não encontrado", confirmado pelo **RDAP** e por uma segunda consulta |

Funciona em qualquer TLD que publique WHOIS/RDAP. O processo de liberação é específico do registro.br. Nos gTLDs
(`.com`, `.net`...), o equivalente é *redemption* → *pendingDelete* → disponível.

---

## 🔒 Segurança

* Senhas com hash **scrypt**. O login leva o mesmo tempo com usuário existente ou não, e há limite de tentativas
  por usuário e por IP.
* **CSRF** em todos os formulários. O cookie de sessão é `HttpOnly` e `SameSite=Lax`, e vira `Secure` sozinho
  atrás de HTTPS.
* Cada consulta é filtrada pelo usuário logado, inclusive na API.
* Senhas SMTP e tokens do Telegram ficam **criptografados** (Fernet). Na subida, o app confere se a chave
  `/app/data/.enc_key` é a mesma que gravou os segredos e avisa nos logs se não for.
* **SSRF:** as verificações de SSL e HTTP (inclusive redirecionamentos) não conectam em IPs privados, de loopback
  ou link-local.
* A senha temporária criada pelo administrador aparece só na tela, uma vez. Ela não passa pelo cookie.

---

## 💻 Desenvolvimento

```bash
docker build -f Dockerfile.dev -t sentinela-dev .
docker run --rm -v "$PWD":/src -w /src -e DB_HOST=SEU_MYSQL -e DB_USER=root -e DB_PASSWORD=... \
  sentinela-dev sh -c "ruff check . && pytest -q"
```

* Os testes usam o banco `sentinela_test`, que é **apagado e recriado** a cada rodada.
* Nova coluna ou tabela: altere `app/models.py` e gere a migração com
  `alembic revision --autogenerate -m "descrição"`. O teste `test_migrations.py` falha se modelos e
  migrações divergirem.
* Documentação da API: `/api/docs` (exige login).

```text
app/
├── main.py            # FastAPI, ciclo de vida e middlewares
├── proxy.py           # IP real atrás de NPM/Cloudflare
├── forms.py           # Validação dos formulários (Pydantic)
├── models.py, db.py   # Tabelas e migrações automáticas
├── migrations/        # Alembic
├── routes/            # auth, painel, domínios, contatos, remetentes, conta, admin, API
└── services/
    ├── whois_service.py   # WHOIS + RDAP, domínio livre
    ├── registrobr.py      # Consultas ao registro.br e lista de liberação
    ├── lifecycle.py       # Estágios do domínio
    ├── checker.py         # Orquestração, mudanças e política de alertas
    ├── netguard.py        # Proteção contra SSRF
    └── dns/ssl/http_service.py, notifier.py, senders.py, settings.py
```

---

## 🛠 Solução de problemas

**WHOIS falhou.** Alguns TLDs (`.ai`, `.io`) limitam consultas. O erro aparece na aba *Histórico*, e os outros
coletores continuam funcionando.

**O domínio aparece sem data de expiração.** Domínios diretamente sob `.br` (ex.: `registro.br`) não expiram.

**O e-mail não chega.** Use **Testar** em Remetentes ou Contatos. O erro exato aparece na tela e em Eventos.

**Telegram responde "chat not found".** O destinatário precisa enviar `/start` ao bot antes.

**"Não foi possível decifrar um segredo" nos logs.** A pasta de dados foi trocada ou perdida. Restaure o
`.enc_key` do backup ou cadastre os remetentes de novo.

**"aponta para endereço interno; conexão bloqueada".** O domínio resolve para um IP privado. Se for intencional
(rede interna), use `ALLOW_PRIVATE_TARGETS=1`.

---

Desenvolvido por [Henrique Fagundes](https://henrique.tec.br) · Licença MIT
