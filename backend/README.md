# VibeCheck

## Motor de análise (`analyzer/`)

Princípio: **precisão antes de cobertura** — uma regra só gera achado com evidência concreta.

| Camada | Como detecta | Anti falso-positivo |
|---|---|---|
| Segredos | ~20 formatos de provedores (AWS, GitHub, Stripe, OpenAI, Anthropic, NVIDIA…), chaves PEM, URLs de banco, JWT, atribuições genéricas | placeholders, exemplos oficiais (`AKIA…EXAMPLE`), entropia, nome da variável, `.env.example`, testes/docs, JWT `anon`/expirado |
| Python | **AST** com rastreio de entrada do usuário (rotas FastAPI/Flask, `request`, `input`) | `model.eval()`, `literal_eval`, SQL parametrizado, `shell=True` com comando constante, sanitizadores (`html.escape`, `validar_*`) |
| JS/TS/HTML/Vue | análise por *statement* sem comentários; XSS, SQLi, cmd, NoSQLi, path traversal, JWT, CORS… | templates com `escapeHtml`/DOMPurify, `textContent`, Prisma tagged template |
| PHP/Java/Go/Ruby/C#/C/sh | regras com fonte **e** sink na mesma linha | — |
| Config/IaC/CI | Dockerfile, compose, Kubernetes, Terraform, GitHub Actions (`pull_request_target`, script injection) | — |
| Dependências | pacote inexistente (alucinação), typosquatting, **CVEs reais via OSV.dev** (PyPI e npm, inclusive lockfiles) | falha de rede = "inconclusivo"; índice privado, pacote local e `@escopo/` nunca viram "alucinado" |
| Semgrep / TruffleHog | opcionais; Semgrep sem confiança LOW/INFO; TruffleHog só `--only-verified` | — |

Cada achado traz `gravidade`, `confianca` (alta/media), `cwe`, `evidencia` (token mascarado) e `correcao`.

## Testes

    python -m unittest discover -s tests -v

## Variáveis de ambiente

| Variável | Padrão | Função |
|---|---|---|
| `DATABASE_URL` | — | PostgreSQL (hospedagem). Sem ela, usa SQLite |
| `VIBECHECK_COOKIE_SECURE` | false | `true` em produção (HTTPS) |
| `VIBECHECK_ALLOWED_GIT_HOSTS` | github.com,gitlab.com,bitbucket.org,codeberg.org | hosts aceitos no `/scan` (`*` = qualquer host público) |
| `VIBECHECK_MAX_SCANS` / `VIBECHECK_MAX_SCANS_PER_10MIN` | 2 / 10 | limites de concorrência e por usuário |
| `VIBECHECK_CLONE_TIMEOUT` | 120 | segundos |
| `VIBECHECK_EXPOSE_RESET_TOKEN` | false | **somente desenvolvimento**: devolve o token de reset na API (sem e-mail configurado) |
| `VIBECHECK_SEMGREP_CONFIG` | p/default | regras do Semgrep |

## Hospedagem

O projeto pode rodar localmente com SQLite. Para hospedagem, defina `DATABASE_URL` com uma conexão PostgreSQL e `VIBECHECK_COOKIE_SECURE=true`. O backend também serve os arquivos do frontend no mesmo domínio.
