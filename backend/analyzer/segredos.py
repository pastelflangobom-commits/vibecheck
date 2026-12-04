"""Detecção de segredos com foco em precisão.

Estratégia em duas camadas:
1. Padrões **específicos de provedor** (formato único, prefixo conhecido) —
   quase sem falso positivo.
2. Atribuições genéricas (`password = "..."`) — só quando o NOME da variável é
   sensível, o valor é um literal, não é placeholder/exemplo/identificador e
   passa em critérios de entropia e diversidade de caracteres.
"""
from __future__ import annotations

import base64
import json
import re
import time

from .common import (
    ALTA, BAIXA, CAT_SEGREDO, CRITICA, MEDIA, Achado, ArquivoFonte, classes_de_caracteres,
    eh_arquivo_de_exemplo, entropia, mascarar, rebaixar, trecho,
)

# --------------------------------------------------------------------------- #
# Placeholders
# --------------------------------------------------------------------------- #
_SUBSTR_PLACEHOLDER = (
    "example", "exemplo", "your_", "your-", "yourkey", "your key", "changeme", "change-me",
    "change_me", "placeholder", "dummy", "sample", "fake", "xxxx", "insert", "replace",
    "redacted", "todo", "<", "enter_", "enter-", "mysecret", "my-secret", "my_secret",
    "secretkey", "lorem", "foobar", "notasecret", "not-a-secret", "default", "seu_", "seu-",
    "sua_", "sua-", "coloque", "troque", "minha-", "minha_", "senha_aqui", "aqui",
)
_SEQUENCIAS = re.compile(r"^(?:0123456789|1234567890|123456789|12345678|abcdefgh|abcdef|qwerty|asdfgh)\w*$", re.I)


def eh_placeholder(valor: str, chave: str = "") -> bool:
    v = valor.strip().strip("\"'")
    baixo = v.lower()
    if not v or len(set(baixo)) <= 3:
        return True
    if any(s in baixo for s in _SUBSTR_PLACEHOLDER):
        return True
    if _SEQUENCIAS.match(baixo):
        return True
    if re.match(r"^(\$\{|\$\(|\{\{|%\(|<%|\$[A-Za-z_])", v):
        return True
    alnum = re.sub(r"[^a-z0-9]", "", baixo)
    chave_alnum = re.sub(r"[^a-z0-9]", "", chave.lower())
    if alnum and (alnum == chave_alnum or alnum in {"password", "senha", "secret", "token", "apikey", "none", "null", "undefined", "true", "false", "string"}):
        return True
    return False


# --------------------------------------------------------------------------- #
# Nome de variável sensível
# --------------------------------------------------------------------------- #
_PALAVRAS = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")
_PREFIXOS_CHAVE = {"api", "access", "private", "secret", "auth", "encryption", "signing", "master", "client", "app", "service", "jwt", "license", "session", "cookie"}


def classificar_chave(nome: str) -> str | None:
    """Retorna 'senha', 'token' ou None conforme o nome da variável/chave."""
    partes = [p.lower() for p in _PALAVRAS.findall(nome)]
    if not partes:
        return None
    ult = partes[-1]
    if ult in {"password", "passwd", "pwd", "senha", "passphrase"}:
        return "senha"
    if ult in {"secret", "token", "credential", "credentials", "apikey"}:
        return "token"
    if ult == "key" and len(partes) >= 2 and partes[-2] in _PREFIXOS_CHAVE:
        return "token"
    return None


def valor_parece_segredo(valor: str, tipo_chave: str, chave: str) -> bool:
    v = valor.strip()
    if len(v) < 8 or eh_placeholder(v, chave):
        return False
    if re.search(r"\s", v):
        return False
    if v.lower().startswith(("http://", "https://")) and "@" not in v:
        return False
    if re.search(r"[(){}\[\]<>$%]", v) or "\\n" in v:
        return False
    if re.fullmatch(r"[\w.-]+\.(?:py|js|ts|json|ya?ml|txt|html|css|pem|crt|key|png|svg)", v, re.I):
        return False
    if v.count("/") >= 2 and not re.fullmatch(r"[A-Za-z0-9+/]{30,}={0,2}", v):
        return False
    if re.fullmatch(r"[a-z]+(?:[_.:-][a-z]+)+", v):      # identificador snake/kebab/dotted
        return False
    if re.fullmatch(r"[A-Za-z]+", v):                      # só letras: rótulo/identificador
        return False
    tem_digito_ou_simbolo = any(c.isdigit() or not c.isalnum() for c in v)
    ent = entropia(v)
    if tipo_chave == "senha":
        return tem_digito_ou_simbolo and classes_de_caracteres(v) >= 2 and ent >= 2.5
    return len(v) >= 16 and any(c.isdigit() for c in v) and classes_de_caracteres(v) >= 2 and ent >= 3.3


# --------------------------------------------------------------------------- #
# Padrões de provedores (alta precisão)
# --------------------------------------------------------------------------- #
def _nao_exemplo(m: re.Match) -> bool:
    s = m.group(0)
    return not s.upper().endswith("EXAMPLE") and len(set(s)) >= 10 and entropia(s) >= 3.0


_ROTAC = "Revogue/rotacione a credencial agora (ela deve ser considerada comprometida, mesmo após remover do código) e carregue-a por variável de ambiente ou secret manager."

PADROES_PROVEDORES = [
    ("SEC-AWS-ACCESS-KEY", "Chave de acesso AWS exposta", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"), CRITICA, _nao_exemplo),
    ("SEC-AWS-SECRET", "Segredo AWS (secret access key) exposto", re.compile(r"(?i)aws_?secret_?access_?key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})\b"), CRITICA, None),
    ("SEC-GITHUB-TOKEN", "Token do GitHub exposto", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), CRITICA, _nao_exemplo),
    ("SEC-GITHUB-PAT", "Fine-grained token do GitHub exposto", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}\b"), CRITICA, _nao_exemplo),
    ("SEC-GITLAB-TOKEN", "Token do GitLab exposto", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), CRITICA, _nao_exemplo),
    ("SEC-SLACK-TOKEN", "Token do Slack exposto", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), CRITICA, _nao_exemplo),
    ("SEC-SLACK-WEBHOOK", "Webhook do Slack exposto", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,}"), ALTA, _nao_exemplo),
    ("SEC-DISCORD-WEBHOOK", "Webhook do Discord exposto", re.compile(r"https://discord(?:app)?\.com/api/webhooks/\d{15,}/[A-Za-z0-9_-]{60,}"), ALTA, None),
    ("SEC-STRIPE-LIVE", "Chave secreta live do Stripe exposta", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}\b"), CRITICA, _nao_exemplo),
    ("SEC-OPENAI", "Chave de API da OpenAI exposta", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)[A-Za-z0-9_-]{40,}\b|\bsk-[A-Za-z0-9]{48}\b|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b"), CRITICA, _nao_exemplo),
    ("SEC-ANTHROPIC", "Chave de API da Anthropic exposta", re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}\b"), CRITICA, _nao_exemplo),
    ("SEC-NVIDIA", "Chave de API da NVIDIA exposta", re.compile(r"\bnvapi-[A-Za-z0-9_-]{50,}\b"), CRITICA, _nao_exemplo),
    ("SEC-SENDGRID", "Chave de API do SendGrid exposta", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"), CRITICA, _nao_exemplo),
    ("SEC-TWILIO", "Chave de API da Twilio exposta", re.compile(r"\bSK[0-9a-f]{32}\b"), ALTA, _nao_exemplo),
    ("SEC-NPM-TOKEN", "Token do npm exposto", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), CRITICA, _nao_exemplo),
    ("SEC-PYPI-TOKEN", "Token do PyPI exposto", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b"), CRITICA, None),
    ("SEC-TELEGRAM", "Token de bot do Telegram exposto", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b"), ALTA, _nao_exemplo),
    ("SEC-GOOGLE-API", "Chave de API do Google exposta", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), MEDIA, _nao_exemplo),
]

_RE_CHAVE_PRIVADA = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")
_RE_B64_LINHA = re.compile(r"^[A-Za-z0-9+/=]{40,}$")
_RE_DB_URL = re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://(?P<user>[^\s:/@'\"`]+):(?P<senha>[^\s@'\"`/]{4,})@(?P<host>[A-Za-z0-9.\-]+)")
_RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_HOSTS_LOCAIS = {"localhost", "127.0.0.1", "0.0.0.0", "host.docker.internal"}
_SENHAS_FRACAS_DB = {"postgres", "password", "root", "admin", "secret", "123456", "mysql", "redis", "guest", "user", "pass"}

# chave = valor com literal entre aspas (código, JSON, YAML)
_RE_PAR_LITERAL = re.compile(
    r"""(?P<k>[A-Za-z_][\w.-]{1,60})["']?\]?\s*(?::\s*[A-Za-z_][\w\[\], .|]*)?\s*(?::=|=>|=|:)\s*[rbfRBF]{0,2}(?P<q>["'])(?P<v>[^"'\\\n]{8,300})(?P=q)""")
# chave: valor sem aspas (YAML/.env/.properties/Dockerfile/compose)
_RE_PAR_CONFIG = re.compile(
    r"""^\s*(?:export\s+|ENV\s+|ARG\s+|-\s+)?(?P<k>[A-Za-z_][\w.-]{1,60})\s*(?:=|:)\s*(?P<v>[^\s#'"$][^\s#]{7,300})\s*(?:#.*)?$""")

_EXT_CONFIG_SEM_ASPAS = {".env", ".yml", ".yaml", ".properties", ".ini", ".cfg", ".conf", ".toml"}
_PREFIXOS_COMENTARIO = ("#", "//", "*", "/*", "--", ";", "<!--")


def _eh_comentario(linha: str) -> bool:
    return linha.strip().startswith(_PREFIXOS_COMENTARIO)


def _eh_arquivo_env(nome: str) -> bool:
    n = nome.lower()
    return (n == ".env" or n.startswith(".env.")) and not eh_arquivo_de_exemplo(n)


def _eh_config_sem_aspas(arq: ArquivoFonte) -> bool:
    n = arq.nome.lower()
    return arq.ext in _EXT_CONFIG_SEM_ASPAS or n.startswith(".env") or n.startswith("dockerfile") or n.startswith("docker-compose")


def _achado(arq, linha_num, regra, tipo, grav, msg, conf="alta", evid=None, cwe="CWE-798"):
    return Achado(
        tipo=tipo, gravidade=grav, arquivo=arq.rel, linha=linha_num, mensagem=msg,
        categoria=CAT_SEGREDO, regra=regra, confianca=conf, cwe=cwe, evidencia=evid, correcao=_ROTAC,
    )


def _jwt_perigoso(token: str) -> tuple[str, str] | None:
    """Decodifica o payload (sem validar assinatura) para evitar falso positivo:
    JWT expirado ou com papel 'anon' (chave pública do Supabase) não é segredo."""
    try:
        corpo = token.split(".")[1]
        corpo += "=" * (-len(corpo) % 4)
        payload = json.loads(base64.urlsafe_b64decode(corpo))
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    exp = payload.get("exp")
    if isinstance(exp, (int, float)) and exp < time.time():
        return None
    papel = str(payload.get("role", "")).lower()
    if papel == "anon":
        return None
    if papel == "service_role":
        return CRITICA, "JWT service_role (Supabase) exposto — concede acesso administrativo ao banco."
    return MEDIA, "JWT válido embutido no código-fonte."


def escanear(arq: ArquivoFonte) -> list[Achado]:
    if eh_arquivo_de_exemplo(arq.nome):
        return []
    achados: list[Achado] = []
    linhas = arq.linhas()
    producao = arq.contexto == "producao"
    ajustar = (lambda g: g) if producao else rebaixar
    eh_env = _eh_arquivo_env(arq.nome)
    achou_segredo_em_env = False
    sem_aspas = _eh_config_sem_aspas(arq)

    for i, linha in enumerate(linhas):
        n = i + 1
        if len(linha) > 5000 or len(linha.strip()) < 8:
            continue

        # ---- 1) padrões de provedores -------------------------------------
        for regra, nome, rx, grav, validador in PADROES_PROVEDORES:
            for m in rx.finditer(linha):
                if validador and not validador(m):
                    continue
                if regra == "SEC-GOOGLE-API" and not producao:
                    continue
                msg = f"{nome} no código-fonte ({mascarar(m.group(0))}). Qualquer pessoa com acesso ao repositório pode usá-la."
                achados.append(_achado(arq, n, regra, nome, ajustar(grav), msg))

        if _RE_CHAVE_PRIVADA.search(linha) and arq.contexto in ("producao", "teste"):
            resto = linha.split("-----", 2)[-1] if linha.count("-----") >= 2 else ""
            proxima = linhas[i + 1].strip() if i + 1 < len(linhas) else ""
            corpo_inline = re.search(r"(?:\\n|\s)[A-Za-z0-9+/=]{40,}", resto)
            if _RE_B64_LINHA.match(proxima) or corpo_inline:
                achados.append(_achado(arq, n, "SEC-PRIVATE-KEY", "Chave privada exposta", ajustar(CRITICA),
                                       "Bloco de chave privada (PEM) versionado no repositório."))

        if producao or arq.contexto == "teste":
            for m in _RE_DB_URL.finditer(linha):
                host, senha = m.group("host").lower(), m.group("senha")
                if host in _HOSTS_LOCAIS or "." not in host:
                    continue
                if senha.lower() in _SENHAS_FRACAS_DB or eh_placeholder(senha) or re.search(r"[{}$<%]", senha):
                    continue
                achados.append(_achado(arq, n, "SEC-DB-URL", "Credencial de banco em string de conexão", ajustar(ALTA),
                                       f"String de conexão com usuário e senha para o host '{host}' ({mascarar(senha)})."))

        if producao:
            for m in _RE_JWT.finditer(linha):
                r = _jwt_perigoso(m.group(0))
                if r:
                    achados.append(_achado(arq, n, "SEC-JWT", "JWT embutido no código", r[0], r[1], conf="media", cwe="CWE-798"))

        # ---- 2) atribuições genéricas (somente produção) ------------------
        if not producao or arq.minificado or _eh_comentario(linha):
            continue
        baixo = linha.lower()
        if any(t in baixo for t in ("os.environ", "getenv(", "process.env", "import.meta.env", "getpass", "input(")):
            continue

        candidatos: list[tuple[str, str]] = [(m.group("k"), m.group("v")) for m in _RE_PAR_LITERAL.finditer(linha)]
        if sem_aspas:
            mc = _RE_PAR_CONFIG.match(linha)
            if mc:
                candidatos.append((mc.group("k"), mc.group("v")))
        for chave, valor in candidatos:
            tipo_chave = classificar_chave(chave)
            if not tipo_chave:
                continue
            if valor_parece_segredo(valor, tipo_chave, chave):
                onde = "arquivo .env versionado" if eh_env else "código-fonte"
                achou_segredo_em_env = achou_segredo_em_env or eh_env
                achados.append(_achado(
                    arq, n, "SEC-HARDCODED", "Credencial/segredo hardcoded", ALTA,
                    f"A variável '{chave}' recebe um valor literal que parece uma credencial real ({mascarar(valor)}) no {onde}.",
                    conf="media" if tipo_chave == "senha" else "alta", evid=trecho(re.sub(re.escape(valor), mascarar(valor), linha))))
                break
            if chave.lower() in {"secret_key", "jwt_secret", "jwt_secret_key", "app_secret", "session_secret", "secretkey"} and eh_placeholder(valor, chave) and len(valor) >= 8:
                achados.append(_achado(
                    arq, n, "SEC-DEFAULT-SECRET", "Chave secreta com valor padrão/previsível", MEDIA,
                    f"'{chave}' usa um valor de exemplo. Se ele chegar à produção, sessões/tokens podem ser forjados.",
                    conf="media", cwe="CWE-1394"))
                break

    if eh_env and not achou_segredo_em_env and producao and any("=" in l and not l.lstrip().startswith("#") for l in linhas):
        achados.append(Achado(
            tipo="Arquivo .env versionado", gravidade=BAIXA, arquivo=arq.rel, linha=1, categoria=CAT_SEGREDO,
            regra="SEC-ENV-COMMITADO", confianca="alta", cwe="CWE-538",
            mensagem="Arquivos .env não devem ser versionados. Nenhum segredo óbvio foi encontrado, mas o arquivo pode vazar configurações internas.",
            correcao="Adicione .env ao .gitignore, remova-o do Git (git rm --cached) e mantenha apenas um .env.example sem valores reais."))
    return achados
