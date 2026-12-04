"""Configuração insegura: Dockerfile, docker-compose, Kubernetes, Terraform,
GitHub Actions e arquivos de credenciais versionados."""
from __future__ import annotations

import re

from .common import ALTA, BAIXA, CAT_CONFIG, CAT_SEGREDO, CRITICA, MEDIA, Achado, ArquivoFonte, trecho
from .segredos import eh_placeholder

_SENHAS_PADRAO = {"postgres", "password", "admin", "root", "123456", "12345678", "secret", "changeme", "mysql", "passw0rd", "qwerty", "admin123", "letmein"}


def _a(arq, linha, regra, tipo, grav, msg, conf="alta", cwe=None, corr=None, cat=CAT_CONFIG, linhas=None):
    ev = trecho(linhas[linha - 1]) if linhas and 0 < linha <= len(linhas) else None
    return Achado(tipo=tipo, gravidade=grav, arquivo=arq.rel, linha=linha, mensagem=msg, categoria=cat, regra=regra,
                  confianca=conf, cwe=cwe, evidencia=ev, correcao=corr)


def _dockerfile(arq: ArquivoFonte) -> list[Achado]:
    L = arq.linhas()
    r: list[Achado] = []
    tem_user, ultima_from, from_latest, aliases = False, 0, [], set()
    for i, linha in enumerate(L, 1):
        s = linha.strip()
        up = s.upper()
        if up.startswith("FROM "):
            tem_user = False
            ultima_from = i
            partes = s.split()
            img = partes[1] if len(partes) > 1 else ""
            if img.startswith("--") and len(partes) > 2:
                img = partes[2]
            if len(partes) >= 4 and partes[-2].upper() == "AS":
                aliases.add(partes[-1].lower())
            sem_versao = ":" not in img and "@" not in img
            if img and img.lower() not in aliases and img.lower() != "scratch" and not img.startswith("$") and (img.endswith(":latest") or sem_versao):
                from_latest.append(i)
        elif up.startswith("USER ") and s.split()[1] not in ("root", "0"):
            tem_user = True
        elif up.startswith("ADD ") and re.search(r"ADD\s+(?:--\S+\s+)*https?://", s, re.I):
            r.append(_a(arq, i, "DOCKER-ADD-URL", "ADD com URL remota", MEDIA, "ADD baixa conteúdo sem verificar integridade. Use curl/wget com checksum.", cwe="CWE-494", linhas=L))
        if re.search(r"(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b", s):
            r.append(_a(arq, i, "DOCKER-CURL-SH", "Download executado direto no shell", MEDIA, "Script remoto executado sem verificação de integridade.", cwe="CWE-494", linhas=L))
    if ultima_from and not tem_user:
        r.append(_a(arq, ultima_from, "DOCKER-ROOT", "Container executa como root", BAIXA,
                    "Sem instrução USER, o processo roda como root; uma falha na aplicação dá controle total do container.",
                    cwe="CWE-250", corr="Crie um usuário sem privilégios (RUN useradd -m app) e adicione USER app antes do CMD.", linhas=L))
    for i in from_latest:
        r.append(_a(arq, i, "DOCKER-LATEST", "Imagem base sem versão fixa", BAIXA, "Imagens sem tag/ com :latest mudam sem aviso e dificultam builds reproduzíveis.",
                    cwe="CWE-1104", corr="Fixe a versão (python:3.11-slim) ou o digest.", linhas=L))
    return r


def _compose(arq: ArquivoFonte) -> list[Achado]:
    L = arq.linhas()
    r: list[Achado] = []
    for i, linha in enumerate(L, 1):
        s = linha.strip()
        if re.match(r"privileged:\s*true", s):
            r.append(_a(arq, i, "COMPOSE-PRIVILEGED", "Container privilegiado", ALTA, "privileged: true dá ao container acesso quase total ao host.", cwe="CWE-250", linhas=L))
        if "/var/run/docker.sock" in s:
            r.append(_a(arq, i, "COMPOSE-DOCKER-SOCK", "docker.sock montado no container", ALTA, "Quem controla o container controla o Docker do host (equivale a root).", cwe="CWE-250", linhas=L))
        if re.match(r"network_mode:\s*[\"']?host", s):
            r.append(_a(arq, i, "COMPOSE-HOST-NET", "Rede do host compartilhada", MEDIA, "network_mode: host remove o isolamento de rede do container.", cwe="CWE-668", linhas=L))
        m = re.match(r"^(?:-\s*)?([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET)[A-Z0-9_]*)\s*[:=]\s*[\"']?([^\s\"'#$]+)", s)
        if m and m.group(2).lower() in _SENHAS_PADRAO:
            r.append(_a(arq, i, "COMPOSE-DEFAULT-CRED", "Senha padrão/fraca em configuração", MEDIA,
                        f"'{m.group(1)}' usa a senha previsível '{m.group(2)}'. Se esse compose for usado fora do ambiente local, o serviço fica trivialmente invadível.",
                        cwe="CWE-1392", corr="Leia a senha de variável de ambiente (${DB_PASSWORD}) definida fora do repositório.", linhas=L))
    return r


def _kubernetes(arq: ArquivoFonte) -> list[Achado]:
    t = arq.texto()
    if not (re.search(r"^apiVersion:", t, re.M) and re.search(r"^kind:\s*(?:Pod|Deployment|DaemonSet|StatefulSet|Job|CronJob)", t, re.M)):
        return []
    L = arq.linhas()
    r: list[Achado] = []
    regras = [
        (r"privileged:\s*true", "K8S-PRIVILEGED", "Pod privilegiado", ALTA, "securityContext.privileged: true concede acesso ao host."),
        (r"hostNetwork:\s*true", "K8S-HOSTNET", "hostNetwork ativo", MEDIA, "O pod compartilha a rede do nó."),
        (r"hostPID:\s*true", "K8S-HOSTPID", "hostPID ativo", MEDIA, "O pod enxerga os processos do nó."),
        (r"allowPrivilegeEscalation:\s*true", "K8S-PRIVESC", "Escalada de privilégio permitida", MEDIA, "Processos podem ganhar mais privilégios que o pai."),
        (r"runAsUser:\s*0\b", "K8S-RUN-AS-ROOT", "Pod executa como root", MEDIA, "runAsUser: 0."),
    ]
    for i, linha in enumerate(L, 1):
        for rx, regra, tipo, msg in regras:
            if re.search(rx, linha):
                r.append(_a(arq, i, regra, tipo, ALTA if regra == "K8S-PRIVILEGED" else MEDIA, msg, cwe="CWE-250", linhas=L))
    return r


def _terraform(arq: ArquivoFonte) -> list[Achado]:
    t, L = arq.texto(), arq.linhas()
    r: list[Achado] = []
    for m in re.finditer(r"\bingress\s*\{(.*?)\n\s*\}", t, re.S):
        bloco = m.group(1)
        if "0.0.0.0/0" not in bloco and "::/0" not in bloco:
            continue
        de, ate = re.search(r"from_port\s*=\s*(\d+)", bloco), re.search(r"to_port\s*=\s*(\d+)", bloco)
        if not (de and ate):
            continue
        a, b = int(de.group(1)), int(ate.group(1))
        sensiveis = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch"}
        for porta, nome in sensiveis.items():
            if a <= porta <= b:
                linha = t.count("\n", 0, m.start()) + 1
                r.append(_a(arq, linha, "TF-OPEN-INGRESS", f"{nome} aberto para a internet", ALTA,
                            f"Security group libera a porta {porta} ({nome}) para 0.0.0.0/0.", cwe="CWE-284",
                            corr="Restrinja o cidr_blocks ao IP/VPN da equipe.", linhas=L))
                break
    for m in re.finditer(r"""\bacl\s*=\s*["']public-read(?:-write)?["']""", t):
        r.append(_a(arq, t.count("\n", 0, m.start()) + 1, "TF-S3-PUBLIC", "Bucket S3 público", ALTA, "ACL pública expõe todo o conteúdo do bucket.", cwe="CWE-732", linhas=L))
    for m in re.finditer(r"\bpublicly_accessible\s*=\s*true", t):
        r.append(_a(arq, t.count("\n", 0, m.start()) + 1, "TF-DB-PUBLIC", "Banco de dados publicamente acessível", MEDIA, "publicly_accessible = true expõe o banco à internet.", cwe="CWE-284", linhas=L))
    return r


def _github_actions(arq: ArquivoFonte) -> list[Achado]:
    if ".github/workflows/" not in arq.rel:
        return []
    L = arq.linhas()
    t = arq.texto()
    r: list[Achado] = []
    if re.search(r"^\s*pull_request_target\s*:|\bon:\s*\[?[^\n]*pull_request_target", t, re.M):
        for i, linha in enumerate(L, 1):
            if re.search(r"ref:\s*\$\{\{\s*github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)", linha):
                r.append(_a(arq, i, "GHA-PWN-REQUEST", "pull_request_target executa código de PR não confiável", CRITICA,
                            "O workflow roda com segredos e faz checkout do código do PR; um PR malicioso pode vazar tokens e segredos.",
                            cwe="CWE-94", corr="Use pull_request, ou não faça checkout/execução do código do PR em pull_request_target.", linhas=L))
    perigoso = re.compile(r"\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|pages)[\w.\[\]*]*\.(?:title|body|message|name|email|label|ref)|github\.head_ref)\s*\}\}")
    em_run, indent_run = False, 0
    for i, linha in enumerate(L, 1):
        s = linha.strip()
        ind = len(linha) - len(linha.lstrip())
        m = re.match(r"^\s*-?\s*run:\s*(.*)$", linha)
        if m:
            em_run, indent_run = True, ind
            resto = m.group(1)
            if perigoso.search(resto):
                r.append(_a(arq, i, "GHA-SCRIPT-INJECTION", "Injeção de script no GitHub Actions", ALTA,
                            "Texto controlado por terceiros (título/corpo/branch) é interpolado direto no script shell.", cwe="CWE-94",
                            corr="Passe o valor por env: (env: TITULO: ${{ ... }}) e use \"$TITULO\" no script.", linhas=L))
            if resto.strip() not in ("|", ">", "|-", ">-", "|+", ">+", ""):
                em_run = False
            continue
        if em_run:
            if s and ind <= indent_run:
                em_run = False
            elif perigoso.search(linha):
                r.append(_a(arq, i, "GHA-SCRIPT-INJECTION", "Injeção de script no GitHub Actions", ALTA,
                            "Texto controlado por terceiros (título/corpo/branch) é interpolado direto no script shell.", cwe="CWE-94",
                            corr="Passe o valor por env: (env: TITULO: ${{ ... }}) e use \"$TITULO\" no script.", linhas=L))
        if re.match(r"^\s*permissions:\s*write-all", linha):
            r.append(_a(arq, i, "GHA-WRITE-ALL", "Workflow com permissões write-all", MEDIA, "O GITHUB_TOKEN recebe permissão de escrita em tudo.", cwe="CWE-250",
                        corr="Declare apenas as permissões necessárias (contents: read ...).", linhas=L))
    return r


def _arquivos_de_credencial(arq: ArquivoFonte) -> list[Achado]:
    n, t, r = arq.nome.lower(), arq.texto(), []
    if arq.contexto in ("docs", "exemplo"):
        return r
    msg_c = "Arquivo de credenciais versionado no repositório."
    if n == ".git-credentials" and re.search(r"https?://[^/\s:]+:[^@\s]+@", t):
        r.append(_a(arq, 1, "CRED-GIT", "Credenciais Git versionadas", CRITICA, msg_c, cat=CAT_SEGREDO, cwe="CWE-798"))
    elif n == ".netrc" and re.search(r"\bpassword\s+\S+", t):
        r.append(_a(arq, 1, "CRED-NETRC", ".netrc com senha versionado", CRITICA, msg_c, cat=CAT_SEGREDO, cwe="CWE-798"))
    elif n == ".pypirc" and re.search(r"(?m)^\s*password\s*[:=]\s*\S+", t) and "pypi-" in t:
        r.append(_a(arq, 1, "CRED-PYPIRC", ".pypirc com token versionado", CRITICA, msg_c, cat=CAT_SEGREDO, cwe="CWE-798"))
    elif n == ".npmrc" and re.search(r"_authToken\s*=\s*(?!\$\{)[A-Za-z0-9_\-]{16,}", t):
        r.append(_a(arq, 1, "CRED-NPMRC", ".npmrc com token versionado", CRITICA, msg_c, cat=CAT_SEGREDO, cwe="CWE-798"))
    elif n == ".htpasswd" and re.search(r"(?m)^\S+:\$?(?:apr1|2[aby]|[56])\$|^\S+:\{SHA\}", t):
        r.append(_a(arq, 1, "CRED-HTPASSWD", ".htpasswd versionado", ALTA, "Hashes de senha versionados permitem ataque offline.", cat=CAT_SEGREDO, cwe="CWE-798"))
    elif n.endswith(".tfstate") or n == "terraform.tfstate":
        r.append(_a(arq, 1, "CRED-TFSTATE", "Estado do Terraform versionado", ALTA, "O .tfstate costuma conter segredos em texto claro.", cat=CAT_SEGREDO, cwe="CWE-538"))
    elif arq.ext == ".json" and '"type"' in t and "service_account" in t and '"private_key"' in t and "BEGIN" in t:
        r.append(_a(arq, 1, "CRED-GCP-SA", "Chave de service account do Google versionada", CRITICA,
                    "O JSON contém a chave privada de uma service account.", cat=CAT_SEGREDO, cwe="CWE-798"))
    return r


def escanear(arq: ArquivoFonte) -> list[Achado]:
    n = arq.nome.lower()
    r: list[Achado] = []
    r += _arquivos_de_credencial(arq)
    if arq.contexto == "teste":
        return r
    if n.startswith("dockerfile") or n.endswith(".dockerfile"):
        r += _dockerfile(arq)
    elif n.startswith("docker-compose") or n.startswith("compose."):
        r += _compose(arq)
    elif arq.ext in {".yml", ".yaml"}:
        r += _kubernetes(arq) + _github_actions(arq)
    elif arq.ext == ".tf":
        r += _terraform(arq)
    return r


def keystores_para_achados(caminhos: list[str]) -> list[Achado]:
    out = []
    for rel in caminhos:
        out.append(Achado(
            tipo="Keystore/certificado privado versionado", gravidade=ALTA, arquivo=rel, linha=1, categoria=CAT_SEGREDO, regra="CRED-KEYSTORE",
            confianca="media", cwe="CWE-798",
            mensagem="Arquivo de keystore (.p12/.pfx/.jks) no repositório. Normalmente contém chave privada protegida só por uma senha.",
            correcao="Remova do Git, rotacione o certificado e guarde-o em um secret manager."))
    return out
