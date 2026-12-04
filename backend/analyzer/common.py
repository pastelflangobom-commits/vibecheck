"""Tipos, constantes e utilidades compartilhadas pelo motor de análise do VibeCheck.

Princípio de projeto: **precisão antes de cobertura**. Cada regra só emite um
achado quando há evidência concreta (padrão específico de provedor, fluxo de
dados não confiável até um "sink" perigoso, versão com CVE publicado etc.).
Heurísticas fracas não geram achado.
"""
from __future__ import annotations

import math
import os
import re
from collections import Counter
from dataclasses import dataclass, field

# --------------------------------------------------------------------------- #
# Gravidade / categorias
# --------------------------------------------------------------------------- #
CRITICA, ALTA, MEDIA, BAIXA = "CRITICA", "ALTA", "MEDIA", "BAIXA"
ORDEM_GRAVIDADE = {CRITICA: 0, ALTA: 1, MEDIA: 2, BAIXA: 3}
PESO_GRAVIDADE = {CRITICA: 20, ALTA: 10, MEDIA: 4, BAIXA: 1}

CAT_SEGREDO = "segredo"
CAT_VULN = "vulnerabilidade"
CAT_CONFIG = "configuracao"
CAT_DEP_VULN = "dependencia_vulneravel"
CAT_PACOTE = "pacote_inexistente"


def rebaixar(gravidade: str) -> str:
    """Desce um nível de gravidade (usado em contexto de teste/documentação)."""
    ordem = [CRITICA, ALTA, MEDIA, BAIXA]
    return ordem[min(ordem.index(gravidade) + 1, len(ordem) - 1)]


@dataclass
class Achado:
    tipo: str
    gravidade: str
    arquivo: str
    linha: int
    mensagem: str
    categoria: str
    regra: str
    confianca: str = "alta"          # alta | media  (baixa nunca é emitida)
    cwe: str | None = None
    evidencia: str | None = None
    correcao: str | None = None
    fonte: str = "vibecheck"

    def to_dict(self) -> dict:
        d = {
            "tipo": self.tipo,
            "gravidade": self.gravidade,
            "arquivo": self.arquivo,
            "linha": int(self.linha or 1),
            "mensagem": self.mensagem,
            "categoria": self.categoria,
            "regra": self.regra,
            "confianca": self.confianca,
            "fonte": self.fonte,
        }
        for k in ("cwe", "evidencia", "correcao"):
            v = getattr(self, k)
            if v:
                d[k] = v
        return d


# --------------------------------------------------------------------------- #
# Classificação de arquivos
# --------------------------------------------------------------------------- #
DIRS_IGNORADOS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "__pycache__",
    "site-packages", "dist", "build", ".next", ".nuxt", "vendor", "target",
    "bower_components", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    ".idea", ".vscode", "coverage", ".gradle", "Pods", ".terraform", ".cache",
    ".parcel-cache", ".turbo", ".svelte-kit", "__snapshots__", "htmlcov",
}
DIRS_TESTE = {
    "test", "tests", "__tests__", "spec", "specs", "e2e", "testing", "fixtures",
    "fixture", "testdata", "mocks", "__mocks__", "cypress", "integration_tests",
}
DIRS_DOCS = {"docs", "doc", "documentation", "documentacao"}
DIRS_EXEMPLO = {"example", "examples", "sample", "samples", "demo", "demos", "tutorial", "tutorials"}

EXT_CODIGO = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".php",
    ".java", ".kt", ".go", ".rb", ".cs", ".c", ".cpp", ".h", ".sh", ".bash", ".zsh",
    ".ps1", ".bat", ".sql", ".rs", ".swift", ".dart", ".scala",
}
EXT_CONFIG = {
    ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".config",
    ".properties", ".env", ".tf", ".tfvars", ".xml", ".gradle", ".plist", ".pem", ".key", ".ppk",
}
EXT_KEYSTORE = {".p12", ".pfx", ".jks", ".keystore"}
EXT_DOC = {".md", ".rst", ".txt", ".ipynb", ".html", ".htm", ".adoc"}
EXT_JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".html", ".htm"}

NOMES_IGNORADOS = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock",
    "composer.lock", "cargo.lock", "go.sum", "gemfile.lock", "bun.lockb",
}
NOMES_ESPECIAIS = {
    "jenkinsfile", "procfile", "makefile", ".npmrc", ".pypirc", ".netrc",
    ".git-credentials", ".htpasswd", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
}
SUFIXOS_EXEMPLO = (".example", ".sample", ".template", ".dist", ".defaults", ".tpl")

MAX_ARQUIVOS = 8000
MAX_BYTES_ARQUIVO = 1_500_000
MAX_BYTES_TOTAL = 120_000_000


def eh_arquivo_de_exemplo(nome: str) -> bool:
    n = nome.lower()
    return n.endswith(SUFIXOS_EXEMPLO) or ".example." in n or ".sample." in n


def classificar_contexto(rel: str) -> str:
    """producao | teste | docs | exemplo"""
    partes = [p.lower() for p in rel.replace("\\", "/").split("/")]
    nome = partes[-1]
    dirs = set(partes[:-1])
    if dirs & DIRS_TESTE or re.match(r"^(test_.*|.*_test)\.py$|^conftest\.py$|^.*\.(test|spec)\.[jt]sx?$", nome):
        return "teste"
    if dirs & DIRS_DOCS or os.path.splitext(nome)[1] in {".md", ".rst", ".adoc", ".txt"}:
        return "docs"
    if dirs & DIRS_EXEMPLO or eh_arquivo_de_exemplo(nome):
        return "exemplo"
    return "producao"


@dataclass
class ArquivoFonte:
    caminho: str
    rel: str
    contexto: str
    minificado: bool = False
    _texto: str | None = field(default=None, repr=False)
    _linhas: list[str] | None = field(default=None, repr=False)

    @property
    def nome(self) -> str:
        return os.path.basename(self.rel)

    @property
    def ext(self) -> str:
        return os.path.splitext(self.nome)[1].lower()

    def texto(self) -> str:
        if self._texto is None:
            try:
                with open(self.caminho, "r", encoding="utf-8", errors="ignore") as f:
                    self._texto = f.read()
            except OSError:
                self._texto = ""
        return self._texto

    def linhas(self) -> list[str]:
        if self._linhas is None:
            self._linhas = re.split(r"\r\n|\n|\r", self.texto())
        return self._linhas

    def gerado_automaticamente(self) -> bool:
        cabecalho = "\n".join(self.linhas()[:6]).lower()
        return any(m in cabecalho for m in ("@generated", "do not edit", "auto-generated", "autogenerated", "código gerado"))


def _eh_binario(caminho: str) -> bool:
    try:
        with open(caminho, "rb") as f:
            return b"\0" in f.read(4096)
    except OSError:
        return True


def _incluir(nome: str, ext: str) -> bool:
    n = nome.lower()
    if n in NOMES_IGNORADOS or n.endswith((".min.js", ".min.css", ".map", ".bundle.js", ".chunk.js")):
        return False
    if n in NOMES_ESPECIAIS or n.startswith(".env") or n.startswith("dockerfile") or n.endswith(".dockerfile"):
        return True
    if n.startswith("docker-compose") or n.startswith("compose."):
        return True
    return ext in EXT_CODIGO or ext in EXT_CONFIG or ext in EXT_DOC


def listar_arquivos(raiz: str) -> tuple[list[ArquivoFonte], list[str], dict]:
    """Percorre o repositório com limites de segurança.

    * Nunca segue links simbólicos (um repo malicioso poderia apontar para
      arquivos do servidor, como o .env da própria aplicação).
    * Ignora diretórios de dependências/build e ambientes virtuais.
    * Limita quantidade e tamanho dos arquivos (proteção contra repos gigantes).
    """
    arquivos: list[ArquivoFonte] = []
    avisos: list[str] = []
    stats = {"arquivos_analisados": 0, "bytes": 0, "linguagens": Counter(), "ignorados_grandes": 0, "symlinks": 0, "keystores": []}
    truncado = False

    for atual, diretorios, nomes in os.walk(raiz, followlinks=False):
        diretorios[:] = sorted(
            d for d in diretorios
            if d not in DIRS_IGNORADOS
            and not os.path.islink(os.path.join(atual, d))
            and not os.path.exists(os.path.join(atual, d, "pyvenv.cfg"))
        )
        for nome in sorted(nomes):
            caminho = os.path.join(atual, nome)
            if os.path.islink(caminho):
                stats["symlinks"] += 1
                continue
            ext = os.path.splitext(nome)[1].lower()
            if ext in EXT_KEYSTORE:
                stats["keystores"].append(os.path.relpath(caminho, raiz).replace(os.sep, "/"))
                continue
            if not _incluir(nome, ext):
                continue
            try:
                tamanho = os.path.getsize(caminho)
            except OSError:
                continue
            if tamanho > MAX_BYTES_ARQUIVO:
                stats["ignorados_grandes"] += 1
                continue
            if stats["arquivos_analisados"] >= MAX_ARQUIVOS or stats["bytes"] + tamanho > MAX_BYTES_TOTAL:
                truncado = True
                break
            if _eh_binario(caminho):
                continue
            rel = os.path.relpath(caminho, raiz).replace(os.sep, "/")
            arq = ArquivoFonte(caminho=caminho, rel=rel, contexto=classificar_contexto(rel))
            linhas = arq.linhas()
            if linhas and tamanho > 20_000 and (tamanho / max(len(linhas), 1) > 400):
                arq.minificado = True
            arquivos.append(arq)
            stats["arquivos_analisados"] += 1
            stats["bytes"] += tamanho
            stats["linguagens"][ext or nome.lower()] += 1
        if truncado:
            break

    if truncado:
        avisos.append("Repositório muito grande: a análise foi limitada aos primeiros arquivos.")
    if stats["ignorados_grandes"]:
        avisos.append(f"{stats['ignorados_grandes']} arquivo(s) acima de 1,5 MB foram ignorados.")
    stats["linguagens"] = dict(stats["linguagens"].most_common(12))
    return arquivos, avisos, stats


# --------------------------------------------------------------------------- #
# Utilidades de texto
# --------------------------------------------------------------------------- #
def entropia(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def classes_de_caracteres(s: str) -> int:
    return sum([
        any(c.islower() for c in s),
        any(c.isupper() for c in s),
        any(c.isdigit() for c in s),
        any(not c.isalnum() for c in s),
    ])


_RE_TOKEN_LONGO = re.compile(r"[A-Za-z0-9_\-+/=]{24,}")


def trecho(linha: str, limite: int = 160) -> str:
    """Trecho de código para evidência, com qualquer token longo mascarado
    (para nunca persistir um segredo no histórico por tabela)."""
    t = linha.strip()
    t = _RE_TOKEN_LONGO.sub(lambda m: m.group(0)[:4] + "…", t)
    return t if len(t) <= limite else t[: limite - 1] + "…"


def mascarar(valor: str) -> str:
    if len(valor) <= 8:
        return valor[:2] + "…"
    return valor[:4] + "…" + valor[-2:]
