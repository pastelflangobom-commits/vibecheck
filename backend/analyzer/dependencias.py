"""Análise de dependências (PyPI e npm).

Três verificações, todas desenhadas para evitar falso positivo:
1. **Pacote inexistente** (alucinação de IA / dependency confusion): só vira achado
   se o registro público respondeu 404 *e* o projeto não usa índice/registro privado,
   não é pacote local/do próprio monorepo e (npm) não é escopo `@org/` (pode ser privado).
   Falha de rede => "inconclusivo", nunca "inexistente".
2. **Typosquatting**: o nome é quase idêntico a um pacote popular *e* o pacote é recente
   ou tem poucas releases/downloads.
3. **Vulnerabilidades conhecidas (CVE/GHSA)** via OSV.dev, apenas para versões
   exatas (pins/lockfiles) — afirmar que uma versão é afetada exige a versão.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import quote

try:
    import tomllib
except ImportError:  # Python < 3.11
    tomllib = None  # type: ignore

from .common import (
    ALTA, BAIXA, CAT_DEP_VULN, CAT_PACOTE, CRITICA, DIRS_IGNORADOS, MEDIA, Achado,
)

UA = "VibeCheckAuditor/2.0"
TIMEOUT = 6
ORCAMENTO_SEGUNDOS = 45
MAX_CONSULTAS_REGISTRO = 120
MAX_VERSOES_OSV = 600
MAX_DETALHES_OSV = 40

_CACHE: dict[str, tuple[float, object]] = {}
_CACHE_LOCK = threading.Lock()
_CACHE_TTL = 3600


# --------------------------------------------------------------------------- #
# HTTP (injetável para testes)
# --------------------------------------------------------------------------- #
def http_padrao(url: str, dados: bytes | None = None, headers: dict | None = None, timeout: int = TIMEOUT):
    """Retorna (status, corpo_bytes). status None => falha de rede/timeout."""
    h = {"User-Agent": UA, "Accept": "application/json"}
    h.update(headers or {})
    if dados is not None:
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=dados, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(8_000_000)
    except urllib.error.HTTPError as e:
        return e.code, None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None, None


def _get_cache(chave):
    with _CACHE_LOCK:
        v = _CACHE.get(chave)
        if v and time.time() - v[0] < _CACHE_TTL:
            return v[1]
    return None


def _set_cache(chave, valor):
    with _CACHE_LOCK:
        _CACHE[chave] = (time.time(), valor)


# --------------------------------------------------------------------------- #
# Modelo e coleta
# --------------------------------------------------------------------------- #
@dataclass
class Dep:
    nome: str
    eco: str                 # "PyPI" | "npm"
    versao: str | None       # versão EXATA (pin/lock) ou None
    arquivo: str
    linha: int = 1
    direta: bool = True
    verificar_registro: bool = True


def norm_py(nome: str) -> str:
    return re.sub(r"[-_.]+", "-", nome).lower()


_EXATA_NPM = re.compile(r"^\d+\.\d+\.\d+(?:-[\w.]+)?$")
_RE_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$")


def _ler(caminho: str) -> str:
    try:
        with open(caminho, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return ""


def _versao_exata_pep440(spec: str) -> str | None:
    m = re.match(r"^\s*==\s*([A-Za-z0-9][A-Za-z0-9._+!-]*)\s*(?:;.*)?(?:\s--hash.*)?$", spec.split(";")[0].strip() + "")
    if m and "*" not in m.group(1):
        return m.group(1)
    return None


def _parse_requirements(caminho: str, rel: str, raiz: str, visitados: set[str], deps: list[Dep], flags: dict) -> None:
    real = os.path.realpath(caminho)
    if real in visitados or not real.startswith(os.path.realpath(raiz)):
        return
    visitados.add(real)
    texto = _ler(caminho).replace("\\\n", " ")
    for i, linha in enumerate(texto.split("\n"), 1):
        s = linha.split(" #", 1)[0].strip()
        if not s or s.startswith("#"):
            continue
        baixo = s.lower()
        if baixo.startswith(("--index-url", "--extra-index-url", "-i ", "--find-links", "-f ", "--trusted-host")):
            flags["fonte_privada"] = True
            continue
        if baixo.startswith(("-r ", "--requirement", "-c ", "--constraint")):
            alvo = s.split(None, 1)[1].strip() if " " in s else ""
            sub = os.path.normpath(os.path.join(os.path.dirname(caminho), alvo))
            if os.path.isfile(sub):
                _parse_requirements(sub, os.path.relpath(sub, raiz).replace(os.sep, "/"), raiz, visitados, deps, flags)
            continue
        if s.startswith(("-", ".", "/", "~")) or "://" in s.split("@")[0] or baixo.startswith(("git+", "file:")):
            continue
        m = _RE_REQ.match(s)
        if not m:
            continue
        nome, resto = m.group(1), m.group(2).strip()
        if resto.startswith("@"):
            continue
        deps.append(Dep(norm_py(nome), "PyPI", _versao_exata_pep440(resto), rel, i))


def _parse_pep508(spec: str) -> tuple[str, str | None] | None:
    m = _RE_REQ.match(spec)
    if not m:
        return None
    resto = m.group(2).strip()
    if resto.startswith("@"):
        return None
    return norm_py(m.group(1)), _versao_exata_pep440(resto)


def _parse_pyproject(caminho: str, rel: str, deps: list[Dep], flags: dict, nomes_locais: set[str]) -> None:
    if tomllib is None:
        return
    try:
        dados = tomllib.loads(_ler(caminho))
    except Exception:
        return
    proj = dados.get("project", {}) or {}
    if proj.get("name"):
        nomes_locais.add(norm_py(proj["name"]))
    specs = list(proj.get("dependencies", []) or [])
    for lst in (proj.get("optional-dependencies", {}) or {}).values():
        specs += list(lst or [])
    for lst in (dados.get("dependency-groups", {}) or {}).values():
        specs += [x for x in (lst or []) if isinstance(x, str)]
    for sp in specs:
        r = _parse_pep508(sp)
        if r:
            deps.append(Dep(r[0], "PyPI", r[1], rel))
    poetry = (dados.get("tool", {}) or {}).get("poetry", {}) or {}
    if poetry.get("name"):
        nomes_locais.add(norm_py(poetry["name"]))
    grupos = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    for g in (poetry.get("group", {}) or {}).values():
        grupos.append((g or {}).get("dependencies", {}))
    for g in grupos:
        for nome, spec in (g or {}).items():
            if nome.lower() == "python":
                continue
            if isinstance(spec, dict):
                if any(k in spec for k in ("git", "path", "url")):
                    continue
                spec = spec.get("version", "")
            versao = spec if isinstance(spec, str) and re.match(r"^\d+(\.\d+)*$", spec.strip()) else None
            deps.append(Dep(norm_py(nome), "PyPI", versao, rel))
    tool = dados.get("tool", {}) or {}
    if poetry.get("source") or (tool.get("uv", {}) or {}).get("index") or (tool.get("uv", {}) or {}).get("sources"):
        flags["fonte_privada"] = True


def _parse_pipfile(caminho: str, rel: str, deps: list[Dep], flags: dict) -> None:
    if tomllib is None:
        return
    try:
        dados = tomllib.loads(_ler(caminho))
    except Exception:
        return
    for src in dados.get("source", []) or []:
        if "pypi.org" not in str(src.get("url", "")):
            flags["fonte_privada"] = True
    for sec in ("packages", "dev-packages"):
        for nome, spec in (dados.get(sec, {}) or {}).items():
            if isinstance(spec, dict):
                if any(k in spec for k in ("git", "path", "file")):
                    continue
                spec = spec.get("version", "*")
            deps.append(Dep(norm_py(nome), "PyPI", _versao_exata_pep440(spec) if isinstance(spec, str) else None, rel))


def _parse_poetry_lock(caminho: str, rel: str, deps: list[Dep]) -> None:
    if tomllib is None:
        return
    try:
        dados = tomllib.loads(_ler(caminho))
    except Exception:
        return
    for p in dados.get("package", []) or []:
        src = (p.get("source") or {}).get("type")
        if src in {"git", "directory", "file", "url"} or not p.get("version"):
            continue
        deps.append(Dep(norm_py(p["name"]), "PyPI", p["version"], rel, direta=False, verificar_registro=False))


def _parse_pipfile_lock(caminho: str, rel: str, deps: list[Dep]) -> None:
    try:
        dados = json.loads(_ler(caminho))
    except Exception:
        return
    for sec in ("default", "develop"):
        for nome, info in (dados.get(sec, {}) or {}).items():
            v = info.get("version", "") if isinstance(info, dict) else ""
            if v.startswith("==") and "git" not in info:
                deps.append(Dep(norm_py(nome), "PyPI", v[2:], rel, direta=False, verificar_registro=False))


def _spec_npm_registravel(spec: str) -> bool:
    s = spec.strip()
    return not (s.startswith(("file:", "link:", "workspace:", "git", "http", "github:", "npm:", "portal:", "patch:")) or "/" in s)


def _parse_package_json(caminho: str, rel: str, deps: list[Dep], nomes_locais: set[str]) -> None:
    try:
        dados = json.loads(_ler(caminho))
    except Exception:
        return
    if not isinstance(dados, dict):
        return
    if isinstance(dados.get("name"), str):
        nomes_locais.add(dados["name"])
    for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for nome, spec in (dados.get(sec, {}) or {}).items():
            if not isinstance(spec, str):
                continue
            registravel = _spec_npm_registravel(spec)
            deps.append(Dep(nome, "npm", spec if _EXATA_NPM.match(spec) else None, rel, verificar_registro=registravel))


def _parse_package_lock(caminho: str, rel: str, deps: list[Dep]) -> None:
    try:
        dados = json.loads(_ler(caminho))
    except Exception:
        return
    vistos: set[tuple[str, str]] = set()

    def add(nome, info):
        v = info.get("version")
        res = str(info.get("resolved", ""))
        if not v or info.get("link") or (res and "registry.npmjs.org" not in res and "registry.yarnpkg.com" not in res):
            return
        if (nome, v) not in vistos:
            vistos.add((nome, v))
            deps.append(Dep(nome, "npm", v, rel, direta=False, verificar_registro=False))

    for caminho_pkg, info in (dados.get("packages", {}) or {}).items():
        if caminho_pkg and "node_modules/" in caminho_pkg and isinstance(info, dict):
            add(caminho_pkg.rsplit("node_modules/", 1)[1], info)

    def walk(d):
        for nome, info in (d or {}).items():
            if isinstance(info, dict):
                add(nome, info)
                walk(info.get("dependencies"))
    if "packages" not in dados:
        walk(dados.get("dependencies"))


def _parse_yarn_lock(caminho: str, rel: str, deps: list[Dep]) -> None:
    texto = _ler(caminho)
    for m in re.finditer(r'^"?(@?[^@\s"]+)@[^\n]*:\n(?:[ \t]+[^\n]*\n)*?[ \t]+version:? "?([^"\n]+)"?', texto, re.M):
        deps.append(Dep(m.group(1), "npm", m.group(2).strip(), rel, direta=False, verificar_registro=False))


def coletar(raiz: str) -> tuple[list[Dep], dict]:
    deps: list[Dep] = []
    flags = {"fonte_privada_py": False, "fonte_privada_npm": False}
    nomes_locais: set[str] = set()
    diretorios_locais: set[str] = set()
    visitados: set[str] = set()
    py_flags: dict = {}

    for atual, dirs, nomes in os.walk(raiz, followlinks=False):
        dirs[:] = [d for d in dirs if d not in DIRS_IGNORADOS and not os.path.islink(os.path.join(atual, d))]
        if atual != raiz:
            diretorios_locais.add(norm_py(os.path.basename(atual)))
        for n in nomes:
            c = os.path.join(atual, n)
            if os.path.islink(c):
                continue
            rel = os.path.relpath(c, raiz).replace(os.sep, "/")
            nl = n.lower()
            if re.match(r"^requirements[\w.-]*\.(?:txt|in)$", nl) or (os.path.basename(atual).lower() == "requirements" and nl.endswith((".txt", ".in"))):
                _parse_requirements(c, rel, raiz, visitados, deps, py_flags)
            elif nl == "pyproject.toml":
                _parse_pyproject(c, rel, deps, py_flags, nomes_locais)
            elif nl == "pipfile":
                _parse_pipfile(c, rel, deps, py_flags)
            elif nl == "poetry.lock":
                _parse_poetry_lock(c, rel, deps)
            elif nl == "pipfile.lock":
                _parse_pipfile_lock(c, rel, deps)
            elif nl == "package.json":
                _parse_package_json(c, rel, deps, nomes_locais)
            elif nl == "package-lock.json":
                _parse_package_lock(c, rel, deps)
            elif nl == "yarn.lock":
                _parse_yarn_lock(c, rel, deps)
            elif nl == ".npmrc":
                if re.search(r"(?m)^\s*(?:@[\w-]+:)?registry\s*=\s*(?!https://registry\.npmjs\.org)", _ler(c)):
                    flags["fonte_privada_npm"] = True
    flags["fonte_privada_py"] = bool(py_flags.get("fonte_privada"))
    flags["nomes_locais"] = nomes_locais
    flags["diretorios_locais"] = diretorios_locais
    return deps, flags


# --------------------------------------------------------------------------- #
# Typosquatting
# --------------------------------------------------------------------------- #
POPULARES_PY = set("""requests numpy pandas django flask fastapi pydantic sqlalchemy boto3 botocore urllib3 setuptools pip wheel pytest scipy matplotlib pillow
cryptography pyyaml jinja2 click uvicorn gunicorn openai anthropic langchain tensorflow torch transformers scikit-learn beautifulsoup4 lxml selenium redis celery
psycopg2 psycopg2-binary pymongo aiohttp httpx certifi idna six python-dateutil pytz attrs packaging typing-extensions tqdm rich black flake8 mypy pylint jsonschema
psutil paramiko docker colorama openpyxl werkzeug starlette python-dotenv pyjwt bcrypt passlib alembic gitpython tornado sentry-sdk markdown pydantic-settings
protobuf grpcio pyopenssl cffi pycparser markupsafe sqlparse asgiref django-rest-framework djangorestframework flask-cors flask-sqlalchemy tensorboard keras
seaborn plotly dash streamlit gradio uvloop websockets requests-oauthlib oauthlib pyasn1 rsa google-auth""".split())
POPULARES_NPM = set("""react react-dom lodash express axios vue next typescript webpack moment jquery chalk commander dotenv cors mongoose body-parser eslint prettier jest
mocha uuid bcrypt bcryptjs jsonwebtoken passport nodemon redux tailwindcss vite rxjs underscore async request debug glob minimist yargs semver fs-extra node-fetch cheerio
puppeteer sequelize pg mysql mysql2 redis openai socket.io ws zod yup formik classnames styled-components sass postcss autoprefixer rollup babel-loader
cross-env helmet morgan multer nodemailer winston dayjs date-fns react-router react-router-dom express-session cookie-parser compression ejs pug handlebars
mongodb prisma knex sharp jsdom supertest chai sinon""".split())


def _dl(a: str, b: str, maximo: int = 2) -> int:
    """Distância de Damerau-Levenshtein (OSA) com corte."""
    if abs(len(a) - len(b)) > maximo:
        return maximo + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            custo = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + custo)
            if prev2 and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


def parecido_com_popular(nome: str, eco: str) -> str | None:
    populares = POPULARES_PY if eco == "PyPI" else POPULARES_NPM
    n = norm_py(nome) if eco == "PyPI" else nome.lower()
    if n in populares or nome.startswith("@"):
        return None
    for p in populares:
        if len(p) >= 5 and (_dl(n, p, 1) <= 1 or re.sub(r"[-_.]", "", n) == re.sub(r"[-_.]", "", p)):
            return p
    return None


# --------------------------------------------------------------------------- #
# Registros
# --------------------------------------------------------------------------- #
def _consultar_registro(dep: Dep, http) -> dict:
    chave = f"reg:{dep.eco}:{dep.nome}"
    c = _get_cache(chave)
    if c is not None:
        return c
    similar = parecido_com_popular(dep.nome, dep.eco)
    res = {"existe": None, "similar": similar, "jovem": False}
    if dep.eco == "PyPI":
        status, corpo = http(f"https://pypi.org/pypi/{quote(dep.nome, safe='')}/json")
        if status == 200 and corpo is not None:
            res["existe"] = True
            if similar:
                try:
                    dados = json.loads(corpo)
                    datas = [datetime.fromisoformat(f["upload_time_iso_8601"].replace("Z", "+00:00"))
                             for fs in (dados.get("releases") or {}).values() for f in fs if f.get("upload_time_iso_8601")]
                    n_rel = len([v for v, fs in (dados.get("releases") or {}).items() if fs])
                    if datas:
                        idade = (datetime.now(timezone.utc) - min(datas)).days
                        res["jovem"] = idade < 180 or n_rel <= 2
                except Exception:
                    pass
        elif status == 404:
            res["existe"] = False
    else:
        status, corpo = http(f"https://registry.npmjs.org/{quote(dep.nome, safe='@')}", headers={"Accept": "application/vnd.npm.install-v1+json"})
        if status == 200:
            res["existe"] = True
            if similar:
                s2, c2 = http(f"https://api.npmjs.org/downloads/point/last-week/{quote(dep.nome, safe='@')}")
                try:
                    res["jovem"] = s2 == 200 and json.loads(c2).get("downloads", 0) < 1000
                except Exception:
                    pass
        elif status == 404:
            res["existe"] = False
    if res["existe"] is not None:
        _set_cache(chave, res)
    return res


def verificar_registros(deps: list[Dep], flags: dict, http) -> tuple[list[Achado], list[dict], dict]:
    achados: list[Achado] = []
    testados: list[dict] = []
    info = {"inconclusivos": 0, "status": "ativo"}
    vistos: dict[tuple[str, str], Dep] = {}
    for d in deps:
        if d.verificar_registro and (d.eco, d.nome) not in vistos:
            vistos[(d.eco, d.nome)] = d
    candidatos = list(vistos.values())[:MAX_CONSULTAS_REGISTRO]
    locais = {norm_py(n) for n in flags.get("nomes_locais", set())} | flags.get("diretorios_locais", set())
    inicio = time.monotonic()

    resultados: dict[tuple[str, str], dict] = {}
    pendentes = []
    for d in candidatos:
        if d.nome in locais or norm_py(d.nome) in locais:
            testados.append({"nome": d.nome, "ecossistema": d.eco, "existe_no_registro": None, "existe_no_pypi": None, "status": "local"})
        else:
            pendentes.append(d)
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(_consultar_registro, d, http): d for d in pendentes}
        try:
            for f in as_completed(futs, timeout=ORCAMENTO_SEGUNDOS):
                d = futs[f]
                try:
                    resultados[(d.eco, d.nome)] = f.result()
                except Exception:
                    resultados[(d.eco, d.nome)] = {"existe": None}
        except Exception:
            info["status"] = "parcial"

    for d in pendentes:
        r = resultados.get((d.eco, d.nome), {"existe": None})
        existe = r.get("existe")
        privado = flags["fonte_privada_py"] if d.eco == "PyPI" else (flags["fonte_privada_npm"] or d.nome.startswith("@"))
        status = "ok"
        if existe is False and privado:
            status = "fonte_privada"
        elif existe is False:
            status = "inexistente"
        elif existe is None:
            status = "inconclusivo"
            info["inconclusivos"] += 1
        testados.append({"nome": d.nome, "ecossistema": d.eco, "existe_no_registro": None if status == "fonte_privada" else existe,
                         "existe_no_pypi": existe if d.eco == "PyPI" and status != "fonte_privada" else None, "status": status})
        reg = "PyPI" if d.eco == "PyPI" else "npm"
        if status == "inexistente":
            achados.append(Achado(
                tipo="Pacote Alucinado por IA", gravidade=CRITICA, arquivo=d.arquivo, linha=d.linha, categoria=CAT_PACOTE,
                regra="DEP-INEXISTENTE", confianca="alta", cwe="CWE-1357", evidencia=f"{d.nome}",
                mensagem=f"O pacote '{d.nome}' não existe no {reg} (resposta 404). Se alguém publicar esse nome, ele será instalado no seu build (slopsquatting / dependency confusion).",
                correcao="Confirme o nome correto da biblioteca, ou remova a dependência se foi inventada pela IA."))
        elif existe and r.get("similar") and r.get("jovem"):
            achados.append(Achado(
                tipo="Possível typosquatting", gravidade=ALTA, arquivo=d.arquivo, linha=d.linha, categoria=CAT_PACOTE,
                regra="DEP-TYPOSQUAT", confianca="media", cwe="CWE-1357", evidencia=d.nome,
                mensagem=f"'{d.nome}' tem nome quase idêntico ao popular '{r['similar']}' e é recente/pouco usado no {reg}. Pode ser um pacote malicioso.",
                correcao=f"Verifique se você quis dizer '{r['similar']}' e inspecione o pacote antes de instalar."))
    if info["inconclusivos"] and info["inconclusivos"] == len(pendentes):
        info["status"] = "indisponivel"
    return achados, testados, info


# --------------------------------------------------------------------------- #
# OSV.dev
# --------------------------------------------------------------------------- #
_SEV_OSV = {"CRITICAL": CRITICA, "HIGH": ALTA, "MODERATE": MEDIA, "MEDIUM": MEDIA, "LOW": BAIXA}
_ORDEM = {CRITICA: 0, ALTA: 1, MEDIA: 2, BAIXA: 3}


def _versao_corrigida(vuln: dict, nome: str, eco: str) -> str | None:
    for aff in vuln.get("affected", []) or []:
        pkg = aff.get("package", {}) or {}
        if pkg.get("ecosystem") != eco or (norm_py(pkg.get("name", "")) != norm_py(nome) if eco == "PyPI" else pkg.get("name") != nome):
            continue
        for rg in aff.get("ranges", []) or []:
            for ev in rg.get("events", []) or []:
                if ev.get("fixed"):
                    return ev["fixed"]
    return None


def consultar_osv(deps: list[Dep], http) -> tuple[list[Achado], dict]:
    exatas: dict[tuple[str, str, str], Dep] = {}
    sem_versao = 0
    for d in deps:
        if d.versao:
            exatas.setdefault((d.eco, d.nome, d.versao), d)
        elif d.direta:
            sem_versao += 1
    info = {"status": "ativo", "versoes_consultadas": 0, "sem_versao_fixa": sem_versao}
    if not exatas:
        info["status"] = "sem_versoes_fixas"
        return [], info
    chaves = list(exatas)[:MAX_VERSOES_OSV]
    info["versoes_consultadas"] = len(chaves)
    corpo = json.dumps({"queries": [{"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v in chaves]}).encode()
    status, resp = http("https://api.osv.dev/v1/querybatch", dados=corpo, timeout=20)
    if status != 200 or resp is None:
        info["status"] = "indisponivel"
        return [], info
    try:
        resultados = json.loads(resp).get("results", [])
    except Exception:
        info["status"] = "indisponivel"
        return [], info

    por_pkg: dict[tuple[str, str, str], list[str]] = {}
    for chave, res in zip(chaves, resultados):
        ids = [v["id"] for v in (res or {}).get("vulns", []) or []]
        if ids:
            por_pkg[chave] = ids
    todos_ids = list(dict.fromkeys(i for ids in por_pkg.values() for i in ids))[:MAX_DETALHES_OSV]

    detalhes: dict[str, dict] = {}

    def buscar(vid):
        c = _get_cache(f"osv:{vid}")
        if c is not None:
            return vid, c
        s, b = http(f"https://api.osv.dev/v1/vulns/{quote(vid, safe='')}")
        if s == 200 and b:
            try:
                d = json.loads(b)
                _set_cache(f"osv:{vid}", d)
                return vid, d
            except Exception:
                pass
        return vid, None

    with ThreadPoolExecutor(max_workers=8) as ex:
        for vid, d in ex.map(buscar, todos_ids):
            if d and not d.get("withdrawn"):
                detalhes[vid] = d

    achados: list[Achado] = []
    for (eco, nome, versao), ids in por_pkg.items():
        vulns = [detalhes[i] for i in ids if i in detalhes]
        if not vulns:
            continue
        def sev(v):
            return _SEV_OSV.get(str((v.get("database_specific") or {}).get("severity", "")).upper(), MEDIA)
        vulns.sort(key=lambda v: _ORDEM[sev(v)])
        pior = sev(vulns[0])
        corrigidas = [f for f in (_versao_corrigida(v, nome, eco) for v in vulns) if f]
        d = exatas[(eco, nome, versao)]
        nomes_adv = []
        for v in vulns[:3]:
            cve = next((a for a in v.get("aliases", []) if a.startswith("CVE-")), None)
            nomes_adv.append(f"{v['id']}" + (f" ({cve})" if cve else ""))
        resumo = (vulns[0].get("summary") or "").strip()[:160]
        extra = f" Atualize para uma versão corrigida (ex.: {corrigidas[0]} ou superior)." if corrigidas else ""
        origem = "" if d.direta else " (dependência transitiva do lockfile)"
        achados.append(Achado(
            tipo="Dependência com vulnerabilidade conhecida", gravidade=pior, arquivo=d.arquivo, linha=d.linha, categoria=CAT_DEP_VULN,
            regra="DEP-CVE", confianca="alta", cwe="CWE-1395", evidencia=f"{nome}=={versao}",
            mensagem=f"{nome} {versao}{origem} tem {len(vulns)} vulnerabilidade(s) publicada(s): {', '.join(nomes_adv)}. {resumo}.{extra}",
            correcao="Atualize a dependência e rode os testes. Detalhes: https://osv.dev/list?q=" + quote(nome)))
    return achados, info


def analisar(raiz: str, http=None, rede: bool = True) -> tuple[list[Achado], list[dict], dict]:
    http = http or http_padrao
    deps, flags = coletar(raiz)
    meta = {"dependencias": len({(d.eco, d.nome) for d in deps}), "registros": "desativado", "osv": "desativado", "avisos": []}
    if not deps:
        return [], [], meta
    if not rede:
        return [], [], meta
    a1, testados, info_reg = verificar_registros(deps, flags, http)
    a2, info_osv = consultar_osv(deps, http)
    meta["registros"] = info_reg["status"]
    meta["osv"] = info_osv["status"]
    if info_reg.get("inconclusivos"):
        meta["avisos"].append(f"{info_reg['inconclusivos']} pacote(s) não puderam ser verificados nos registros (falha de rede); eles NÃO foram marcados como inexistentes.")
    if info_osv.get("sem_versao_fixa"):
        meta["avisos"].append(f"{info_osv['sem_versao_fixa']} dependência(s) sem versão fixa (==) não foram checadas contra CVEs. Fixe as versões ou versione o lockfile.")
    return a1 + a2, testados, meta
