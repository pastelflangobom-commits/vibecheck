"""SAST para Python baseado em AST (não em regex).

Por que AST: `model.eval()` (PyTorch), `literal_eval`, `subprocess.run("ls", shell=True)`
com comando constante ou `cursor.execute("... ?", params)` NÃO são vulnerabilidades,
mas um grep por `eval(`/`shell=True`/`execute(` as marcaria. Aqui cada regra olha
a estrutura do código e, quando possível, rastreia se o dado vem de uma fonte
não confiável (parâmetros de rota, `request`, `input()`, `sys.argv`).
"""
from __future__ import annotations

import ast
import re

from .common import ALTA, BAIXA, CAT_CONFIG, CAT_VULN, CRITICA, MEDIA, Achado, ArquivoFonte, trecho

_DECORADORES_ROTA = {"get", "post", "put", "delete", "patch", "route", "api_route", "websocket", "head", "options"}
_PARAMS_CONFIAVEIS = {"self", "cls", "response", "background_tasks", "db", "session", "conn", "conexao", "current_user", "user", "usuario", "settings", "config", "logger", "app"}
_SANITIZADORES = re.compile(
    r"^(?:validar|valida|sanitiz|escape|escapar|esc$|_esc$|html_escape|quote|safe_|secure_filename|basename|normaliz|is_safe|check_|urlparse)", re.I)
_FUNCS_NUMERICAS = {"int", "float", "bool", "len", "uuid4", "UUID", "abs", "round", "min", "max", "sum", "isinstance"}
_SQL_RE = re.compile(
    r"(?is)\b(?:select\b.*\bfrom|insert\s+into|update\b.*\bset\b|delete\s+from|drop\s+(?:table|database)|alter\s+table|where\b.*(?:=|\blike\b|\bin\b)|union\s+select)")
_IDENT_SQL_OK = {"table", "tabela", "table_name", "tbl", "columns", "cols", "fields", "order_by", "order", "sort", "direction",
                 "placeholders", "ph", "where", "clause", "set_clause", "sets", "schema", "limit", "offset", "campos", "colunas"}
_PLACEHOLDERS = {"?", "%s", "%(s)s"}
_NOME_SENSIVEL_RE = re.compile(r"(?i)(pass|pwd|senha|secret|token)")
_NOME_ALEATORIO_RE = re.compile(r"(?i)(token|secret|password|senha|passwd|otp|nonce|salt|api_?key|session|reset|csrf)")
_VALIDACAO_PATH = re.compile(r"(?i)(\.\.|resolve\(|is_relative_to|relative_to|secure_filename|basename|realpath|abspath|startswith\(|normpath|allowlist|permitid|whitelist)")
_VALIDACAO_URL = re.compile(r"(?i)(validar|allowlist|allowed|whitelist|permitid|ipaddress|is_private|is_global|urlparse|netloc|hostname)")
_VALIDACAO_REDIRECT = re.compile(r"(?i)(url_has_allowed_host_and_scheme|is_safe_url|startswith\(\s*[\"']/|urlparse|netloc|allowlist|allowed)")

_CORRECAO = {
    "sqli": "Use consultas parametrizadas: cursor.execute('SELECT ... WHERE id = ?', (valor,)). Identificadores dinâmicos (tabela/coluna) devem vir de uma allowlist fixa.",
    "cmd": "Evite shell=True/os.system. Passe uma lista de argumentos (subprocess.run(['cmd', arg], shell=False)) e valide a entrada; use shlex.quote se o shell for inevitável.",
    "eval": "Não use eval/exec com dados dinâmicos. Para literais use ast.literal_eval; para expressões, um parser dedicado ou dispatch por dicionário.",
    "deserial": "Nunca desserialize dados não confiáveis com pickle/marshal/yaml.load. Use JSON ou yaml.safe_load.",
    "tls": "Mantenha a verificação TLS ativa (verify=True). Se usar CA interna, aponte verify='/caminho/ca.pem'.",
    "xss": "Escape toda entrada interpolada em HTML (html.escape / autoescape do Jinja2) ou devolva JSON e deixe o frontend usar textContent.",
}


def _nome_simples(func: ast.AST) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _eh_str(node: ast.AST) -> bool:
    return (isinstance(node, ast.Constant) and isinstance(node.value, str)) or isinstance(node, ast.JoinedStr)


class _Analisador(ast.NodeVisitor):
    def __init__(self, arq: ArquivoFonte, tree: ast.Module):
        self.arq = arq
        self.linhas = arq.linhas()
        self.achados: list[Achado] = []
        self.alias_mod: dict[str, str] = {}
        self.from_nomes: dict[str, str] = {}
        self.pilha_func: list[ast.AST] = []
        self.escopos: list[dict[str, list[ast.AST]]] = []
        self.params_taint: list[set[str]] = []
        self.params_funcao: list[set[str]] = []
        self._coletar_imports(tree)
        self.modulo = self._mapa_atribuicoes(tree.body, entrar_funcoes=False)
        self.escopos.append(self.modulo)
        self.usa_flask = any(v.startswith("flask") for v in self.alias_mod.values()) or any(v.startswith("flask") for v in self.from_nomes.values())
        nome = arq.nome.lower()
        self.eh_settings = "settings" in nome or nome in {"config.py", "conf.py"}

    # ------------------------------------------------------------------ infra
    def _coletar_imports(self, tree: ast.Module) -> None:
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    self.alias_mod[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
                    if not a.asname:
                        self.alias_mod[a.name.split(".")[0]] = a.name.split(".")[0]
            elif isinstance(n, ast.ImportFrom) and n.module:
                for a in n.names:
                    self.from_nomes[a.asname or a.name] = f"{n.module}.{a.name}"

    def _mapa_atribuicoes(self, corpo, entrar_funcoes: bool) -> dict[str, list[ast.AST]]:
        mapa: dict[str, list[ast.AST]] = {}

        def add(nome: str, valor: ast.AST) -> None:
            mapa.setdefault(nome, []).append(valor)

        def visitar(no: ast.AST) -> None:
            if not entrar_funcoes and isinstance(no, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                return
            if isinstance(no, ast.Assign):
                for t in no.targets:
                    if isinstance(t, ast.Name):
                        add(t.id, no.value)
            elif isinstance(no, ast.AnnAssign) and isinstance(no.target, ast.Name) and no.value is not None:
                add(no.target.id, no.value)
            elif isinstance(no, ast.AugAssign) and isinstance(no.target, ast.Name):
                add(no.target.id, no.value)
            elif isinstance(no, (ast.For, ast.AsyncFor)) and isinstance(no.target, ast.Name):
                add(no.target.id, no.iter)
            elif isinstance(no, (ast.With, ast.AsyncWith)):
                for it in no.items:
                    if isinstance(it.optional_vars, ast.Name):
                        add(it.optional_vars.id, it.context_expr)
            elif isinstance(no, ast.NamedExpr) and isinstance(no.target, ast.Name):
                add(no.target.id, no.value)
            for filho in ast.iter_child_nodes(no):
                if entrar_funcoes and filho is not no and isinstance(filho, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                visitar(filho)

        for stmt in corpo:
            visitar(stmt)
        return mapa

    def resolver(self, nome: ast.Name) -> list[ast.AST]:
        for escopo in reversed(self.escopos):
            if nome.id in escopo:
                return escopo[nome.id]
        return []

    def _qual(self, func: ast.AST) -> str | None:
        partes: list[str] = []
        n = func
        while isinstance(n, ast.Attribute):
            partes.append(n.attr)
            n = n.value
        if isinstance(n, ast.Name):
            partes.append(n.id)
        elif isinstance(n, ast.Call) or isinstance(n, ast.Subscript):
            partes.append("?")
        else:
            return None
        partes.reverse()
        base = partes[0]
        if base in self.from_nomes:
            partes[0] = self.from_nomes[base]
        elif base in self.alias_mod:
            partes[0] = self.alias_mod[base]
        return ".".join(partes)

    def _kw(self, node: ast.Call, nome: str) -> ast.AST | None:
        for k in node.keywords:
            if k.arg == nome:
                return k.value
        return None

    def _texto_funcao(self) -> str:
        if not self.pilha_func:
            return "\n".join(self.linhas)
        f = self.pilha_func[-1]
        return "\n".join(self.linhas[f.lineno - 1: getattr(f, "end_lineno", f.lineno)])

    def _add(self, node: ast.AST, regra: str, tipo: str, grav: str, msg: str, conf: str = "alta",
             cwe: str | None = None, correcao: str | None = None, cat: str = CAT_VULN) -> None:
        n = getattr(node, "lineno", 1)
        evid = trecho(self.linhas[n - 1]) if 0 < n <= len(self.linhas) else None
        self.achados.append(Achado(tipo=tipo, gravidade=grav, arquivo=self.arq.rel, linha=n, mensagem=msg,
                                   categoria=cat, regra=regra, confianca=conf, cwe=cwe, evidencia=evid, correcao=correcao))

    # ---------------------------------------------------------- taint / strings
    def _tainted(self, node: ast.AST, prof: int = 0) -> bool:
        if prof > 7 or node is None:
            return False
        if isinstance(node, ast.Name):
            if any(node.id in p for p in self.params_taint):
                return True
            if node.id == "request" and ("request" in set().union(*self.params_funcao or [set()]) or self.from_nomes.get("request", "").startswith(("flask", "starlette", "fastapi"))):
                return True
            return any(self._tainted(c, prof + 1) for c in self.resolver(node))
        if isinstance(node, ast.Call):
            nome = _nome_simples(node.func)
            if nome and (nome in _FUNCS_NUMERICAS or _SANITIZADORES.match(nome)):
                return False
            if nome == "input":
                return True
            return (self._tainted(node.func, prof + 1)
                    or any(self._tainted(a, prof + 1) for a in node.args)
                    or any(self._tainted(k.value, prof + 1) for k in node.keywords))
        if isinstance(node, ast.Attribute):
            if self._qual(node) in {"sys.argv"}:
                return True
            return self._tainted(node.value, prof + 1)
        if isinstance(node, ast.Constant):
            return False
        return any(self._tainted(c, prof + 1) for c in ast.iter_child_nodes(node))

    def _parte_segura(self, e: ast.AST) -> bool:
        if isinstance(e, ast.Constant):
            return True
        if isinstance(e, ast.Name):
            cands = self.resolver(e)
            if not cands:
                return e.id in self.modulo and all(isinstance(c, ast.Constant) for c in self.modulo[e.id])
            return all(self._parte_segura(c) for c in cands)
        if isinstance(e, ast.IfExp):
            return self._parte_segura(e.body) and self._parte_segura(e.orelse)
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Mult):
            return any(isinstance(x, ast.Constant) and x.value in _PLACEHOLDERS for x in (e.left, e.right))
        if isinstance(e, ast.Call):
            nome = _nome_simples(e.func)
            if nome in {"int", "float", "bool", "len", "abs", "round"}:
                return True
            if nome and _SANITIZADORES.match(nome):
                return True
            if nome == "join" and isinstance(e.func, ast.Attribute) and isinstance(e.func.value, ast.Constant):
                return any(isinstance(x, ast.Constant) and x.value in _PLACEHOLDERS for a in e.args for x in ast.walk(a))
        if isinstance(e, ast.Attribute) and e.attr in {"__name__"}:
            return True
        return False

    def _partes_inseguras(self, node: ast.AST, prof: int = 0) -> list[ast.AST]:
        """Partes interpoladas/concatenadas que não são comprovadamente seguras."""
        if prof > 5 or node is None:
            return []
        if isinstance(node, ast.JoinedStr):
            r: list[ast.AST] = []
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    r += self._parte(v.value, prof)
            return r
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._parte(node.left, prof) + self._parte(node.right, prof)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and _eh_str(node.left):
            r = self._partes_inseguras(node.left, prof)
            direita = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
            for e in direita:
                r += self._parte(e, prof)
            return r
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
                and _eh_str(node.func.value)):
            r = self._partes_inseguras(node.func.value, prof)
            for a in list(node.args) + [k.value for k in node.keywords]:
                r += self._parte(a, prof)
            return r
        if isinstance(node, ast.Name):
            r = []
            for c in self.resolver(node):
                if isinstance(c, (ast.JoinedStr, ast.BinOp)) or (isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == "format"):
                    r += self._partes_inseguras(c, prof + 1)
            return r
        return []

    def _parte(self, e: ast.AST, prof: int) -> list[ast.AST]:
        if self._parte_segura(e):
            return []
        if isinstance(e, (ast.JoinedStr, ast.BinOp)) or (isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr == "format"):
            sub = self._partes_inseguras(e, prof + 1)
            if sub or isinstance(e, ast.JoinedStr):
                return sub
        return [e]

    def _texto_constante(self, node: ast.AST, prof: int = 0) -> str:
        if prof > 5 or node is None:
            return ""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.JoinedStr):
            return " ".join(self._texto_constante(v, prof + 1) for v in node.values if isinstance(v, ast.Constant))
        if isinstance(node, ast.BinOp):
            return self._texto_constante(node.left, prof + 1) + " " + self._texto_constante(node.right, prof + 1)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            return self._texto_constante(node.func.value, prof + 1)
        if isinstance(node, ast.Name):
            return " ".join(self._texto_constante(c, prof + 1) for c in self.resolver(node))
        return ""

    def _todos_constantes(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.Name):
            cands = self.resolver(node)
            return bool(cands) and all(self._todos_constantes(c) for c in cands)
        if isinstance(node, (ast.List, ast.Tuple)):
            return all(self._todos_constantes(e) for e in node.elts)
        return False

    # ----------------------------------------------------------------- visitas
    def visit_FunctionDef(self, node):  # noqa: N802
        self.pilha_func.append(node)
        mapa = self._mapa_atribuicoes(node.body, entrar_funcoes=True)
        self.escopos.append(mapa)
        args = [a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs]
        self.params_funcao.append(set(args))
        eh_rota = any(
            (isinstance(d, ast.Call) and _nome_simples(d.func) in _DECORADORES_ROTA)
            or (isinstance(d, ast.Attribute) and d.attr in _DECORADORES_ROTA)
            for d in node.decorator_list)
        taint: set[str] = set()
        if eh_rota:
            defaults = [None] * (len(node.args.args) - len(node.args.defaults)) + list(node.args.defaults)
            pares = list(zip(node.args.args, defaults)) + list(zip(node.args.kwonlyargs, node.args.kw_defaults))
            for a, d in pares:
                if a.arg in _PARAMS_CONFIAVEIS or a.arg == "request":
                    continue
                if isinstance(d, ast.Call) and _nome_simples(d.func) in {"Depends", "Security"}:
                    continue
                taint.add(a.arg)
        self.params_taint.append(taint)
        self.generic_visit(node)
        self.params_taint.pop()
        self.params_funcao.pop()
        self.escopos.pop()
        self.pilha_func.pop()

    visit_AsyncFunctionDef = visit_FunctionDef  # noqa: N815

    def visit_Assign(self, node: ast.Assign):  # noqa: N802
        for t in node.targets:
            nome = t.id if isinstance(t, ast.Name) else (t.attr if isinstance(t, ast.Attribute) else None)
            if not nome:
                continue
            if nome == "DEBUG" and self.eh_settings and isinstance(node.value, ast.Constant) and node.value.value is True and not self.pilha_func:
                self._add(node, "PY-DJANGO-DEBUG", "DEBUG ativo em configuração", MEDIA,
                          "DEBUG = True expõe stack traces, variáveis e configuração. Leia o valor de variável de ambiente e mantenha False em produção.",
                          cwe="CWE-489", cat=CAT_CONFIG)
            if nome == "ALLOWED_HOSTS" and self.eh_settings and isinstance(node.value, (ast.List, ast.Tuple)) \
                    and any(isinstance(e, ast.Constant) and e.value == "*" for e in node.value.elts):
                self._add(node, "PY-DJANGO-HOSTS", "ALLOWED_HOSTS aceita qualquer host", MEDIA,
                          "ALLOWED_HOSTS = ['*'] desativa a proteção contra Host header injection. Liste os domínios reais.",
                          cwe="CWE-20", cat=CAT_CONFIG)
            if nome == "check_hostname" and isinstance(node.value, ast.Constant) and node.value.value is False:
                self._add(node, "PY-TLS", "Verificação TLS desativada", MEDIA,
                          "check_hostname = False permite ataques man-in-the-middle.", cwe="CWE-295", correcao=_CORRECAO["tls"])
            if nome == "verify_mode" and isinstance(node.value, ast.Attribute) and node.value.attr == "CERT_NONE":
                self._add(node, "PY-TLS", "Verificação TLS desativada", MEDIA,
                          "ssl.CERT_NONE desativa a validação do certificado do servidor.", cwe="CWE-295", correcao=_CORRECAO["tls"])
            if _NOME_ALEATORIO_RE.search(nome) and not isinstance(node.value, ast.Constant):
                for sub in ast.walk(node.value):
                    if isinstance(sub, ast.Call):
                        q = self._qual(sub.func) or ""
                        if q.startswith("random.") and "SystemRandom" not in q and q.split(".")[-1] in {
                                "random", "randint", "choice", "choices", "randrange", "getrandbits", "sample"}:
                            self._add(node, "PY-WEAK-RANDOM", "Gerador pseudoaleatório fraco para segredo", MEDIA,
                                      f"'{nome}' é gerado com o módulo random, que é previsível. Use o módulo secrets (secrets.token_urlsafe).",
                                      conf="media", cwe="CWE-338")
                            break
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):  # noqa: N802
        q = self._qual(node.func) or ""
        ultimo = q.split(".")[-1]
        try:
            self._r_sqli(node, q, ultimo)
            self._r_cmd(node, q)
            self._r_eval(node, q)
            self._r_deserial(node, q, ultimo)
            self._r_tls(node, q)
            self._r_debug(node, q, ultimo)
            self._r_ssti_xss(node, q, ultimo)
            self._r_fluxos(node, q, ultimo)
            self._r_cripto(node, q)
        except RecursionError:
            pass
        self.generic_visit(node)

    # ------------------------------------------------------------------ regras
    def _r_sqli(self, node, q, ultimo):
        if ultimo in {"execute", "executemany", "executescript", "exec_driver_sql", "raw", "read_sql", "read_sql_query", "fetch", "fetchrow", "fetchval", "text"}:
            arg = node.args[0] if node.args else self._kw(node, "sql") or self._kw(node, "query")
            # "...".strip() / dedent("...") não mudam o conteúdo da query
            while isinstance(arg, ast.Call):
                if isinstance(arg.func, ast.Attribute) and arg.func.attr in {"strip", "lstrip", "rstrip"}:
                    arg = arg.func.value
                elif _nome_simples(arg.func) == "dedent" and arg.args:
                    arg = arg.args[0]
                else:
                    break
            if arg is None or isinstance(arg, ast.Constant):
                return
            if isinstance(arg, ast.Call) and _nome_simples(arg.func) != "format":
                return
            inseguras = self._partes_inseguras(arg)
            if not inseguras or not _SQL_RE.search(self._texto_constante(arg)):
                return
            tainted = any(self._tainted(p) for p in inseguras)
            nomes = {p.id.lower() for p in inseguras if isinstance(p, ast.Name)}
            so_identificadores = len(nomes) == len(inseguras) and nomes <= _IDENT_SQL_OK
            if tainted:
                grav, conf, extra = CRITICA, "alta", " Há fluxo de entrada do usuário até a query."
            elif so_identificadores:
                grav, conf, extra = MEDIA, "media", " Os trechos dinâmicos parecem identificadores (tabela/coluna): valide-os contra uma allowlist."
            else:
                grav, conf, extra = ALTA, "alta", ""
            self._add(node, "PY-SQLI", "SQL Injection", grav,
                      "Query SQL montada por interpolação/concatenação de strings." + extra,
                      conf=conf, cwe="CWE-89", correcao=_CORRECAO["sqli"])

    def _r_cmd(self, node, q):
        eh_os = q in {"os.system", "os.popen", "asyncio.create_subprocess_shell", "subprocess.getoutput", "subprocess.getstatusoutput"}
        eh_sub = q in {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen"}
        if not (eh_os or eh_sub) or not node.args:
            return
        if eh_sub:
            sh = self._kw(node, "shell")
            if not (isinstance(sh, ast.Constant) and sh.value is True):
                return
        cmd = node.args[0]
        if self._todos_constantes(cmd):
            return
        if "shlex.quote" in self._texto_funcao() or "shlex.join" in self._texto_funcao():
            return
        tainted = self._tainted(cmd)
        dinamico = bool(self._partes_inseguras(cmd))
        if tainted:
            grav, conf, extra = CRITICA, "alta", " Há fluxo de entrada do usuário até o comando."
        elif dinamico:
            grav, conf, extra = ALTA, "alta", ""
        else:
            grav, conf, extra = MEDIA, "media", " Confirme que o valor não é controlado por usuários."
        self._add(node, "PY-CMD-INJECTION", "Command Injection", grav,
                  f"Comando executado em um shell ({q}) com valor não constante.{extra}",
                  conf=conf, cwe="CWE-78", correcao=_CORRECAO["cmd"])

    def _r_eval(self, node, q):
        if q not in {"eval", "exec"} or not node.args or self._todos_constantes(node.args[0]):
            return
        tainted = self._tainted(node.args[0])
        self._add(node, "PY-EVAL", f"Uso de {q}() com dado dinâmico", CRITICA if tainted else ALTA,
                  f"{q}() executa código arbitrário." + (" Há fluxo de entrada do usuário até a chamada." if tainted else " Confirme que o argumento nunca vem de fora."),
                  conf="alta" if tainted else "media", cwe="CWE-95", correcao=_CORRECAO["eval"])

    def _r_deserial(self, node, q, ultimo):
        if q in {"pickle.loads", "cPickle.loads", "_pickle.loads", "dill.loads", "marshal.loads", "jsonpickle.decode"}:
            if node.args and not self._todos_constantes(node.args[0]):
                tainted = self._tainted(node.args[0])
                self._add(node, "PY-DESERIAL", "Desserialização insegura", CRITICA if tainted else MEDIA,
                          f"{q}() executa código embutido nos dados. Só é seguro com dados 100% confiáveis.",
                          conf="alta" if tainted else "media", cwe="CWE-502", correcao=_CORRECAO["deserial"])
        elif q in {"pickle.load", "cPickle.load", "dill.load", "marshal.load"}:
            if node.args and self._tainted(node.args[0]):
                self._add(node, "PY-DESERIAL", "Desserialização insegura", CRITICA,
                          f"{q}() com dado vindo do usuário permite execução remota de código.", cwe="CWE-502", correcao=_CORRECAO["deserial"])
        elif q == "yaml.load":
            loader = self._kw(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
            nome_loader = (_nome_simples(loader) or "") if loader is not None else ""
            if "Safe" in nome_loader or nome_loader == "BaseLoader" or (node.args and isinstance(node.args[0], ast.Constant)):
                return
            if nome_loader in {"Loader", "UnsafeLoader", "FullLoader"}:
                self._add(node, "PY-YAML-LOAD", "yaml.load inseguro", ALTA if nome_loader != "FullLoader" else MEDIA,
                          f"yaml.load com {nome_loader} pode instanciar objetos arbitrários.", cwe="CWE-502", correcao=_CORRECAO["deserial"])
            elif loader is None:
                self._add(node, "PY-YAML-LOAD", "yaml.load sem Loader seguro", MEDIA,
                          "yaml.load sem Loader explícito é inseguro em PyYAML < 6. Use yaml.safe_load.", conf="media", cwe="CWE-502", correcao=_CORRECAO["deserial"])

    def _r_tls(self, node, q):
        v = self._kw(node, "verify")
        if isinstance(v, ast.Constant) and v.value is False and q.split(".")[0] in {"requests", "httpx", "aiohttp", "urllib3"} | {"session", "client", "s", "self"}:
            self._add(node, "PY-TLS", "Verificação TLS desativada", MEDIA,
                      "verify=False desativa a validação do certificado e permite man-in-the-middle.", cwe="CWE-295", correcao=_CORRECAO["tls"])
        elif q == "ssl._create_unverified_context":
            self._add(node, "PY-TLS", "Verificação TLS desativada", MEDIA,
                      "ssl._create_unverified_context() cria um contexto sem validação de certificado.", cwe="CWE-295", correcao=_CORRECAO["tls"])

    def _r_debug(self, node, q, ultimo):
        d = self._kw(node, "debug")
        if ultimo == "run" and isinstance(d, ast.Constant) and d.value is True and self.usa_flask:
            self._add(node, "PY-FLASK-DEBUG", "Flask em modo debug", ALTA,
                      "debug=True ativa o console interativo do Werkzeug, que permite execução remota de código se o servidor estiver exposto.",
                      cwe="CWE-489", correcao="Use debug=False (ou leia de variável de ambiente) e sirva a app com gunicorn/uvicorn.", cat=CAT_CONFIG)
        if ultimo in {"CORSMiddleware", "add_middleware", "CORS"}:
            origens = self._kw(node, "allow_origins") or self._kw(node, "origins")
            cred = self._kw(node, "allow_credentials") or self._kw(node, "supports_credentials")
            curinga = False
            if isinstance(origens, (ast.List, ast.Tuple)):
                curinga = any(isinstance(e, ast.Constant) and e.value == "*" for e in origens.elts)
            elif isinstance(origens, ast.Constant) and origens.value == "*":
                curinga = True
            elif origens is None and ultimo == "CORS":
                curinga = True
            if curinga and isinstance(cred, ast.Constant) and cred.value is True:
                self._add(node, "PY-CORS", "CORS permissivo com credenciais", ALTA,
                          "Origem '*' combinada com credenciais permite que qualquer site faça requisições autenticadas em nome do usuário.",
                          conf="media", cwe="CWE-942", correcao="Liste origens explícitas em allow_origins.", cat=CAT_CONFIG)
        if q in {"jwt.decode", "jwt.encode"}:
            opts = self._kw(node, "options")
            inseguro = False
            if isinstance(opts, ast.Dict):
                for k, v in zip(opts.keys, opts.values):
                    if isinstance(k, ast.Constant) and k.value == "verify_signature" and isinstance(v, ast.Constant) and v.value is False:
                        inseguro = True
            vf = self._kw(node, "verify")
            if isinstance(vf, ast.Constant) and vf.value is False:
                inseguro = True
            algs = self._kw(node, "algorithms") or self._kw(node, "algorithm")
            if algs is not None and any(isinstance(x, ast.Constant) and str(x.value).lower() == "none" for x in ast.walk(algs)):
                inseguro = True
            if inseguro:
                self._add(node, "PY-JWT", "JWT sem verificação de assinatura", ALTA,
                          "O token é aceito sem validar a assinatura (verify_signature=False ou algoritmo 'none'); qualquer pessoa pode forjar tokens.",
                          cwe="CWE-347", correcao="Sempre valide a assinatura e fixe algorithms=['HS256'] (ou o algoritmo usado).")

    def _r_ssti_xss(self, node, q, ultimo):
        if ultimo in {"render_template_string", "from_string"} or q in {"jinja2.Template"}:
            if node.args and not self._todos_constantes(node.args[0]) and (self._partes_inseguras(node.args[0]) or self._tainted(node.args[0])):
                tainted = self._tainted(node.args[0])
                self._add(node, "PY-SSTI", "Server-Side Template Injection", CRITICA if tainted else ALTA,
                          "O template é montado dinamicamente; um atacante pode injetar expressões Jinja e executar código.",
                          conf="alta" if tainted else "media", cwe="CWE-1336",
                          correcao="Mantenha o template constante e passe os dados como variáveis de contexto.")
        if ultimo in {"HTMLResponse", "Markup", "mark_safe", "make_response"}:
            arg = node.args[0] if node.args else self._kw(node, "content")
            if arg is not None and not isinstance(arg, ast.Constant) and self._tainted(arg) and self._partes_inseguras(arg) or \
                    (arg is not None and isinstance(arg, ast.Name) and self._tainted(arg) and self._partes_inseguras(arg)):
                self._add(node, "PY-XSS", "Cross-Site Scripting (XSS) refletido", ALTA,
                          "Dados controlados pelo usuário são inseridos em HTML sem escape.", cwe="CWE-79", correcao=_CORRECAO["xss"])

    def _r_fluxos(self, node, q, ultimo):
        if not node.args and not node.keywords:
            return
        a0 = node.args[0] if node.args else (node.keywords[0].value if node.keywords else None)
        if a0 is None or isinstance(a0, ast.Constant) or not self._tainted(a0):
            return
        funcao = self._texto_funcao()
        if (q == "open" or ultimo in {"send_file", "send_from_directory", "FileResponse"} or q in {"os.remove", "os.unlink", "shutil.rmtree", "os.rmdir"}) \
                and not _VALIDACAO_PATH.search(funcao):
            self._add(node, "PY-PATH-TRAVERSAL", "Path Traversal", ALTA,
                      "Caminho de arquivo controlado pelo usuário sem normalização/validação aparente (../ permite sair do diretório permitido).",
                      conf="media", cwe="CWE-22", correcao="Use secure_filename/Path.resolve() e confirme com is_relative_to(base) antes de abrir.")
        elif (q.split(".")[0] in {"requests", "httpx"} and ultimo in {"get", "post", "put", "delete", "head", "patch", "request"}) \
                or ultimo in {"urlopen", "clone_from"} or q == "git.Repo.clone_from":
            if not _VALIDACAO_URL.search(funcao):
                self._add(node, "PY-SSRF", "Server-Side Request Forgery (SSRF)", MEDIA,
                          "A URL usada na requisição vem do usuário sem validação aparente; o servidor pode ser levado a acessar a rede interna/metadata.",
                          conf="media", cwe="CWE-918",
                          correcao="Valide esquema/host contra uma allowlist e bloqueie IPs privados/loopback/link-local após resolver o DNS.")
        elif ultimo in {"redirect", "RedirectResponse"} and not _VALIDACAO_REDIRECT.search(funcao):
            self._add(node, "PY-OPEN-REDIRECT", "Open Redirect", MEDIA,
                      "Redirecionamento para URL controlada pelo usuário sem validação de host.", conf="media", cwe="CWE-601",
                      correcao="Aceite apenas caminhos relativos ou hosts de uma allowlist.")

    def _r_cripto(self, node, q):
        if q in {"hashlib.md5", "hashlib.sha1"}:
            uf = self._kw(node, "usedforsecurity")
            if isinstance(uf, ast.Constant) and uf.value is False:
                return
            try:
                texto = ast.unparse(node)
            except Exception:
                return
            if _NOME_SENSIVEL_RE.search(texto):
                self._add(node, "PY-WEAK-HASH", "Hash fraco para senha/segredo", MEDIA,
                          f"{q.split('.')[-1].upper()} é inadequado para proteger senhas. Use bcrypt/argon2/scrypt (ou PBKDF2 com muitas iterações).",
                          cwe="CWE-328")
        if q.endswith(".new") and any(isinstance(a, ast.Attribute) and a.attr == "MODE_ECB" for a in node.args) or q.endswith("modes.ECB"):
            self._add(node, "PY-ECB", "Criptografia em modo ECB", MEDIA,
                      "O modo ECB revela padrões do texto claro. Use AES-GCM ou ChaCha20-Poly1305.", cwe="CWE-327")


def escanear(arq: ArquivoFonte) -> list[Achado]:
    if arq.ext != ".py" or arq.gerado_automaticamente():
        return []
    try:
        tree = ast.parse(arq.texto(), filename=arq.rel)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    a = _Analisador(arq, tree)
    try:
        a.visit(tree)
    except RecursionError:
        pass
    return a.achados
