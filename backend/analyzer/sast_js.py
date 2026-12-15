"""SAST para JavaScript/TypeScript/HTML/Vue.

Sem AST disponível (sem dependências novas), então a precisão vem de:
* remover comentários antes de analisar;
* analisar o *statement* completo (inclusive template literals multilinha);
* só reportar quando há dado dinâmico NÃO escapado chegando ao sink;
* tratar funções de escape/sanitização conhecidas como seguras.
"""
from __future__ import annotations

import re

from .common import ALTA, CAT_CONFIG, CAT_VULN, CRITICA, MEDIA, Achado, ArquivoFonte, EXT_JS, trecho


def limpar_comentarios(t: str) -> str:
    """Troca comentários por espaços preservando posições e quebras de linha."""
    out: list[str] = []
    i, n = 0, len(t)
    pilha: list = []   # "'", '"', "`" (strings) ou int (profundidade de {} dentro de ${})
    while i < n:
        c = t[i]
        nx = t[i + 1] if i + 1 < n else ""
        topo = pilha[-1] if pilha else None
        em_codigo = topo is None or isinstance(topo, int)
        if em_codigo:
            if c == "/" and nx == "/" and (i == 0 or t[i - 1] != ":"):
                j = t.find("\n", i)
                j = n if j == -1 else j
                out.append(" " * (j - i)); i = j; continue
            if c == "/" and nx == "*":
                j = t.find("*/", i + 2)
                j = n if j == -1 else j + 2
                out.append("".join(ch if ch == "\n" else " " for ch in t[i:j])); i = j; continue
            if c in "'\"`":
                pilha.append(c)
            elif isinstance(topo, int):
                if c == "{":
                    pilha[-1] += 1
                elif c == "}":
                    if topo == 0:
                        pilha.pop()
                    else:
                        pilha[-1] -= 1
            out.append(c); i += 1; continue
        if c == "\\":
            out.append(t[i:i + 2]); i += 2; continue
        if topo == "`" and c == "$" and nx == "{":
            pilha.append(0); out.append("${"); i += 2; continue
        if c == topo:
            pilha.pop()
        elif c == "\n" and topo != "`":
            pilha.pop()
        out.append(c); i += 1
    return "".join(out)


def ler_expressao(t: str, i: int, limite: int = 6000) -> str:
    """Lê o texto de uma expressão a partir de i até o fim do statement."""
    pilha: list = []
    prof = 0
    j, n = i, min(len(t), i + limite)
    while j < n:
        c = t[j]
        nx = t[j + 1] if j + 1 < len(t) else ""
        topo = pilha[-1] if pilha else None
        if topo is None or isinstance(topo, int):
            if c in "'\"`":
                pilha.append(c)
            elif c in "([{":
                if isinstance(topo, int):
                    pilha[-1] += 1
                else:
                    prof += 1
            elif c in ")]}":
                if isinstance(topo, int):
                    if topo == 0:
                        pilha.pop()
                    else:
                        pilha[-1] -= 1
                elif prof == 0:
                    break
                else:
                    prof -= 1
            elif not isinstance(topo, int) and prof == 0:
                if c == ";":
                    break
                if c == "\n":
                    k = j + 1
                    while k < len(t) and t[k] in " \t\r\n":
                        k += 1
                    seguinte = t[k] if k < len(t) else ""
                    anterior = t[i:j].rstrip()[-1:] if t[i:j].strip() else ""
                    if seguinte not in "+.?:&|,)" and anterior not in "+-*/?:&|,(=":
                        break
            j += 1
            continue
        if c == "\\":
            j += 2; continue
        if topo == "`" and c == "$" and nx == "{":
            pilha.append(0); j += 2; continue
        if c == topo:
            pilha.pop()
        elif c == "\n" and topo != "`":
            pilha.pop()
        j += 1
    return t[i:j]


def extrair_interpolacoes(expr: str) -> list[str]:
    """Conteúdo de cada ${...} de template literals (recursivo)."""
    res: list[str] = []
    i, n = 0, len(expr)
    while i < n:
        if expr[i] == "`":
            i += 1
            while i < n and expr[i] != "`":
                if expr[i] == "\\":
                    i += 2; continue
                if expr[i] == "$" and i + 1 < n and expr[i + 1] == "{":
                    j, prof, pilha = i + 2, 0, []
                    while j < n:
                        c = expr[j]
                        if pilha:
                            if c == "\\":
                                j += 2; continue
                            if c == pilha[-1]:
                                pilha.pop()
                        elif c in "'\"`":
                            pilha.append(c)
                        elif c == "{":
                            prof += 1
                        elif c == "}":
                            if prof == 0:
                                break
                            prof -= 1
                        j += 1
                    interno = expr[i + 2:j]
                    if "`" in interno:
                        res += extrair_interpolacoes(interno)
                    else:
                        res.append(interno.strip())
                    i = j + 1
                    continue
                i += 1
        else:
            i += 1
    return res


def _dividir_topo(expr: str, sep: str) -> list[str]:
    partes, atual, prof, aspas = [], [], 0, None
    for c in expr:
        if aspas:
            atual.append(c)
            if c == aspas:
                aspas = None
            continue
        if c in "'\"`":
            aspas = c
        elif c in "([{":
            prof += 1
        elif c in ")]}":
            prof -= 1
        if c == sep and prof == 0:
            partes.append("".join(atual)); atual = []
        else:
            atual.append(c)
    partes.append("".join(atual))
    return partes


_RE_ESCAPE = re.compile(
    r"^(?:await\s+)?(?:escapeHtml|escapeHTML|escHtml|escHTML|esc|escape|escapar\w*|sanitize\w*|DOMPurify\.sanitize|encodeURIComponent|encodeURI|"
    r"JSON\.stringify|Number|parseInt|parseFloat|Math\.\w+|format\w*|\w+\.escape\w*|_\.escape)\s*\(", re.I)
_RE_NUMERICO = re.compile(r"^(?:\d+(?:\.\d+)?|[ijkn]|idx|index|i\d|(?:\w+\.)*(?:length|size|count|total|score)|.*\.(?:toFixed|toLocaleString|length)\b.*)$")
_RE_STRING_LIT = re.compile(r"""^(?:'[^'\\]*'|"[^"\\]*"|`[^`$\\]*`)$""")
_RE_HTML_PRONTO = re.compile(r"^[\w.]*(?:Html|HTML|html|Template|template|Icon|icon|Svg|svg|Class|class|Style|style)\w*$")
_RE_FONTE_FORTE = re.compile(
    r"location\.(?:search|hash|href|pathname)|document\.(?:URL|referrer|cookie|location)|window\.name|URLSearchParams|searchParams|"
    r"\breq\.(?:query|body|params|headers|cookies)|\brequest\.(?:query|body|params)|\bevent\.data\b|\be\.data\b")


def interpolacao_segura(e: str) -> bool:
    e = e.strip()
    if _RE_FONTE_FORTE.search(e):
        return False
    if not e or _RE_STRING_LIT.match(e) or _RE_ESCAPE.match(e) or _RE_NUMERICO.match(e) or _RE_HTML_PRONTO.match(e):
        return True
    if e.startswith("(") and e.endswith(")") and "(" not in e[1:-1]:
        return interpolacao_segura(e[1:-1])
    topo_q = _dividir_topo(e, "?")
    if len(topo_q) == 2 and ":" in topo_q[1]:
        ramos = _dividir_topo(topo_q[1], ":")
        if len(ramos) == 2:
            return interpolacao_segura(ramos[0]) and interpolacao_segura(ramos[1])
    if "||" in e and "(" not in e:
        return all(interpolacao_segura(p) for p in e.split("||"))
    return False


def partes_inseguras(rhs: str) -> list[str]:
    rhs = rhs.strip()
    if rhs.startswith("`") or "${" in rhs:
        ins = [x for x in extrair_interpolacoes(rhs) if not interpolacao_segura(x)]
        if rhs.startswith("`"):
            return ins
    if rhs.startswith("`"):
        return []
    partes = [p.strip() for p in _dividir_topo(rhs, "+")]
    if len(partes) == 1:
        p = partes[0]
        if _RE_STRING_LIT.match(p) or interpolacao_segura(p):
            return []
        return [p]
    ins: list[str] = []
    for p in partes:
        if p.startswith("`"):
            ins += partes_inseguras(p)
        elif not interpolacao_segura(p):
            ins.append(p)
    return ins


_SANITIZADOR_NO_ARQUIVO = re.compile(r"escapeHtml|escapeHTML|escHtml|sanitize|DOMPurify|\bescape\s*\(|textContent|encodeHTML|he\.encode|xss\(")

_SQL_KW = re.compile(r"(?is)\b(?:select\b.*\bfrom|insert\s+into|update\b.*\bset\b|delete\s+from|where\b)")

_RE_SINK_DOM = re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)|\.insertAdjacentHTML\s*\(\s*[^,]+,|\bdocument\.write(?:ln)?\s*\(|\$\([^)]*\)\.(?:html|append|prepend|after|before)\s*\(")
_RE_REACT = re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*")
_RE_VUE = re.compile(r"""v-html\s*=\s*["']([^"']+)["']""")
_RE_EVAL = re.compile(r"(?<![\w.$])eval\s*\(|(?<![\w.$])new\s+Function\s*\(")
_RE_EXEC = re.compile(r"(?<![\w$])(?:child_process\.)?(?:exec|execSync)\s*\(")
_RE_SQL = re.compile(r"\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|queryRawUnsafe|executeRawUnsafe|prepare|all|get|run|each|exec)\s*\(")
# métodos de nome genérico (sqlite): só contam se o texto começar como SQL de verdade
_RE_SINK_GENERICO = re.compile(r"^\.(?:all|get|run|each|exec)\b")
_RE_SQL_INICIO = re.compile(r"""(?is)^['"`]\s*(?:select\b.*\bfrom|insert\s+into|update\b.*\bset\b|delete\s+from)\b""")
_RE_NOSQL = re.compile(r"\.(?:find|findOne|findOneAndUpdate|updateOne|deleteOne|deleteMany|findById)\s*\(\s*(?:req\.(?:body|query)\b|\{[^}\n]*:\s*req\.(?:body|query)\b)")
_RE_FS = re.compile(r"\b(?:fs\.\w+|sendFile|readFile\w*|createReadStream|res\.download)\s*\(")
_RE_REQ_IN = re.compile(r"\breq\.(?:params|query|body)\b")
_RE_SSRF = re.compile(r"\b(?:axios(?:\.\w+)?|fetch|got|request|http\.get|https\.get|needle)\s*\(\s*req\.(?:query|body|params)")
_RE_REDIRECT = re.compile(r"\bres\.redirect\s*\(\s*(?:\d+\s*,\s*)?req\.(?:query|body|params)")
_RE_JWT_LIT = re.compile(r"""\bjwt\.sign\s*\([^;]*?,\s*(['"])[^'"]{3,}\1""")
_RE_JWT_NONE = re.compile(r"""algorithms?\s*:\s*\[?\s*['"]none['"]""", re.I)
_RE_CORS = re.compile(r"\bcors\s*\(\s*\{")
_RE_SESSION = re.compile(r"""\bsession\s*\(\s*\{[^}]*?\bsecret\s*:\s*(['"])([^'"]+)\1""", re.S)
_RE_TLS = re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0")
_RE_RANDOM = re.compile(r"(?i)\b(\w*(?:token|secret|password|otp|nonce|apikey|sessionid|resetcode)\w*)\s*[:=]\s*[^;\n]*Math\.random\s*\(")


def _linha(t: str, pos: int) -> int:
    return t.count("\n", 0, pos) + 1


def _valores_da_variavel(t: str, nome: str, ate: int) -> list[str]:
    """Última atribuição de `nome` antes do uso, mais os `+=` posteriores a ela."""
    rx = re.compile(rf"(?<![\w$.]){re.escape(nome)}\s*(\+?=)(?![=>])")
    valores: list[str] = []
    for m in rx.finditer(t, 0, ate):
        if m.group(1) == "=":
            valores = []
        expr = ler_expressao(t, m.end()).strip()
        if m.group(1) == "+=" and not expr.startswith(("'", '"', "`")):
            expr = '"" + ' + expr
        valores.append(expr)
    return valores


def escanear(arq: ArquivoFonte) -> list[Achado]:
    if arq.ext not in EXT_JS or arq.minificado or arq.gerado_automaticamente():
        return []
    bruto = arq.texto()
    if arq.ext in {".html", ".htm"}:
        bruto = re.sub(r"<!--.*?-->", lambda m: re.sub(r"[^\n]", " ", m.group(0)), bruto, flags=re.S)
    t = limpar_comentarios(bruto)
    linhas = arq.linhas()
    achados: list[Achado] = []
    tem_sanitizador = bool(_SANITIZADOR_NO_ARQUIVO.search(t))
    usa_child_process = "child_process" in t or "execa" in t

    def add(pos, regra, tipo, grav, msg, conf="alta", cwe=None, correcao=None, cat=CAT_VULN):
        n = _linha(t, pos)
        evid = trecho(linhas[n - 1]) if 0 < n <= len(linhas) else None
        achados.append(Achado(tipo=tipo, gravidade=grav, arquivo=arq.rel, linha=n, mensagem=msg, categoria=cat,
                              regra=regra, confianca=conf, cwe=cwe, evidencia=evid, correcao=correcao))

    # variáveis que carregam entrada do navegador (location/URLSearchParams...)
    tainted_vars = set(re.findall(
        r"(?:const|let|var)\s+(\w+)\s*=\s*[^;\n]*(?:location\.(?:search|hash)|URLSearchParams|searchParams\.get|document\.referrer)", t))

    def fonte_forte(expr: str) -> bool:
        return bool(_RE_FONTE_FORTE.search(expr)) or any(re.search(rf"\b{re.escape(v)}\b", expr) for v in tainted_vars)

    # ---- XSS (DOM) ------------------------------------------------------
    for m in _RE_SINK_DOM.finditer(t):
        rhs = ler_expressao(t, m.end()) if "(" not in m.group(0)[-1:] else ler_expressao(t, m.end())
        if m.group(0).rstrip().endswith(","):       # insertAdjacentHTML(pos, <expr>)
            rhs = ler_expressao(t, m.end())
        ins = partes_inseguras(rhs)
        if not ins:
            continue
        if any(fonte_forte(x) for x in ins):
            add(m.start(), "JS-DOM-XSS", "Cross-Site Scripting (DOM XSS)", ALTA,
                "Entrada controlada pelo usuário (URL/cookie/referrer) é inserida como HTML sem escape.",
                cwe="CWE-79", correcao="Use textContent/innerText ou escape/sanitize (DOMPurify.sanitize) antes de inserir HTML.")
        elif not tem_sanitizador:
            add(m.start(), "JS-HTML-SEM-ESCAPE", "HTML dinâmico sem escape", MEDIA,
                "Dados dinâmicos são interpolados em HTML (innerHTML/document.write) e o arquivo não usa nenhuma função de escape/sanitização. Se vierem de usuários/API, há risco de XSS.",
                conf="media", cwe="CWE-79", correcao="Use textContent ou uma função escapeHtml() para todo valor interpolado.")
    for m in _RE_REACT.finditer(t):
        expr = ler_expressao(t, m.end())
        if not _RE_STRING_LIT.match(expr.strip()) and "DOMPurify" not in expr and "sanitize" not in expr.lower():
            add(m.start(), "JS-REACT-DANGEROUS-HTML", "dangerouslySetInnerHTML sem sanitização", MEDIA,
                "HTML dinâmico é injetado sem sanitização.", conf="media", cwe="CWE-79", correcao="Passe o valor por DOMPurify.sanitize().")
    for m in _RE_VUE.finditer(t):
        if not _RE_STRING_LIT.match(m.group(1).strip()):
            add(m.start(), "JS-VUE-VHTML", "v-html com dado dinâmico", MEDIA, "v-html renderiza HTML bruto; se o valor vier de usuários há XSS.",
                conf="media", cwe="CWE-79", correcao="Use {{ valor }} (escapado) ou sanitize antes.")

    # ---- eval / Function -----------------------------------------------
    for m in _RE_EVAL.finditer(t):
        arg = ler_expressao(t, m.end()).strip()
        if _RE_STRING_LIT.match(arg) or not arg:
            continue
        add(m.start(), "JS-EVAL", "Uso de eval()/new Function() com dado dinâmico", CRITICA if fonte_forte(arg) else ALTA,
            "Executa código arbitrário a partir de uma string dinâmica.", conf="alta" if fonte_forte(arg) else "media", cwe="CWE-95",
            correcao="Evite eval. Use JSON.parse para dados ou um mapa de funções permitidas.")

    # ---- Command injection ---------------------------------------------
    if usa_child_process:
        for m in _RE_EXEC.finditer(t):
            arg = ler_expressao(t, m.end())
            if partes_inseguras(arg) and not _RE_STRING_LIT.match(arg.strip()):
                req = bool(_RE_REQ_IN.search(arg))
                add(m.start(), "JS-CMD-INJECTION", "Command Injection", CRITICA if req else ALTA,
                    "Comando de shell montado com interpolação/concatenação de valores dinâmicos." + (" Há req.* no comando." if req else ""),
                    cwe="CWE-78", correcao="Use execFile/spawn com lista de argumentos (sem shell) e valide a entrada.")

    # ---- SQL injection ---------------------------------------------------
    for m in _RE_SQL.finditer(t):
        arg = ler_expressao(t, m.end())
        primeiro = _dividir_topo(arg, ",")[0].strip()
        exprs = [primeiro]
        var = re.fullmatch(r"([A-Za-z_$][\w$]*)(?:\.trim\(\))?", primeiro)
        if var:
            exprs = _valores_da_variavel(t, var.group(1), m.start())
        montadas = [e for e in exprs if (e.startswith(("`", "'", '"')) or "+" in e) and partes_inseguras(e)]
        if montadas and any(_SQL_KW.search(e) for e in exprs):
            if not _RE_SINK_GENERICO.match(m.group(0)) or _RE_SQL_INICIO.match(exprs[0]):
                # inclui const { usuario, senha } = req.query;
                da_req = [n.split(":")[-1].split("=")[0].strip()
                          for g in re.findall(r"(?:const|let|var)\s*\{([^}]*)\}\s*=\s*req\.(?:query|body|params)\b", t)
                          for n in g.split(",") if n.strip()]
                req = any(_RE_REQ_IN.search(e) or any(re.search(rf"\$\{{\s*{re.escape(n)}\b|\+\s*{re.escape(n)}\b", e) for n in da_req)
                          for e in montadas)
                add(m.start(), "JS-SQLI", "SQL Injection", CRITICA if req else ALTA,
                    "Query SQL montada por interpolação/concatenação de strings." + (" Há req.* na query." if req else ""),
                    cwe="CWE-89", correcao="Use placeholders: db.query('SELECT ... WHERE id = $1', [id]). Prisma: use $queryRaw com template tag.")

    # ---- NoSQL injection -----------------------------------------------
    if not re.search(r"mongo-sanitize|express-mongo-sanitize|mongoSanitize|\bString\(req\.", t):
        for m in _RE_NOSQL.finditer(t):
            add(m.start(), "JS-NOSQLI", "NoSQL Injection", MEDIA,
                "Objeto vindo de req.body/req.query é usado diretamente no filtro do banco; um atacante pode enviar operadores como {\"$ne\": null}.",
                conf="media", cwe="CWE-943", correcao="Converta para string/valide o tipo (String(req.body.campo)) ou use express-mongo-sanitize.")

    # ---- Path traversal / SSRF / redirect --------------------------------
    for m in _RE_FS.finditer(t):
        arg = ler_expressao(t, m.end())
        if _RE_REQ_IN.search(arg) and not re.search(r"basename|normalize|resolve|startsWith|sanitize", arg):
            add(m.start(), "JS-PATH-TRAVERSAL", "Path Traversal", ALTA,
                "Caminho de arquivo montado com req.params/query/body sem normalização (../ permite sair do diretório).",
                conf="media", cwe="CWE-22", correcao="Use path.basename() e confirme que path.resolve(base, nome).startsWith(base).")
    for m in _RE_SSRF.finditer(t):
        add(m.start(), "JS-SSRF", "Server-Side Request Forgery (SSRF)", MEDIA,
            "A URL da requisição vem direto do cliente; o servidor pode acessar a rede interna.", conf="media", cwe="CWE-918",
            correcao="Valide host/esquema contra uma allowlist e bloqueie IPs privados.")
    for m in _RE_REDIRECT.finditer(t):
        add(m.start(), "JS-OPEN-REDIRECT", "Open Redirect", MEDIA, "Redirecionamento para URL fornecida pelo cliente.", conf="media", cwe="CWE-601",
            correcao="Aceite apenas caminhos relativos ou hosts de uma allowlist.")

    # ---- Autenticação / configuração ------------------------------------
    for m in _RE_JWT_LIT.finditer(t):
        add(m.start(), "JS-JWT-HARDCODED", "Segredo JWT hardcoded", ALTA, "jwt.sign recebe um segredo literal no código; quem lê o repositório consegue forjar tokens.",
            cwe="CWE-798", correcao="Leia o segredo de process.env.JWT_SECRET.")
    for m in _RE_JWT_NONE.finditer(t):
        if "jwt" in t[max(0, m.start() - 200): m.start()].lower():
            add(m.start(), "JS-JWT-NONE", "JWT aceita algoritmo 'none'", ALTA, "Tokens sem assinatura seriam aceitos.", cwe="CWE-347",
                correcao="Fixe algorithms: ['HS256'] (ou o usado).")
    for m in _RE_SESSION.finditer(t):
        if m.group(2) and "process.env" not in m.group(2):
            add(m.start(), "JS-SESSION-SECRET", "Segredo de sessão hardcoded", ALTA, "express-session usa um segredo literal no código.",
                cwe="CWE-798", correcao="Use process.env.SESSION_SECRET.", cat=CAT_VULN)
    for m in _RE_CORS.finditer(t):
        cfg = ler_expressao(t, m.end() - 1)
        if re.search(r"credentials\s*:\s*true", cfg) and re.search(r"""origin\s*:\s*(?:true|['"]\*['"])""", cfg):
            add(m.start(), "JS-CORS", "CORS permissivo com credenciais", ALTA,
                "origin '*'/true com credentials:true permite que qualquer site faça requisições autenticadas.", conf="media", cwe="CWE-942",
                correcao="Liste origens explícitas.", cat=CAT_CONFIG)
    for m in _RE_TLS.finditer(t):
        add(m.start(), "JS-TLS", "Verificação TLS desativada", MEDIA, "A validação de certificados está desligada (man-in-the-middle).",
            cwe="CWE-295", cat=CAT_CONFIG)
    for m in _RE_RANDOM.finditer(t):
        add(m.start(), "JS-WEAK-RANDOM", "Math.random() para segredo/token", MEDIA,
            f"'{m.group(1)}' é gerado com Math.random(), que é previsível.", cwe="CWE-338",
            correcao="Use crypto.randomBytes()/crypto.randomUUID().")
    return achados
