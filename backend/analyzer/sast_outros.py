"""Regras de alta precisão para PHP, Java, Go, Ruby, C#, C e shell.

Sem AST aqui, então TODA regra exige *fonte e sink na mesma linha* (por exemplo
`$_GET` dentro de `system(...)`), o que mantém os falsos positivos baixos.
Para cobertura mais profunda nessas linguagens, o Semgrep (se instalado) complementa.
"""
from __future__ import annotations

import re

from .common import ALTA, BAIXA, CAT_CONFIG, CAT_VULN, CRITICA, MEDIA, Achado, ArquivoFonte, trecho
from .sast_js import limpar_comentarios

_PHP_IN = r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER\[['\"]HTTP_)"
_RB_IN = r"(?:params|request\.(?:params|query_parameters|body))"

# (regra, tipo, gravidade, regex, extensões, mensagem, cwe, correcao, regex_que_anula)
REGRAS = [
    ("PHP-RCE-EVAL", "Execução de código (eval)", CRITICA, re.compile(rf"\b(?:eval|assert|create_function)\s*\(\s*[^;]*{_PHP_IN}"), {".php"},
     "Entrada do usuário é passada para eval/assert.", "CWE-95", "Remova o eval e valide a entrada contra uma allowlist.", None),
    ("PHP-CMD-INJECTION", "Command Injection", CRITICA, re.compile(rf"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\([^;]*{_PHP_IN}"), {".php"},
     "Entrada do usuário chega a uma função de execução de comandos.", "CWE-78", "Use escapeshellarg() e evite montar comandos com entrada do usuário.", re.compile(r"escapeshellarg|escapeshellcmd")),
    ("PHP-FILE-INCLUDE", "Inclusão de arquivo (LFI/RFI)", CRITICA, re.compile(rf"\b(?:include|require)(?:_once)?\s*\(?\s*[^;]*{_PHP_IN}"), {".php"},
     "include/require recebe entrada do usuário.", "CWE-98", "Use um mapa fixo de páginas permitidas.", re.compile(r"basename|in_array|whitelist")),
    ("PHP-UNSERIALIZE", "Desserialização insegura", ALTA, re.compile(rf"\bunserialize\s*\(\s*[^;]*{_PHP_IN}"), {".php"},
     "unserialize() com entrada do usuário permite injeção de objetos.", "CWE-502", "Use json_decode.", None),
    ("PHP-SQLI", "SQL Injection", ALTA, re.compile(rf"(?:mysqli?_query|->query|->exec|pg_query)\s*\([^;]*(?:\.\s*{_PHP_IN}|\"[^\"]*{_PHP_IN}[^\"]*\")"), {".php"},
     "Entrada do usuário concatenada em query SQL.", "CWE-89", "Use prepared statements (PDO::prepare / mysqli_prepare).", re.compile(r"intval|\(int\)|prepare|real_escape_string")),
    ("PHP-XSS", "Cross-Site Scripting (XSS)", ALTA, re.compile(rf"\b(?:echo|print)\s+[^;]*{_PHP_IN}"), {".php"},
     "Entrada do usuário é impressa sem escape.", "CWE-79", "Use htmlspecialchars($v, ENT_QUOTES, 'UTF-8').", re.compile(r"htmlspecialchars|htmlentities|intval|\(int\)|esc_|strip_tags")),
    ("JAVA-SQLI", "SQL Injection", ALTA, re.compile(r"(?i)\.(?:executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery)\s*\(\s*\"[^\"]*(?:select|insert|update|delete)[^\"]*\"\s*\+\s*\w"), {".java", ".kt"},
     "Query SQL concatenada com variável.", "CWE-89", "Use PreparedStatement com parâmetros (?) ou parâmetros nomeados no JPA.", None),
    ("JAVA-CMD-INJECTION", "Command Injection", ALTA, re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\([^;]*(?:getParameter|getHeader|getQueryString)"), {".java", ".kt"},
     "Parâmetro HTTP chega a Runtime.exec.", "CWE-78", "Use ProcessBuilder com lista de argumentos fixos e valide a entrada.", None),
    ("JAVA-DESERIAL", "Desserialização insegura", ALTA, re.compile(r"new\s+ObjectInputStream\s*\([^;]*(?:getInputStream|request)"), {".java", ".kt"},
     "ObjectInputStream sobre dados da requisição.", "CWE-502", "Use JSON ou configure um filtro de desserialização (ObjectInputFilter).", None),
    ("JAVA-TLS", "Verificação TLS desativada", MEDIA, re.compile(r"ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\s*\(\s*\([^)]*\)\s*->\s*true\s*\)|TrustAllCerts"), {".java", ".kt"},
     "Validação de certificado/hostname desligada.", "CWE-295", "Use o TrustManager padrão.", None),
    ("GO-CMD-INJECTION", "Command Injection", ALTA, re.compile(r"exec\.Command\(\s*\"(?:sh|bash)\"\s*,\s*\"-c\"\s*,\s*(?:fmt\.Sprintf|[^\"\s)][^)]*\+)"), {".go"},
     "Comando shell montado dinamicamente.", "CWE-78", "Chame o binário direto com argumentos separados (exec.Command(\"cmd\", arg)).", None),
    ("GO-SQLI", "SQL Injection", ALTA, re.compile(r"(?i)\.(?:Query|Exec|QueryRow)(?:Context)?\s*\(\s*(?:ctx\s*,\s*)?fmt\.Sprintf\s*\(\s*\"[^\"]*(?:select|insert|update|delete)"), {".go"},
     "Query SQL montada com fmt.Sprintf.", "CWE-89", "Use placeholders ($1/?) e passe os valores como argumentos.", None),
    ("GO-TLS", "Verificação TLS desativada", MEDIA, re.compile(r"InsecureSkipVerify\s*:\s*true"), {".go"},
     "InsecureSkipVerify desativa a validação de certificado.", "CWE-295", "Remova InsecureSkipVerify.", None),
    ("RB-RCE", "Execução de código", CRITICA, re.compile(rf"\b(?:eval|instance_eval|class_eval)\s*\(?\s*{_RB_IN}"), {".rb"},
     "params é passado para eval.", "CWE-95", "Remova o eval.", None),
    ("RB-CMD-INJECTION", "Command Injection", CRITICA, re.compile(r"(?:\bsystem|\bexec|`|%x)\s*\(?\s*[\"`][^\"`]*#\{[^}]*(?:params|request)"), {".rb"},
     "params interpolado em comando de shell.", "CWE-78", "Use system('cmd', arg) com argumentos separados.", None),
    ("RB-SQLI", "SQL Injection", ALTA, re.compile(r"\.(?:where|find_by_sql|order|joins|select)\s*\(\s*\"[^\"]*#\{[^}]*(?:params|request)"), {".rb"},
     "params interpolado em query ActiveRecord.", "CWE-89", "Use where('col = ?', valor) ou hash condicional.", None),
    ("RB-DESERIAL", "Desserialização insegura", ALTA, re.compile(rf"\b(?:Marshal|YAML)\.(?:load|unsafe_load)\s*\(\s*{_RB_IN}"), {".rb"},
     "Desserialização de dados da requisição.", "CWE-502", "Use JSON.parse ou YAML.safe_load.", None),
    ("CS-SQLI", "SQL Injection", ALTA, re.compile(r"(?i)new\s+SqlCommand\s*\(\s*(?:\$\"[^\"]*(?:select|insert|update|delete)[^\"]*\{|\"[^\"]*(?:select|insert|update|delete)[^\"]*\"\s*\+)"), {".cs"},
     "SqlCommand com query interpolada/concatenada.", "CWE-89", "Use SqlParameter / Dapper com parâmetros.", None),
    ("CS-TLS", "Verificação TLS desativada", MEDIA, re.compile(r"ServerCertificateValidationCallback\s*\+?=\s*[^;]*=>\s*true|DangerousAcceptAnyServerCertificateValidator"), {".cs"},
     "Validação de certificado desligada.", "CWE-295", "Remova o callback que aceita qualquer certificado.", None),
    ("C-GETS", "Uso de gets()", ALTA, re.compile(r"(?<![\w.>])gets\s*\("), {".c", ".cpp", ".h"},
     "gets() não limita o tamanho da entrada e causa buffer overflow (removida do C11).", "CWE-242", "Use fgets(buf, sizeof buf, stdin).", None),
    ("SH-CURL-PIPE", "Download executado direto no shell", MEDIA, re.compile(r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"), {".sh", ".bash", ".zsh"},
     "Executar script baixado sem verificação permite execução remota se a origem for comprometida.", "CWE-494", "Baixe, verifique checksum/assinatura e só então execute.", None),
]


_SQL_TXT = r"(?:select\b[^\"']*\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b"
# (atribuição da query montada, uso da variável num sink)
_SQL_VARIAVEL = {
    ".php": ("PHP-SQLI",
             re.compile(rf"""(?i)(\$\w+)\s*\.?=\s*(?:"\s*{_SQL_TXT}[^"]*(?:\$\w|"\s*\.\s*\$)|'\s*{_SQL_TXT}[^']*'\s*\.\s*\$)"""),
             r"(?:mysqli?_query|pg_query|->query|->exec|->prepare)\s*\([^;)]*{var}\b"),
    ".java": ("JAVA-SQLI",
              re.compile(rf"""(?i)\b(\w+)\s*\+?=\s*"\s*{_SQL_TXT}[^;]*"\s*\+\s*[a-z_]"""),
              r"\.(?:executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery)\s*\(\s*{var}\b"),
}


def _sql_em_variavel(arq: ArquivoFonte, texto: str) -> list[Achado]:
    if arq.ext not in _SQL_VARIAVEL:
        return []
    regra, atribuicao, uso = _SQL_VARIAVEL[arq.ext]
    originais = arq.linhas()
    achados: dict[int, Achado] = {}
    for m in atribuicao.finditer(texto):
        fim = texto.find(";", m.start())
        if re.search(r"intval|\(int\)|real_escape_string", texto[m.start(): fim]):
            continue
        u = re.compile(uso.replace("{var}", re.escape(m.group(1)))).search(texto, m.end(), m.end() + 1500)
        if u:
            i = texto.count("\n", 0, u.start())
            achados[i] = Achado(tipo="SQL Injection", gravidade=ALTA, arquivo=arq.rel, linha=i + 1,
                                mensagem="Query SQL montada por concatenação/interpolação e executada a partir de uma variável.",
                                categoria=CAT_VULN, regra=regra, confianca="media", cwe="CWE-89",
                                evidencia=trecho(originais[i]) if i < len(originais) else None,
                                correcao="Use prepared statements com parâmetros.")
    return list(achados.values())


def escanear(arq: ArquivoFonte) -> list[Achado]:
    regras = [r for r in REGRAS if arq.ext in r[4]]
    if not regras or arq.minificado or arq.gerado_automaticamente():
        return []
    texto = arq.texto()
    if arq.ext in {".php", ".java", ".kt", ".go", ".cs", ".c", ".cpp", ".h"}:
        texto = limpar_comentarios(texto)
    elif arq.ext == ".php":
        pass
    linhas = texto.split("\n")
    originais = arq.linhas()
    achados: list[Achado] = []
    for i, linha in enumerate(linhas):
        if len(linha) > 3000 or (arq.ext in {".rb", ".sh", ".bash", ".zsh"} and linha.lstrip().startswith("#")):
            continue
        for regra, tipo, grav, rx, _exts, msg, cwe, corr, anula in regras:
            if rx.search(linha) and not (anula and anula.search(linha)):
                achados.append(Achado(tipo=tipo, gravidade=grav, arquivo=arq.rel, linha=i + 1, mensagem=msg,
                                      categoria=CAT_CONFIG if regra.endswith("TLS") else CAT_VULN, regra=regra, confianca="alta",
                                      cwe=cwe, evidencia=trecho(originais[i]) if i < len(originais) else None, correcao=corr))
    return achados + _sql_em_variavel(arq, texto)
