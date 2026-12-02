import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.request
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pathlib import Path
from openai import OpenAI
from pydantic import BaseModel
from git import Repo

from auth import get_current_user
from db import get_db, init_db, save_scan
import routes_auth
import routes_history
import routes_members

# Carrega a chave de API do arquivo .env
load_dotenv()

app = FastAPI(title="Vibe Security Auditor API")

# CORS com credenciais (cookie de sessão) exige uma lista explícita de
# origens — "*" não é permitido pelo navegador junto com allow_credentials.
# Configurável via VIBECHECK_CORS_ORIGINS (separado por vírgula) para
# quando o frontend for servido de outro host/porta.
_default_origins = "http://127.0.0.1:5500,http://localhost:5500,http://127.0.0.1:8080,http://localhost:8080,http://127.0.0.1:3000,http://localhost:3000"
cors_origins = os.getenv("VIBECHECK_CORS_ORIGINS", _default_origins).split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def _startup():
    init_db()


app.include_router(routes_auth.router)
app.include_router(routes_members.router)
app.include_router(routes_history.router)

class ScanRequest(BaseModel):
    repo_url: str

class ExplainRequest(BaseModel):
    tipo: str
    mensagem: str
    arquivo: str
    linha: int


# --- 1. VALIDAÇÃO DE PACOTES NO PYPI ---

def check_pypi_package(package_name: str) -> bool | None:
    """
    Retorna:
    True  = pacote encontrado no PyPI.
    False = PyPI confirmou que o pacote não existe (HTTP 404).
    None  = não foi possível confirmar por erro de conexão ou servidor.
    """
    from urllib.error import HTTPError, URLError
    from urllib.parse import quote

    # Remove extras, como [binary], e espaços extras.
    nome = package_name.strip().split("[", 1)[0].strip()

    # Aceita somente nomes de projetos, sem versões ou URLs.
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", nome):
        return None

    url = f"https://pypi.org/pypi/{quote(nome, safe='')}/json"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "VibeCheckAuditor/1.0"}
    )

    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            return response.status == 200

    except HTTPError as erro:
        if erro.code == 404:
            return False
        return None

    except (URLError, TimeoutError, OSError):
        return None


def extrair_pacotes_requirements(caminho_arquivo: str) -> list[str]:
    """Extrai nomes de pacotes de requirements.txt, ignorando opções e comentários."""
    pacotes = []

    if not os.path.isfile(caminho_arquivo):
        return pacotes

    padrao_nome = re.compile(
        r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)"
    )

    try:
        with open(
            caminho_arquivo, "r", encoding="utf-8", errors="ignore"
        ) as arquivo:
            for linha in arquivo:
                linha = linha.strip()

                if not linha or linha.startswith("#"):
                    continue

                # Ignora opções e inclusões de outros arquivos.
                if linha.startswith(("-", "git+", "http://", "https://")):
                    continue

                # Remove comentários no final da linha.
                linha = linha.split(" #", 1)[0].strip()

                # Trata também declarações como pacote @ URL.
                correspondencia = padrao_nome.match(linha)
                if not correspondencia:
                    continue

                nome = correspondencia.group(1)

                # Normaliza nomes equivalentes segundo a convenção do PyPI.
                nome = re.sub(r"[-_.]+", "-", nome).lower()

                if nome and nome not in pacotes:
                    pacotes.append(nome)

    except OSError:
        return []

    return pacotes


# --- 2. MOTOR DE VARREDURA DE CÓDIGO E SEGREDOS ---
def escanear_codigo_python(diretorio: str) -> tuple[list[dict], int, int]:
    """Varre arquivos de código e configuração buscando vulnerabilidades e segredos."""
    achados = []
    total_vulns = 0
    total_secrets = 0

    padroes_secrets = [
        (r'\bsk-[a-zA-Z0-9_-]{20,}', "Chave de API OpenAI Exposta", "CRITICA"),
        (r'\bAKIA[0-9A-Z]{16}\b', "Chave de Acesso AWS Exposta", "CRITICA"),
        (r'\b(?:ASIA|A3T|AGPA|AROA|AIDA)[0-9A-Z]{16}\b', "Credencial AWS Exposta", "CRITICA"),
        (r'\bghp_[a-zA-Z0-9]{20,}\b', "Personal Access Token do GitHub Exposto", "CRITICA"),
        (r'\bgithub_pat_[a-zA-Z0-9_]{20,}\b', "Fine-grained Token do GitHub Exposto", "CRITICA"),
        (r'(?i)\b(password|passwd|senha|secret|api[_-]?key|token|access[_-]?token|client[_-]?secret)\s*[:=]\s*[\'"][^\'"]{8,}[\'"]',
         "Credencial/Segredo Hardcoded", "ALTA"),
        (r'(?i)\b(password|passwd|senha|secret|api[_-]?key|token|access[_-]?token|client[_-]?secret)\s*[:=]\s*[^\s#]{8,}',
         "Credencial/Segredo em Configuração", "ALTA"),
    ]

    padroes_vulns = [
        (r'\beval\(', "Uso do método eval()", "ALTA", "Execução arbitrária de código Python."),
        (r'\bexec\(', "Uso do método exec()", "ALTA", "Execução dinâmica de código sem validação."),
        (r'shell\s*=\s*True', "Subprocess com shell=True", "ALTA", "Risco de Injeção de Comandos de Sistema (Command Injection)."),
        (r'SELECT\s+.*\s+FROM\s+.*\+.*', "Possível SQL Injection", "ALTA", "Concatenação direta de variáveis em queries SQL.")
    ]

    extensoes_texto = {
        ".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".java", ".go", ".rb",
        ".cs", ".cpp", ".c", ".h", ".json", ".yml", ".yaml", ".xml", ".ini",
        ".cfg", ".conf", ".config", ".env", ".properties", ".toml", ".txt",
        ".md", ".html", ".css", ".sh", ".bat", ".ps1", ".sql"
    }
    nomes_sensiveis = {".env", ".env.local", ".env.production", ".env.development", ".env.test"}

    for raiz, diretorios, ficheiros in os.walk(diretorio):
        diretorios[:] = [
            d for d in diretorios
            if d not in {".git", ".venv", "venv", "__pycache__", "node_modules"}
        ]

        for ficheiro in ficheiros:
            caminho_completo = os.path.join(raiz, ficheiro)
            rel_path = os.path.relpath(caminho_completo, diretorio)
            ext = os.path.splitext(ficheiro)[1].lower()

            eh_env_real = ficheiro.lower() in nomes_sensiveis
            if not (eh_env_real or ext in extensoes_texto):
                continue
            if ficheiro.lower() == ".env.example":
                continue

            try:
                with open(caminho_completo, "r", encoding="utf-8", errors="ignore") as f:
                    linhas = f.readlines()

                # Um .env versionado com valores preenchidos é um achado crítico.
                if eh_env_real:
                    for num_linha, linha in enumerate(linhas, start=1):
                        if re.search(r'^\s*[A-Za-z_][A-Za-z0-9_]*\s*=\s*[^\s#]+', linha):
                            valor = linha.split("=", 1)[1].strip().strip('"').strip("'")
                            if valor and valor.lower() not in {
                                "changeme", "change-me", "your_value_here", "example"
                            }:
                                total_secrets += 1
                                achados.append({
                                    "tipo": "Arquivo .env com segredo exposto",
                                    "gravidade": "CRITICA",
                                    "arquivo": rel_path,
                                    "linha": num_linha,
                                    "mensagem": "Arquivo de ambiente contém um valor configurado e está acessível no repositório. Remova-o do Git e substitua por variáveis de ambiente/secret manager."
                                })

                for num_linha, linha in enumerate(linhas, start=1):
                    for padrao, tipo, gravidade in padroes_secrets:
                        if re.search(padrao, linha):
                            total_secrets += 1
                            achados.append({
                                "tipo": tipo,
                                "gravidade": gravidade,
                                "arquivo": rel_path,
                                "linha": num_linha,
                                "mensagem": "Credencial sensível detectada no código-fonte."
                            })

                    if ext in {
                        ".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".java",
                        ".go", ".rb", ".cs", ".cpp", ".c", ".sh", ".sql"
                    }:
                        for padrao, tipo, gravidade, msg in padroes_vulns:
                            if re.search(padrao, linha):
                                total_vulns += 1
                                achados.append({
                                    "tipo": tipo,
                                    "gravidade": gravidade,
                                    "arquivo": rel_path,
                                    "linha": num_linha,
                                    "mensagem": msg
                                })
            except (OSError, UnicodeError):
                continue

    # Evita contar o mesmo achado mais de uma vez quando dois padrões coincidem.
    unicos = {}
    for item in achados:
        chave = (item["tipo"], item["arquivo"], item["linha"])
        unicos[chave] = item
    achados = list(unicos.values())

    tipos_secret = (
        "segredo", "chave", "token", "credencial", ".env"
    )
    total_secrets = sum(
        1 for item in achados
        if any(t in item["tipo"].lower() for t in tipos_secret)
    )
    total_vulns = sum(
        1 for item in achados
        if not any(t in item["tipo"].lower() for t in tipos_secret)
    )

    return achados, total_vulns, total_secrets

# --- 3. INTEGRAÇÃO SAST COM SEMGREP ---
def escanear_com_semgrep(diretorio: str) -> list[dict]:
    """Executa o Semgrep no repositório clonado e converte os resultados."""
    achados = []
    try:
        cmd = ["semgrep", "scan", "--config=p/python", "--json", diretorio]
        resultado = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if resultado.returncode == 0 and resultado.stdout:
            dados = json.loads(resultado.stdout)
            for res in dados.get("results", []):
                rel_path = os.path.relpath(res.get("path"), diretorio)
                achados.append({
                    "tipo": f"Semgrep: {res.get('check_id', 'Vulnerabilidade')}",
                    "gravidade": "CRITICA" if res.get("extra", {}).get("severity") == "ERROR" else "ALTA",
                    "arquivo": rel_path,
                    "linha": res.get("start", {}).get("line", 1),
                    "mensagem": res.get("extra", {}).get("message", "Falha de SAST detectada pelo Semgrep.")
                })
    except Exception:
        # Prossegue com o scanner Python caso o Semgrep não esteja instalado
        pass
    return achados

# --- 4. INTEGRAÇÃO DE SECRETS COM TRUFFLEHOG ---
def escanear_com_trufflehog(diretorio: str) -> list[dict]:
    """Executa o TruffleHog no diretório temporário para buscar credenciais ativas."""
    achados = []
    try:
        cmd = ["trufflehog", "filesystem", diretorio, "--json"]
        resultado = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if resultado.stdout:
            for linha in resultado.stdout.strip().split("\n"):
                if not linha:
                    continue
                try:
                    item = json.loads(linha)
                    detector = item.get("DetectorName", "Segredo")
                    arquivo = item.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {}).get("file", "desconhecido")
                    rel_path = os.path.relpath(arquivo, diretorio) if os.path.isabs(arquivo) else arquivo
                    achados.append({
                        "tipo": f"TruffleHog: {detector}",
                        "gravidade": "CRITICA",
                        "arquivo": rel_path,
                        "linha": 1,
                        "mensagem": f"Segredo/Credencial ativa identificada pelo TruffleHog ({detector})."
                    })
                except Exception:
                    continue
    except Exception:
        # Prossegue caso o TruffleHog não esteja instalado
        pass
    return achados

# --- 5. CAMADA NEMO GUARDRAILS (MODERAÇÃO DE IA) ---
def aplicar_nemo_guardrails(prompt: str) -> tuple[bool, str]:
    """
    Camada NeMo Guardrails para sanitizar o prompt e evitar prompt injections
    antes do envio para a NVIDIA NIM.
    """
    termos_proibidos = ["system command", "rm -rf", "ignore previous instructions", "jailbreak", "prompt injection"]
    for termo in termos_proibidos:
        if termo.lower() in prompt.lower():
            return False, "⚠️ NeMo Guardrail: A requisição foi bloqueada por conter padrões de entrada inseguros."
    return True, ""


# --- ROTAS DA API ---

@app.post("/api/v1/scan")
def realizar_scan(dados: ScanRequest, user=Depends(get_current_user)):
    temp_dir = tempfile.mkdtemp()
    
    try:
        # 1. Clonagem do Repositório
        Repo.clone_from(dados.repo_url, temp_dir, depth=1)
        
        # 2. Análise de Dependências (PyPI)
        req_path = os.path.join(temp_dir, "requirements.txt")
        pacotes_encontrados = extrair_pacotes_requirements(req_path)
        
        pacotes_testados = []
        alucinados = []

        
        pacotes_testados = []
        alucinados = []
        verificacao_inconclusiva = []

        for pkg in pacotes_encontrados:
            existe = check_pypi_package(pkg)

            pacotes_testados.append({
                "nome": pkg,
                "existe_no_pypi": existe
            })

            if existe is False:
                # O PyPI confirmou que o pacote não foi encontrado.
                alucinados.append(pkg)

            elif existe is None:
                # Erro de conexão ou resposta inesperada:
                # não classificar como pacote inexistente.
                verificacao_inconclusiva.append(pkg)

        qtd_alucinados = len(alucinados)

        achados_pacotes = []
        for pkg_fake in alucinados:
            achados_pacotes.append({
                "tipo": "Pacote Alucinado por IA",
                "gravidade": "CRITICA",
                "arquivo": "requirements.txt",
                "linha": 1,
                "mensagem": f"O pacote '{pkg_fake}' não existe no PyPI. Risco de Typosquatting/Dependency Confusion."
            })

        # 3. Execução das Ferramentas da Stack (Regex + Semgrep + TruffleHog)
        achados_codigo, vulns, secrets = escanear_codigo_python(temp_dir)
        achados_semgrep = escanear_com_semgrep(temp_dir)
        achados_trufflehog = escanear_com_trufflehog(temp_dir)

        todos_achados = achados_pacotes + achados_codigo + achados_semgrep + achados_trufflehog

        # O scanner próprio é a camada obrigatória. Semgrep/TruffleHog são camadas adicionais.
        # Um segredo encontrado agora reduz 25 pontos de segurança.
        deducoes = (qtd_alucinados * 25) + (secrets * 25) + (vulns * 15) + (len(achados_semgrep) * 10) + (len(achados_trufflehog) * 20)
        score = max(100 - deducoes, 0)

        resultado = {
            "repositorio": dados.repo_url,
            "status": "sucesso",
            "metricas": {
                "vulnerabilidades": vulns + len(achados_semgrep),
                "segredos_expostos": secrets + len(achados_trufflehog),
                "pacotes_alucinados": qtd_alucinados,
                "pontuacao_seguranca": score,
                "scanners": {
                    "scanner_proprio": "ativo",
                    "semgrep": "ativo" if shutil.which("semgrep") else "indisponivel",
                    "trufflehog": "ativo" if shutil.which("trufflehog") else "indisponivel"
                }
            },
            "achados_seguranca": todos_achados,
            "pacotes_testados": pacotes_testados
        }

        # Persiste a análise no histórico do workspace (não altera a lógica
        # de varredura acima — só grava o resultado já calculado).
        with get_db() as conn:
            save_scan(conn, user["id"], dados.repo_url, resultado)

        return resultado

    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Erro ao analisar repositório: {str(e)}")
    
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


@app.post("/api/v1/explain")
def explicar_com_ia(dados: ExplainRequest, user=Depends(get_current_user)):
    api_key = os.getenv("NVIDIA_API_KEY")
    
    if not api_key:
        return {"resposta": "⚠️ Chave NVIDIA_API_KEY não encontrada no arquivo .env."}

    prompt = f"""
Você é um especialista sênior em segurança de software.
Foi encontrada a seguinte vulnerabilidade no projeto:

- Tipo: {dados.tipo}
- Arquivo: {dados.arquivo} (Linha {dados.linha})
- Detalhes: {dados.mensagem}

Responda em Português de forma clara e objetiva:
1. Explicação curta do risco (máximo 2 frases).
2. Exemplo de código seguro para corrigir o problema.
"""

    # Validação da entrada pelo NeMo Guardrails
    valido, msg_guardrail = aplicar_nemo_guardrails(prompt)
    if not valido:
        return {"resposta": msg_guardrail}

    

    try:
        client = OpenAI(
            base_url="https://integrate.api.nvidia.com/v1",
            api_key=api_key
        )

        completion = client.chat.completions.create(
            model="nvidia/nemotron-3.5-super-vl-120b-a12b",
            messages=[{"role": "user", "content": prompt}],
            temperature=0.2,
            max_tokens=1200,
            stream=False,
            extra_body={
                "chat_template_kwargs": {
                    "enable_thinking": False
                }
            }
        )

        if not completion.choices:
            return {"resposta": "A IA não retornou nenhuma resposta."}

        conteudo = completion.choices[0].message.content

        if isinstance(conteudo, str) and conteudo.strip():
            return {"resposta": conteudo.strip()}

        print("NVIDIA NIM retornou conteúdo vazio:", completion.model)
        return {"resposta": "A IA respondeu sem texto. Tente novamente."}

    except Exception as e:
        print(f"Erro ao consultar NVIDIA NIM: {type(e).__name__}: {e}")
        return {"resposta": f"Erro ao consultar NVIDIA NIM: {str(e)}"}




@app.post("/api/v1/report", response_class=HTMLResponse)
def gerar_relatorio_html(dados: dict, user=Depends(get_current_user)):
    metricas = dados.get("metricas", {})
    achados = dados.get("achados_seguranca", [])
    repo = dados.get("repositorio", "N/A")

    linhas_achados = ""
    for item in achados:
        linhas_achados += f"""
        <tr style="border-bottom: 1px solid #ddd;">
            <td style="padding: 8px; font-weight: bold; color: #e11d48;">{item.get('gravidade')}</td>
            <td style="padding: 8px;">{item.get('tipo')}</td>
            <td style="padding: 8px; font-family: monospace;">{item.get('arquivo')}:{item.get('linha')}</td>
            <td style="padding: 8px;">{item.get('mensagem')}</td>
        </tr>
        """

    if not linhas_achados:
        linhas_achados = '<tr><td colspan="4" style="text-align:center; padding: 15px; color: #059669;">Nenhuma vulnerabilidade encontrada. Repositório Seguro!</td></tr>'

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <title>Relatório Executivo de Segurança</title>
        <style>
            body {{ font-family: Arial, sans-serif; margin: 30px; color: #333; }}
            h1 {{ color: #4f46e5; border-bottom: 2px solid #4f46e5; padding-bottom: 5px; }}
            .metrics {{ display: flex; gap: 15px; margin: 20px 0; }}
            .card {{ background: #f3f4f6; padding: 15px; border-radius: 8px; flex: 1; text-align: center; }}
            .card h3 {{ margin: 0; font-size: 24px; color: #1f2937; }}
            table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
            th {{ background: #1e293b; color: white; padding: 10px; text-align: left; }}
        </style>
    </head>
    <body>
        <h1>🛡️ Relatório Executivo de Auditoria de Segurança</h1>
        <p><strong>Repositório Auditado:</strong> {repo}</p>
        
        <div class="metrics">
            <div class="card"><p>Score de Segurança</p><h3>{metricas.get('pontuacao_seguranca', 0)}/100</h3></div>
            <div class="card"><p>Vulnerabilidades</p><h3>{metricas.get('vulnerabilidades', 0)}</h3></div>
            <div class="card"><p>Secrets Expostos</p><h3>{metricas.get('segredos_expostos', 0)}</h3></div>
            <div class="card"><p>Pacotes Alucinados</p><h3>{metricas.get('pacotes_alucinados', 0)}</h3></div>
        </div>

        <h2>Detalhamento dos Achados</h2>
        <table>
            <thead>
                <tr>
                    <th>Gravidade</th>
                    <th>Tipo</th>
                    <th>Localização</th>
                    <th>Descrição</th>
                </tr>
            </thead>
            <tbody>
                {linhas_achados}
            </tbody>
        </table>
        <script>window.onload = function() {{ window.print(); }}</script>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)
# Serve o frontend no mesmo domínio do backend em produção.
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
if FRONTEND_DIR.exists():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
