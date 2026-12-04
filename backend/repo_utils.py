"""Utilidades de segurança para clonar repositórios não confiáveis.

O endpoint /scan recebe uma URL de usuário e executa `git clone` no servidor,
o que sem cuidados permite SSRF (rede interna/metadata da nuvem), leitura de
arquivos locais (file://), execução via helpers do git (ext::) e abuso de recursos.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
from collections import defaultdict, deque
from urllib.parse import urlparse

log = logging.getLogger("vibecheck.repo")

HOSTS_PADRAO = "github.com,gitlab.com,bitbucket.org,codeberg.org"
CLONE_TIMEOUT = int(os.getenv("VIBECHECK_CLONE_TIMEOUT", "120"))


class RepoInvalido(ValueError):
    """URL rejeitada na validação (mensagem segura para mostrar ao usuário)."""


class RepoErro(RuntimeError):
    """Falha ao clonar (mensagem segura para mostrar ao usuário)."""


class LimiteExcedido(RuntimeError):
    def __init__(self, mensagem: str):
        super().__init__(mensagem)
        self.mensagem = mensagem


def _hosts_permitidos() -> set[str] | None:
    bruto = os.getenv("VIBECHECK_ALLOWED_GIT_HOSTS", HOSTS_PADRAO).strip()
    if bruto == "*":
        return None
    return {h.strip().lower() for h in bruto.split(",") if h.strip()}


def validar_repo_url(url: str, resolver=socket.getaddrinfo) -> str:
    """Valida e normaliza a URL. Retorna a URL https segura ou levanta RepoInvalido."""
    url = (url or "").strip()
    if not url or len(url) > 300 or re.search(r"[\s\\\x00-\x1f]", url):
        raise RepoInvalido("URL do repositório inválida.")
    p = urlparse(url)
    if p.scheme != "https":
        raise RepoInvalido("Use uma URL https:// de repositório público (ex.: https://github.com/usuario/projeto).")
    if p.username or p.password or p.query or p.fragment:
        raise RepoInvalido("A URL não pode conter credenciais, parâmetros ou fragmentos.")
    host = (p.hostname or "").lower().rstrip(".")
    if not host:
        raise RepoInvalido("URL do repositório inválida.")
    try:
        porta = p.port
    except ValueError:
        raise RepoInvalido("URL do repositório inválida.")
    if porta not in (None, 443):
        raise RepoInvalido("Porta não permitida.")
    permitidos = _hosts_permitidos()
    if permitidos is not None and host not in permitidos:
        raise RepoInvalido(f"Host não permitido. Hosts aceitos: {', '.join(sorted(permitidos))}.")

    segmentos = [s for s in p.path.strip("/").split("/") if s]
    if not (2 <= len(segmentos) <= 5) or any(
            not re.fullmatch(r"[A-Za-z0-9_.-]+", s) or s in {".", ".."} or s.startswith("-") for s in segmentos):
        raise RepoInvalido("Caminho do repositório inválido. Use o formato https://host/dono/repositorio.")

    # Bloqueia destinos internos (inclusive quando o DNS aponta para IP privado).
    try:
        infos = resolver(host, 443, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        raise RepoInvalido("Não foi possível resolver o host do repositório.")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global:
            raise RepoInvalido("O host aponta para um endereço de rede interno e não é permitido.")
    return f"https://{host}/{'/'.join(segmentos)}"


def clonar_repositorio(url: str, destino: str, timeout: int | None = None, protocolos: str = "https") -> None:
    """`git clone --depth 1` em ambiente isolado.

    - sem prompts de credencial, sem config global/sistema, sem hooks;
    - symlinks desativados no checkout; submódulos e LFS desativados;
    - só o protocolo informado (https) é aceito, mesmo após redirecionamentos;
    - timeout rígido.
    """
    home = tempfile.mkdtemp(prefix="vc_home_")
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": home,
        "LANG": "C.UTF-8",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": protocolos,
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_COUNT": "3",
        "GIT_CONFIG_KEY_0": "core.symlinks", "GIT_CONFIG_VALUE_0": "false",
        "GIT_CONFIG_KEY_1": "core.hooksPath", "GIT_CONFIG_VALUE_1": os.devnull,
        "GIT_CONFIG_KEY_2": "credential.helper", "GIT_CONFIG_VALUE_2": "",
    }
    cmd = ["git", "clone", "--depth", "1", "--single-branch", "--no-tags", "--no-recurse-submodules", "--quiet", "--", url, destino]
    try:
        r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout or CLONE_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        raise RepoErro("Tempo esgotado ao clonar o repositório (ele pode ser muito grande).")
    except OSError:
        raise RepoErro("O git não está disponível no servidor.")
    finally:
        import shutil
        shutil.rmtree(home, ignore_errors=True)
    if r.returncode != 0:
        log.warning("git clone falhou (%s): %s", url, (r.stderr or "")[-500:])
        raise RepoErro("Não foi possível clonar o repositório. Verifique se a URL está correta e se o repositório é público.")


class LimitadorScans:
    """Limita scans simultâneos (proteção de CPU/disco) e a frequência por usuário."""

    def __init__(self, max_simultaneos: int = 2, max_por_janela: int = 10, janela_s: int = 600, intervalo_min_s: float = 3.0):
        self._sem = threading.BoundedSemaphore(max_simultaneos)
        self._lock = threading.Lock()
        self._hist: dict[int, deque] = defaultdict(deque)
        self.max_por_janela, self.janela_s, self.intervalo_min_s = max_por_janela, janela_s, intervalo_min_s

    def entrar(self, user_id: int) -> None:
        agora = time.monotonic()
        with self._lock:
            h = self._hist[user_id]
            while h and agora - h[0] > self.janela_s:
                h.popleft()
            if h and agora - h[-1] < self.intervalo_min_s:
                raise LimiteExcedido("Aguarde alguns segundos antes de iniciar outra análise.")
            if len(h) >= self.max_por_janela:
                raise LimiteExcedido("Limite de análises atingido. Tente novamente em alguns minutos.")
            if not self._sem.acquire(blocking=False):
                raise LimiteExcedido("O servidor está ocupado com outras análises. Tente novamente em instantes.")
            h.append(agora)

    def sair(self) -> None:
        self._sem.release()
