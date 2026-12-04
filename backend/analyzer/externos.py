"""Integração opcional com Semgrep (SAST) e TruffleHog (segredos verificados)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess

from .common import ALTA, BAIXA, CAT_SEGREDO, CAT_VULN, CRITICA, MEDIA, Achado

SEMGREP_TIMEOUT = int(os.getenv("VIBECHECK_SEMGREP_TIMEOUT", "180"))
TRUFFLEHOG_TIMEOUT = int(os.getenv("VIBECHECK_TRUFFLEHOG_TIMEOUT", "120"))
SEMGREP_CONFIG = os.getenv("VIBECHECK_SEMGREP_CONFIG", "p/default")
_EXCLUIR = ["node_modules", ".git", "venv", ".venv", "dist", "build", "vendor", "__pycache__", "*.min.js", "tests", "test", "__tests__", "fixtures"]
_SEV = {"ERROR": ALTA, "WARNING": MEDIA, "INFO": None}


def _rel(caminho: str, base: str) -> str:
    try:
        return os.path.relpath(caminho, base).replace(os.sep, "/")
    except ValueError:
        return caminho


def escanear_semgrep(diretorio: str) -> tuple[list[Achado], str]:
    """Retorna (achados, status). Mantém só regras de severidade/confiança relevantes
    (INFO e confiança LOW são descartadas para evitar ruído)."""
    exe = shutil.which("semgrep")
    if not exe:
        return [], "indisponivel"
    cmd = [exe, "scan", "--config", SEMGREP_CONFIG, "--json", "--quiet", "--metrics=off", "--disable-version-check",
           "--timeout", "10", "--max-target-bytes", "1000000"]
    for e in _EXCLUIR:
        cmd += ["--exclude", e]
    cmd.append(diretorio)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=SEMGREP_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return [], "timeout"
    except OSError:
        return [], "erro"
    if r.returncode not in (0, 1) or not r.stdout:
        return [], "erro"
    try:
        dados = json.loads(r.stdout)
    except ValueError:
        return [], "erro"
    achados = []
    for res in dados.get("results", []):
        extra = res.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        grav = _SEV.get(str(extra.get("severity", "")).upper())
        if grav is None or str(meta.get("confidence", "")).upper() == "LOW":
            continue
        cwe = meta.get("cwe")
        cwe = cwe[0] if isinstance(cwe, list) and cwe else (cwe if isinstance(cwe, str) else None)
        check = str(res.get("check_id", "regra")).split(".")[-1]
        achados.append(Achado(
            tipo=f"Semgrep: {check}", gravidade=grav, arquivo=_rel(res.get("path", ""), diretorio),
            linha=(res.get("start") or {}).get("line", 1), mensagem=str(extra.get("message", "Achado do Semgrep."))[:400],
            categoria=CAT_SEGREDO if "secret" in check.lower() else CAT_VULN, regra=f"SEMGREP:{check}",
            confianca="alta" if str(meta.get("confidence", "")).upper() == "HIGH" else "media",
            cwe=(cwe.split(":")[0] if cwe else None), fonte="semgrep"))
    return achados, "ativo"


def escanear_trufflehog(diretorio: str) -> tuple[list[Achado], str]:
    """Só credenciais **verificadas como ativas** (--only-verified): zero falso positivo."""
    exe = shutil.which("trufflehog")
    if not exe:
        return [], "indisponivel"
    cmd = [exe, "filesystem", diretorio, "--json", "--only-verified", "--no-update"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=TRUFFLEHOG_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return [], "timeout"
    except OSError:
        return [], "erro"
    achados = []
    for linha in (r.stdout or "").splitlines():
        try:
            item = json.loads(linha)
        except ValueError:
            continue
        detector = item.get("DetectorName")
        if not detector or not item.get("Verified"):
            continue
        fs = ((item.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {}
        achados.append(Achado(
            tipo=f"Segredo ATIVO: {detector}", gravidade=CRITICA, arquivo=_rel(fs.get("file", "desconhecido"), diretorio), linha=int(fs.get("line") or 1),
            mensagem=f"O TruffleHog confirmou junto ao provedor que esta credencial ({detector}) está ATIVA. Revogue imediatamente.",
            categoria=CAT_SEGREDO, regra=f"TRUFFLEHOG:{detector}", confianca="alta", cwe="CWE-798", fonte="trufflehog",
            correcao="Revogue/rotacione a credencial agora e carregue-a por variável de ambiente."))
    return achados, "ativo"
