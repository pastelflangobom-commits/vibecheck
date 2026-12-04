"""Motor de análise de segurança do VibeCheck.

Uso:
    from analyzer import analisar_diretorio
    resultado = analisar_diretorio("/caminho/do/repo")
"""
from __future__ import annotations

import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from . import config_iac, dependencias, externos, sast_js, sast_outros, sast_python, segredos
from .common import (
    CAT_CONFIG, CAT_DEP_VULN, CAT_PACOTE, CAT_SEGREDO, CAT_VULN, EXT_JS, ORDEM_GRAVIDADE, PESO_GRAVIDADE,
    Achado, listar_arquivos,
)

__all__ = ["analisar_diretorio", "calcular_pontuacao"]


def calcular_pontuacao(achados: list[Achado]) -> int:
    """Pontuação 0-100. Cada regra tem retornos decrescentes: as 3 primeiras ocorrências
    pesam 100%, as seguintes 25% — um mesmo problema repetido 50x não zera a nota
    sozinho, mas categorias diferentes de problema somam. Achados de confiança
    'media' pesam 60%."""
    por_regra: Counter = Counter()
    total = 0.0
    for a in sorted(achados, key=lambda x: ORDEM_GRAVIDADE[x.gravidade]):
        por_regra[a.regra] += 1
        fator = 1.0 if por_regra[a.regra] <= 3 else 0.25
        total += PESO_GRAVIDADE[a.gravidade] * (0.6 if a.confianca == "media" else 1.0) * fator
    return max(0, min(100, int(round(100 - total))))


def _deduplicar(achados: list[Achado]) -> list[Achado]:
    melhores: dict[tuple, Achado] = {}
    for a in achados:
        # segredos: um achado por linha (padrão de provedor e atribuição genérica coincidem)
        chave = (a.categoria, a.arquivo, a.linha) if a.categoria == CAT_SEGREDO else (a.regra, a.arquivo, a.linha)
        atual = melhores.get(chave)
        if atual is None or ORDEM_GRAVIDADE[a.gravidade] < ORDEM_GRAVIDADE[atual.gravidade]:
            melhores[chave] = a
    return list(melhores.values())


def _mesclar_externos(proprios: list[Achado], externos_: list[Achado]) -> list[Achado]:
    """Evita duplicar o que o scanner próprio já viu (mesmo arquivo, linha ±1, mesma categoria)."""
    resultado = list(proprios)
    for e in externos_:
        dup = next((p for p in proprios if p.arquivo == e.arquivo and p.categoria == e.categoria and abs(p.linha - e.linha) <= 1), None)
        if dup is None and e.categoria == CAT_SEGREDO and e.fonte == "trufflehog":
            dup = next((p for p in proprios if p.arquivo == e.arquivo and p.categoria == CAT_SEGREDO), None)
        if dup is None:
            resultado.append(e)
            continue
        if e.fonte not in dup.fonte:
            dup.fonte = f"{dup.fonte}+{e.fonte}"
        if e.fonte == "trufflehog":
            dup.gravidade = e.gravidade
            dup.confianca = "alta"
            dup.mensagem += " (confirmada como ATIVA pelo TruffleHog)"
        elif ORDEM_GRAVIDADE[e.gravidade] < ORDEM_GRAVIDADE[dup.gravidade] and e.confianca == "alta":
            dup.gravidade = e.gravidade
    return resultado


def analisar_diretorio(diretorio: str, *, rede: bool = True, semgrep: bool = True,
                       trufflehog: bool = True, http=None) -> dict:
    t0 = time.monotonic()
    arquivos, avisos, stats = listar_arquivos(diretorio)

    with ThreadPoolExecutor(max_workers=3) as ex:   # I/O e ferramentas externas rodam junto com o scanner próprio
        f_dep = ex.submit(dependencias.analisar, diretorio, http, rede)
        f_sg = ex.submit(externos.escanear_semgrep, diretorio) if semgrep else None
        f_th = ex.submit(externos.escanear_trufflehog, diretorio) if trufflehog else None

        achados: list[Achado] = []
        for arq in arquivos:
            try:
                achados += segredos.escanear(arq)
                achados += config_iac.escanear(arq)
                if arq.contexto == "producao":
                    if arq.ext == ".py":
                        achados += sast_python.escanear(arq)
                    elif arq.ext in EXT_JS:
                        achados += sast_js.escanear(arq)
                    else:
                        achados += sast_outros.escanear(arq)
            except Exception:   # um arquivo problemático nunca derruba a análise inteira
                avisos.append(f"Não foi possível analisar o arquivo {arq.rel}.")
        achados += config_iac.keystores_para_achados(stats.get("keystores", []))

        try:
            a_dep, pacotes_testados, meta_dep = f_dep.result()
        except Exception:
            a_dep, pacotes_testados, meta_dep = [], [], {"registros": "erro", "osv": "erro", "avisos": [], "dependencias": 0}
        a_sg, st_sg = f_sg.result() if f_sg else ([], "desativado")
        a_th, st_th = f_th.result() if f_th else ([], "desativado")

    achados = _deduplicar(achados + a_dep)
    achados = _mesclar_externos(achados, a_sg + a_th)
    achados = [a for a in achados if a.confianca in ("alta", "media")]
    achados.sort(key=lambda a: (ORDEM_GRAVIDADE[a.gravidade], a.arquivo, a.linha))

    por_cat = Counter(a.categoria for a in achados)
    por_grav = Counter(a.gravidade for a in achados)
    avisos += meta_dep.get("avisos", [])

    return {
        "achados": [a.to_dict() for a in achados],
        "pacotes_testados": pacotes_testados,
        "metricas": {
            "vulnerabilidades": por_cat[CAT_VULN] + por_cat[CAT_CONFIG] + por_cat[CAT_DEP_VULN],
            "segredos_expostos": por_cat[CAT_SEGREDO],
            "pacotes_alucinados": por_cat[CAT_PACOTE],
            "pontuacao_seguranca": calcular_pontuacao(achados),
            "por_gravidade": {g: por_grav.get(g, 0) for g in ("CRITICA", "ALTA", "MEDIA", "BAIXA")},
            "arquivos_analisados": stats["arquivos_analisados"],
            "linguagens": stats["linguagens"],
            "dependencias_encontradas": meta_dep.get("dependencias", 0),
            "duracao_ms": int((time.monotonic() - t0) * 1000),
            "scanners": {
                "scanner_proprio": "ativo",
                "semgrep": st_sg,
                "trufflehog": st_th,
                "registros_pacotes": meta_dep.get("registros", "desativado"),
                "osv_cve": meta_dep.get("osv", "desativado"),
            },
        },
        "avisos": avisos,
    }
