"""Geração do relatório HTML. TODO dado é escapado: nomes de arquivo, mensagens e
URLs vêm de repositórios de terceiros e podem conter HTML/JS malicioso."""
from __future__ import annotations

from html import escape

_COR = {"CRITICA": "#be123c", "ALTA": "#c2410c", "MEDIA": "#a16207", "BAIXA": "#475569"}
MAX_LINHAS = 1500


def _s(v, limite: int = 600) -> str:
    return escape(str(v if v is not None else "")[:limite], quote=True)


def _n(v) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def montar_relatorio_html(dados: dict) -> str:
    metricas = dados.get("metricas") if isinstance(dados.get("metricas"), dict) else {}
    achados = dados.get("achados_seguranca") if isinstance(dados.get("achados_seguranca"), list) else []
    repo = _s(dados.get("repositorio", "N/A"), 300)

    linhas = []
    for item in achados[:MAX_LINHAS]:
        if not isinstance(item, dict):
            continue
        grav = str(item.get("gravidade", ""))
        cor = _COR.get(grav.upper(), "#475569")
        extra = ""
        if item.get("evidencia"):
            extra += f'<br><code style="color:#334155">{_s(item["evidencia"], 200)}</code>'
        if item.get("correcao"):
            extra += f'<br><em style="color:#047857">Como corrigir: {_s(item["correcao"], 400)}</em>'
        conf = "" if item.get("confianca", "alta") == "alta" else " <small>(revisar)</small>"
        linhas.append(
            "<tr>"
            f'<td style="padding:8px;font-weight:bold;color:{cor}">{_s(grav, 20)}{conf}</td>'
            f'<td style="padding:8px">{_s(item.get("tipo"), 200)}</td>'
            f'<td style="padding:8px;font-family:monospace">{_s(item.get("arquivo"), 300)}:{_n(item.get("linha"))}</td>'
            f'<td style="padding:8px">{_s(item.get("mensagem"), 700)}{extra}</td>'
            "</tr>")
    corpo = "".join(linhas) or '<tr><td colspan="4" style="text-align:center;padding:15px;color:#059669">Nenhum achado. Repositório sem problemas detectados.</td></tr>'
    omitidos = len(achados) - MAX_LINHAS
    aviso = f"<p><em>{omitidos} achados adicionais omitidos.</em></p>" if omitidos > 0 else ""

    return f"""<!DOCTYPE html>
<html lang="pt-br">
<head>
<meta charset="utf-8">
<title>Relatório de Segurança — VibeCheck</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 30px; color: #333; }}
h1 {{ color: #4f46e5; border-bottom: 2px solid #4f46e5; padding-bottom: 5px; }}
.metrics {{ display: flex; gap: 15px; margin: 20px 0; }}
.card {{ background: #f3f4f6; padding: 15px; border-radius: 8px; flex: 1; text-align: center; }}
.card h3 {{ margin: 0; font-size: 24px; color: #1f2937; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
tr {{ border-bottom: 1px solid #ddd; }}
th {{ background: #1e293b; color: white; padding: 10px; text-align: left; }}
td {{ vertical-align: top; font-size: 13px; }}
</style>
</head>
<body>
<h1>Relatório Executivo de Auditoria de Segurança</h1>
<p><strong>Repositório auditado:</strong> {repo}</p>
<div class="metrics">
<div class="card"><p>Score de segurança</p><h3>{_n(metricas.get("pontuacao_seguranca"))}/100</h3></div>
<div class="card"><p>Vulnerabilidades</p><h3>{_n(metricas.get("vulnerabilidades"))}</h3></div>
<div class="card"><p>Segredos expostos</p><h3>{_n(metricas.get("segredos_expostos"))}</h3></div>
<div class="card"><p>Pacotes alucinados</p><h3>{_n(metricas.get("pacotes_alucinados"))}</h3></div>
</div>
<h2>Detalhamento dos achados</h2>
<table>
<thead><tr><th>Gravidade</th><th>Tipo</th><th>Localização</th><th>Descrição</th></tr></thead>
<tbody>{corpo}</tbody>
</table>
{aviso}
<script>window.onload = function() {{ window.print(); }}</script>
</body>
</html>"""
