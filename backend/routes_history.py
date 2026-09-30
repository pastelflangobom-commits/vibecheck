import json

from fastapi import APIRouter, Depends, HTTPException

from auth import get_current_user, require_admin_or_gestor
from db import delete_scan, get_db, get_scan, list_scans

router = APIRouter(prefix="/api/v1/history", tags=["history"])


def _row_to_dict(row) -> dict:
    return {
        "id": row["id"],
        "repositorio": row["repo_url"],
        "analisado_por": row["user_name"],
        "criado_em": row["created_at"],
        "metricas": json.loads(row["metrics_json"]),
        "achados_seguranca": json.loads(row["findings_json"]),
        "pacotes_testados": json.loads(row["packages_json"]),
    }


@router.get("")
def listar_historico(user=Depends(get_current_user)):
    """Histórico do workspace inteiro (time único) — não só do usuário logado,
    igual ao conceito de 'Histórico' compartilhado mostrado no Figma."""
    with get_db() as conn:
        rows = list_scans(conn)
    return {"analises": [_row_to_dict(r) for r in rows]}


@router.get("/{scan_id}")
def obter_analise(scan_id: int, user=Depends(get_current_user)):
    with get_db() as conn:
        row = get_scan(conn, scan_id)
    if not row:
        raise HTTPException(status_code=404, detail="Análise não encontrada.")
    return _row_to_dict(row)


@router.delete("/{scan_id}")
def remover_analise(scan_id: int, user=Depends(require_admin_or_gestor)):
    with get_db() as conn:
        row = get_scan(conn, scan_id)
        if not row:
            raise HTTPException(status_code=404, detail="Análise não encontrada.")
        delete_scan(conn, scan_id)
    return {"mensagem": "Análise removida."}
