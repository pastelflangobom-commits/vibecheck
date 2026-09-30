import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException

from auth import get_current_user, public_user, require_admin_or_gestor
from db import (
    count_admins,
    create_password_token,
    create_user,
    delete_user,
    get_db,
    get_user_by_email,
    list_users,
    update_member,
)
from schemas import AtualizarMembroRequest, ConvidarMembroRequest

router = APIRouter(prefix="/api/v1/members", tags=["members"])

INVITE_TOKEN_TTL_HOURS = 24 * 7
ROLES_VALIDOS = ("Admin", "Gestor", "Membro")


@router.get("")
def listar_membros(user=Depends(get_current_user)):
    with get_db() as conn:
        rows = list_users(conn)
    membros = [public_user(r) for r in rows]
    return {
        "membros": membros,
        "total": len(membros),
        "ativos": sum(1 for m in membros if m["status"] == "Ativo"),
    }


@router.post("")
def convidar_membro(dados: ConvidarMembroRequest, user=Depends(require_admin_or_gestor)):
    if dados.role not in ROLES_VALIDOS:
        raise HTTPException(status_code=422, detail=f"Papel inválido. Use um de: {', '.join(ROLES_VALIDOS)}.")

    with get_db() as conn:
        if get_user_by_email(conn, dados.email):
            raise HTTPException(status_code=409, detail="Já existe uma conta com este e-mail.")

        # O convidado ainda não definiu senha: cria o usuário sem hash e
        # gera um token de convite. Como não há serviço de e-mail
        # configurado, o link é devolvido na resposta para o
        # administrador compartilhar manualmente.
        new_id = create_user(conn, dados.nome, dados.email, None, None, dados.role, "Pendente")
        token = secrets.token_urlsafe(32)
        expires = datetime.now(timezone.utc) + timedelta(hours=INVITE_TOKEN_TTL_HOURS)
        create_password_token(conn, token, new_id, "invite", expires.isoformat())

    return {
        "mensagem": "Convite criado. Compartilhe o link abaixo com a pessoa convidada para que ela defina a senha e ative a conta.",
        "invite_token": token,
    }


@router.patch("/{member_id}")
def atualizar_membro(member_id: int, dados: AtualizarMembroRequest, user=Depends(require_admin_or_gestor)):
    if dados.role is not None and dados.role not in ROLES_VALIDOS:
        raise HTTPException(status_code=422, detail=f"Papel inválido. Use um de: {', '.join(ROLES_VALIDOS)}.")
    if dados.status is not None and dados.status not in ("Ativo", "Pendente"):
        raise HTTPException(status_code=422, detail="Status inválido. Use 'Ativo' ou 'Pendente'.")

    with get_db() as conn:
        # Impede remover o último Admin ativo rebaixando/desativando-o.
        rebaixando_admin = dados.role not in (None, "Admin") or dados.status == "Pendente"
        if rebaixando_admin and count_admins(conn) <= 1:
            alvo = next((m for m in list_users(conn) if m["id"] == member_id), None)
            if alvo and alvo["role"] == "Admin" and alvo["status"] == "Ativo":
                raise HTTPException(status_code=400, detail="Não é possível remover o único administrador ativo do workspace.")
        update_member(conn, member_id, dados.role, dados.status)

    return {"mensagem": "Membro atualizado."}


@router.delete("/{member_id}")
def remover_membro(member_id: int, user=Depends(require_admin_or_gestor)):
    if member_id == user["id"]:
        raise HTTPException(status_code=400, detail="Você não pode remover a própria conta.")
    with get_db() as conn:
        alvo = next((m for m in list_users(conn) if m["id"] == member_id), None)
        if not alvo:
            raise HTTPException(status_code=404, detail="Membro não encontrado.")
        if alvo["role"] == "Admin" and alvo["status"] == "Ativo" and count_admins(conn) <= 1:
            raise HTTPException(status_code=400, detail="Não é possível remover o único administrador ativo do workspace.")
        delete_user(conn, member_id)
    return {"mensagem": "Membro removido."}
