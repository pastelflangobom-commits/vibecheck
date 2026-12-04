import os
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from auth import (
    SESSION_COOKIE,
    end_session,
    get_current_user,
    hash_password,
    new_session_for_user,
    public_user,
    verify_password,
)
from db import (
    count_users,
    create_password_token,
    create_user,
    delete_password_token,
    delete_user_sessions,
    get_db,
    get_password_token,
    get_user_by_email,
    get_user_by_id,
    update_user_password,
)
from schemas import DefinirSenhaRequest, EsqueciSenhaRequest, LoginRequest, SolicitarAcessoRequest

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

RESET_TOKEN_TTL_HOURS = 24
GENERIC_RESET_MSG = {"mensagem": "Se este e-mail estiver cadastrado, um link de redefinição foi gerado."}


@router.post("/solicitar-acesso")
def solicitar_acesso(dados: SolicitarAcessoRequest):
    with get_db() as conn:
        if get_user_by_email(conn, dados.email):
            raise HTTPException(status_code=409, detail="Já existe uma conta com este e-mail.")

        # O primeiro usuário do sistema vira Admin e já é ativado — precisa
        # de alguém com essa função para poder aprovar os próximos acessos.
        primeiro_usuario = count_users(conn) == 0
        role = "Admin" if primeiro_usuario else "Membro"
        status = "Ativo" if primeiro_usuario else "Pendente"

        password_hash, salt = hash_password(dados.senha)
        create_user(conn, dados.nome, dados.email, password_hash, salt, role, status)

    return {
        "mensagem": (
            "Conta criada e já ativa como administrador."
            if primeiro_usuario
            else "Solicitação enviada. Um administrador do workspace precisa aprovar seu acesso antes que você possa entrar."
        ),
        "status": status,
    }


@router.post("/login")
def login(dados: LoginRequest, response: Response):
    with get_db() as conn:
        user = get_user_by_email(conn, dados.email)

    if not user or not verify_password(dados.senha, user["password_salt"], user["password_hash"]):
        raise HTTPException(status_code=401, detail="E-mail ou senha inválidos.")
    if user["status"] != "Ativo":
        raise HTTPException(status_code=403, detail="Sua conta ainda está pendente de aprovação de um administrador.")

    token, expires = new_session_for_user(user["id"])
    max_age = int((expires - datetime.now(timezone.utc)).total_seconds()) if dados.lembrar_de_mim else None
    cookie_secure = os.getenv("VIBECHECK_COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        httponly=True,
        samesite="lax",
        secure=cookie_secure,
        max_age=max_age,
        path="/",
    )
    return {"usuario": public_user(user)}


@router.post("/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        end_session(token)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"mensagem": "Sessão encerrada."}


@router.get("/me")
def me(user=Depends(get_current_user)):
    return {"usuario": public_user(user)}


@router.post("/esqueci-senha")
def esqueci_senha(dados: EsqueciSenhaRequest):
    with get_db() as conn:
        user = get_user_by_email(conn, dados.email)
        if not user:
            # Não revela se o e-mail existe ou não.
            return GENERIC_RESET_MSG
        token = secrets.token_urlsafe(32)
        expires = datetime.now(timezone.utc) + timedelta(hours=RESET_TOKEN_TTL_HOURS)
        create_password_token(conn, token, user["id"], "reset", expires.isoformat())

    # SEGURANÇA: devolver o token na resposta permitiria que QUALQUER pessoa
    # redefinisse a senha de QUALQUER conta (inclusive Admin) só sabendo o e-mail.
    # Por isso o token só é devolvido quando o modo de desenvolvimento é ligado
    # explicitamente (VIBECHECK_EXPOSE_RESET_TOKEN=true). Em produção, envie o
    # link por e-mail (ou use um fluxo em que um Admin gere o link).
    if os.getenv("VIBECHECK_EXPOSE_RESET_TOKEN", "false").lower() == "true":
        return {
            "mensagem": "Link de redefinição gerado (modo desenvolvimento — sem e-mail configurado).",
            "reset_token": token,
        }
    return GENERIC_RESET_MSG


@router.post("/redefinir-senha")
def redefinir_senha(dados: DefinirSenhaRequest):
    with get_db() as conn:
        token_row = get_password_token(conn, dados.token)
        if not token_row:
            raise HTTPException(status_code=400, detail="Token inválido ou já utilizado.")
        if datetime.fromisoformat(token_row["expires_at"]) < datetime.now(timezone.utc):
            delete_password_token(conn, dados.token)
            raise HTTPException(status_code=400, detail="Token expirado. Solicite um novo.")

        password_hash, salt = hash_password(dados.nova_senha)
        activate = token_row["purpose"] == "invite"
        update_user_password(conn, token_row["user_id"], password_hash, salt, activate=activate)
        delete_password_token(conn, dados.token)
        delete_user_sessions(conn, token_row["user_id"])   # a troca de senha derruba sessões antigas
        user = get_user_by_id(conn, token_row["user_id"])

    return {"mensagem": "Senha definida com sucesso.", "usuario": public_user(user)}
