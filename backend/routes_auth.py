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
    get_db,
    get_password_token,
    get_user_by_email,
    get_user_by_id,
    update_user_password,
)
from schemas import DefinirSenhaRequest, EsqueciSenhaRequest, LoginRequest, SolicitarAcessoRequest

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

RESET_TOKEN_TTL_HOURS = 24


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
            return {"mensagem": "Se este e-mail estiver cadastrado, um link de redefinição foi gerado."}
        token = secrets.token_urlsafe(32)
        expires = datetime.now(timezone.utc) + timedelta(hours=RESET_TOKEN_TTL_HOURS)
        create_password_token(conn, token, user["id"], "reset", expires.isoformat())

    # Não há serviço de e-mail configurado neste projeto: em vez de "fingir"
    # que um e-mail foi enviado, devolvemos o token diretamente na resposta.
    # Em produção, isso deveria ser substituído pelo envio real por e-mail
    # e o token não deveria voltar na API.
    return {
        "mensagem": "Link de redefinição gerado (sem serviço de e-mail configurado — use o token abaixo).",
        "reset_token": token,
    }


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
        user = get_user_by_id(conn, token_row["user_id"])

    return {"mensagem": "Senha definida com sucesso.", "usuario": public_user(user)}
