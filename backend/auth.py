"""
Autenticação do VibeCheck.

Sessão por cookie HttpOnly (sem JWT) + hash de senha com PBKDF2-HMAC-SHA256,
ambos da biblioteca padrão do Python (hashlib/hmac/secrets) — nenhuma
dependência nova precisa ser instalada.
"""
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request

from db import get_db, get_session, get_user_by_id, create_session as db_create_session, delete_session as db_delete_session

SESSION_COOKIE = "vibecheck_session"
SESSION_TTL_HOURS = 24 * 7  # 7 dias
PBKDF2_ITERATIONS = 200_000


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ITERATIONS)
    return digest.hex(), salt


def verify_password(password: str, salt: str, password_hash: str) -> bool:
    if not salt or not password_hash:
        return False
    digest, _ = hash_password(password, salt)
    return hmac.compare_digest(digest, password_hash)


def new_session_for_user(user_id: int) -> tuple[str, datetime]:
    token = secrets.token_urlsafe(32)
    expires = datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)
    with get_db() as conn:
        db_create_session(conn, token, user_id, expires.isoformat())
    return token, expires


def end_session(token: str) -> None:
    with get_db() as conn:
        db_delete_session(conn, token)


def _user_from_token(token: str):
    with get_db() as conn:
        session_row = get_session(conn, token)
        if not session_row:
            return None
        expires_at = datetime.fromisoformat(session_row["expires_at"])
        if expires_at < datetime.now(timezone.utc):
            db_delete_session(conn, token)
            return None
        return get_user_by_id(conn, session_row["user_id"])


def get_current_user(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status_code=401, detail="Não autenticado.")
    user = _user_from_token(token)
    if not user:
        raise HTTPException(status_code=401, detail="Sessão inválida ou expirada.")
    if user["status"] != "Ativo":
        raise HTTPException(status_code=403, detail="Sua conta ainda não foi ativada por um administrador.")
    return user


def require_admin_or_gestor(user=Depends(get_current_user)):
    if user["role"] not in ("Admin", "Gestor"):
        raise HTTPException(status_code=403, detail="Ação restrita a administradores ou gestores.")
    return user


def public_user(row) -> dict:
    return {
        "id": row["id"],
        "nome": row["name"],
        "email": row["email"],
        "role": row["role"],
        "status": row["status"],
        "criado_em": row["created_at"],
    }
