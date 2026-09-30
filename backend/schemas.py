import re

from pydantic import BaseModel, Field, field_validator

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _validate_email(v: str) -> str:
    v = v.strip().lower()
    if not EMAIL_RE.match(v):
        raise ValueError("E-mail inválido.")
    return v


class SolicitarAcessoRequest(BaseModel):
    nome: str = Field(min_length=1, max_length=120)
    email: str
    senha: str = Field(min_length=8, max_length=128)

    _validate = field_validator("email")(_validate_email)


class LoginRequest(BaseModel):
    email: str
    senha: str
    lembrar_de_mim: bool = False

    _validate = field_validator("email")(_validate_email)


class ConvidarMembroRequest(BaseModel):
    nome: str = Field(min_length=1, max_length=120)
    email: str
    role: str = "Membro"

    _validate = field_validator("email")(_validate_email)


class AtualizarMembroRequest(BaseModel):
    role: str | None = None
    status: str | None = None


class EsqueciSenhaRequest(BaseModel):
    email: str

    _validate = field_validator("email")(_validate_email)


class DefinirSenhaRequest(BaseModel):
    token: str
    nova_senha: str = Field(min_length=8, max_length=128)
