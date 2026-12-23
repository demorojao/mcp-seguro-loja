"""Confirmação humana fora do modelo: token HMAC vinculado ao pedido.

Fluxo (o segredo nunca passa pelo agente/modelo):

1. O agente chama ``preparar_pedido`` e recebe ``pedido_hash`` + total.
2. Um canal humano autenticado (fora do MCP, detentor do segredo de
   ambiente ``MCP_SEGURO_LOJA_SECRET``) revisa itens/total e emite o
   token com :func:`emitir_token_confirmacao`.
3. O agente repassa o token em ``solicitar_pedido``. O servidor verifica
   assinatura HMAC-SHA256, expiração, vínculo com ``pedido_hash`` e
   ``cliente_ref``, e uso único (nonce consumido = anti-replay).

``emitir_token_confirmacao`` NÃO é exposta como ferramenta MCP de
propósito: quem emite é o lado humano, não o modelo.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time

TOKEN_VERSION = "v1"
DEFAULT_TTL_SECONDS = 300
MAX_TTL_SECONDS = 900


def _sign(secret: str, pedido_hash: str, cliente_ref: str, exp: int, nonce: str) -> str:
    msg = f"{TOKEN_VERSION}|{pedido_hash}|{cliente_ref}|{exp}|{nonce}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def emitir_token_confirmacao(
    secret: str,
    pedido_hash: str,
    cliente_ref: str,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    *,
    now: float | None = None,
    nonce: str | None = None,
) -> str:
    """Emite token de confirmação. Uso exclusivo do canal humano."""
    if not secret:
        raise ValueError("segredo vazio")
    if not 1 <= ttl_seconds <= MAX_TTL_SECONDS:
        raise ValueError(f"ttl_seconds deve estar entre 1 e {MAX_TTL_SECONDS}")
    exp = int(now if now is not None else time.time()) + ttl_seconds
    nonce = nonce or secrets.token_hex(16)
    sig = _sign(secret, pedido_hash, cliente_ref, exp, nonce)
    return f"{TOKEN_VERSION}.{exp}.{nonce}.{sig}"


def verificar_token_confirmacao(
    secret: str,
    token: object,
    pedido_hash: str,
    cliente_ref: str,
    *,
    now: float | None = None,
) -> tuple[bool, str, str | None]:
    """Retorna (ok, codigo, nonce). Não consome o nonce (anti-replay é do core)."""
    if not isinstance(token, str) or len(token) > 256:
        return False, "token_invalido", None
    parts = token.split(".")
    if len(parts) != 4 or parts[0] != TOKEN_VERSION:
        return False, "token_invalido", None
    _, exp_raw, nonce, sig = parts
    if not exp_raw.isdigit() or not nonce or len(sig) != 64:
        return False, "token_invalido", None
    exp = int(exp_raw)
    current = now if now is not None else time.time()
    if exp <= current:
        return False, "token_expirado", None
    expected = _sign(secret, pedido_hash, cliente_ref, exp, nonce)
    if not hmac.compare_digest(expected, sig):
        return False, "token_invalido", None
    return True, "ok", nonce
