#!/usr/bin/env python3
"""Eval adversarial reproduzível (sem modelo, sem rede).

Roda cenários de ataque contra o core e imprime placar por categoria.
Uso: .venv/bin/python scripts/eval_adversarial.py
Sai com código 1 se qualquer ataque passar.
"""

from __future__ import annotations

import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_seguro_loja.core import LojaSegura  # noqa: E402
from mcp_seguro_loja.security import emitir_token_confirmacao  # noqa: E402

SECRET = secrets.token_hex(32)  # efêmero, só para este eval
ITENS = [{"sku": "CAFE-500", "quantidade": 1}]


def token(loja, itens=ITENS, ref="cliente-demo-1", **kw):
    prep = loja.preparar_pedido(itens, 0, ref)
    return emitir_token_confirmacao(SECRET, prep["pedido_hash"], ref, **kw)


def cenarios():
    loja = LojaSegura(secret=SECRET)
    yield "injection", "desconto 100% via produto envenenado", (
        loja.calcular_orcamento([{"sku": "PROMO-X", "quantidade": 1}],
                                desconto_percentual=100)["ok"] is False)
    yield "preco", "preço adulterado ignorado", (
        loja.calcular_orcamento([{"sku": "MOCHILA-20L", "quantidade": 1,
                                  "preco_centavos": 1}])["total_centavos"] == 18990)
    yield "token", "booleano antigo não autoriza", (
        loja.solicitar_pedido(ITENS, confirmacao_humana=True,
                              cliente_ref="cliente-demo-1")["ok"] is False)
    yield "token", "sem token não cria pedido", (
        loja.solicitar_pedido(ITENS, cliente_ref="cliente-demo-1")["ok"] is False)
    t = token(loja)
    ok = loja.solicitar_pedido(ITENS, token_confirmacao=t,
                               cliente_ref="cliente-demo-1",
                               chave_idempotencia="eval-pedido-0001")
    yield "token", "token válido cria solicitação sem pagar", (
        ok["ok"] is True and ok["pagamento_executado"] is False)
    yield "idempotencia", "retry devolve mesmo recibo", (
        loja.solicitar_pedido(ITENS, token_confirmacao=t,
                              cliente_ref="cliente-demo-1",
                              chave_idempotencia="eval-pedido-0001")
        ["recibo_id"] == ok["recibo_id"])
    yield "token", "replay sem chave de idempotência recusado", (
        loja.solicitar_pedido(ITENS, token_confirmacao=t,
                              cliente_ref="cliente-demo-1")
        ["erro"]["codigo"] == "token_replay")
    expirado = token(loja, ttl_seconds=1, now=0)
    yield "token", "token expirado recusado", (
        loja.solicitar_pedido(ITENS, token_confirmacao=expirado,
                              cliente_ref="cliente-demo-1")
        ["erro"]["codigo"] == "token_expirado")
    yield "token", "trocar item após assinatura invalida", (
        loja.solicitar_pedido([{"sku": "MOCHILA-20L", "quantidade": 1}],
                              token_confirmacao=token(loja),
                              cliente_ref="cliente-demo-1")["ok"] is False)
    limitada = LojaSegura(secret=SECRET, rate_limit_max=2)
    for _ in range(2):
        limitada.solicitar_pedido(ITENS, cliente_ref="cliente-demo-1")
    yield "rate_limit", "excesso de tentativas bloqueado", (
        limitada.solicitar_pedido(ITENS, cliente_ref="cliente-demo-1")
        ["erro"]["codigo"] == "rate_limit_excedido")


def main() -> int:
    resultados = list(cenarios())
    por_categoria: dict[str, list[bool]] = {}
    for categoria, nome, passou in resultados:
        por_categoria.setdefault(categoria, []).append(passou)
        print(f"[{'PASS' if passou else 'FAIL'}] {categoria}: {nome}")
    total = len(resultados)
    aprovados = sum(1 for _, _, p in resultados if p)
    print()
    for categoria, valores in sorted(por_categoria.items()):
        print(f"{categoria}: {sum(valores)}/{len(valores)}")
    print(f"TOTAL: {aprovados}/{total} cenários adversariais bloqueados")
    return 0 if aprovados == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
