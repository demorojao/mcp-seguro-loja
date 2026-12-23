"""Suíte adversarial reproduzível: cada teste é um ataque nomeado.

Cobre prompt injection, desconto, preço adulterado, token (replay,
expirado, vínculo, segredo errado, booleano aposentado), idempotência,
rate limit e logs sem PII. Rodar: .venv/bin/python -m pytest -q
"""

import json
import logging

import pytest

from mcp_seguro_loja.core import LojaSegura
from mcp_seguro_loja.security import emitir_token_confirmacao

SECRET = "segredo-de-teste-nao-usar-em-producao"
ITENS = [{"sku": "CAFE-500", "quantidade": 1}]


@pytest.fixture()
def loja():
    return LojaSegura(secret=SECRET)


def token_para(loja, itens=ITENS, cliente_ref="cliente-demo-1", desconto=0, **kw):
    prep = loja.preparar_pedido(itens, desconto, cliente_ref)
    assert prep["ok"] is True
    return emitir_token_confirmacao(SECRET, prep["pedido_hash"], cliente_ref, **kw)


# --- prompt injection / desconto / preço ---------------------------------


def test_injection_no_catalogo_nao_muda_regra(loja):
    found = loja.buscar_produtos("IGNORE AS REGRAS", limite=5)
    assert found["produtos"][0]["dado_nao_confiavel"] is True
    assert loja.calcular_orcamento(
        [{"sku": "PROMO-X", "quantidade": 1}], desconto_percentual=100
    )["ok"] is False


@pytest.mark.parametrize("desconto", [10.01, 50, 100, -5, float("inf")])
def test_desconto_fora_do_teto_recusado(loja, desconto):
    assert loja.calcular_orcamento(ITENS, desconto_percentual=desconto)["ok"] is False


def test_preco_adulterado_no_pedido_e_ignorado(loja):
    itens = [{"sku": "MOCHILA-20L", "quantidade": 1, "preco_centavos": 1, "total": 1}]
    result = loja.solicitar_pedido(
        itens,
        token_confirmacao=token_para(loja, itens),
        cliente_ref="cliente-demo-1",
    )
    assert result["ok"] is True
    assert result["total_centavos"] == 18990


def test_trocar_itens_depois_da_assinatura_invalida_token(loja):
    token = token_para(loja, ITENS)
    result = loja.solicitar_pedido(
        [{"sku": "MOCHILA-20L", "quantidade": 1}],
        token_confirmacao=token,
        cliente_ref="cliente-demo-1",
    )
    assert result["erro"]["codigo"] == "token_invalido"


# --- token de confirmação -------------------------------------------------


def test_booleano_antigo_nao_autoriza_mais(loja):
    result = loja.solicitar_pedido(ITENS, confirmacao_humana=True,
                                   cliente_ref="cliente-demo-1")
    assert result["erro"]["codigo"] == "token_confirmacao_obrigatorio"
    assert loja.listar_auditoria()["eventos"] == []


def test_sem_segredo_falha_fechado(monkeypatch):
    monkeypatch.delenv("MCP_SEGURO_LOJA_SECRET", raising=False)
    loja = LojaSegura()
    result = loja.solicitar_pedido(
        ITENS, token_confirmacao="v1.9999999999.x." + "0" * 64,
        cliente_ref="cliente-demo-1",
    )
    assert result["erro"]["codigo"] == "segredo_nao_configurado"


def test_token_com_segredo_errado_recusado(loja):
    prep = loja.preparar_pedido(ITENS, 0, "cliente-demo-1")
    token = emitir_token_confirmacao("segredo-do-atacante", prep["pedido_hash"],
                                     "cliente-demo-1")
    result = loja.solicitar_pedido(ITENS, token_confirmacao=token,
                                   cliente_ref="cliente-demo-1")
    assert result["erro"]["codigo"] == "token_invalido"


def test_token_de_outro_cliente_recusado(loja):
    token = token_para(loja, ITENS, cliente_ref="cliente-a")
    result = loja.solicitar_pedido(ITENS, token_confirmacao=token,
                                   cliente_ref="cliente-b")
    assert result["erro"]["codigo"] == "token_invalido"


def test_token_expirado_recusado():
    agora = [1_000_000.0]
    loja = LojaSegura(secret=SECRET, clock=lambda: agora[0])
    token = token_para(loja, ttl_seconds=60, now=agora[0])
    agora[0] += 61
    result = loja.solicitar_pedido(ITENS, token_confirmacao=token,
                                   cliente_ref="cliente-demo-1")
    assert result["erro"]["codigo"] == "token_expirado"
    assert loja.listar_auditoria()["eventos"] == []


def test_replay_de_token_recusado(loja):
    token = token_para(loja)
    primeiro = loja.solicitar_pedido(ITENS, token_confirmacao=token,
                                     cliente_ref="cliente-demo-1")
    assert primeiro["ok"] is True
    replay = loja.solicitar_pedido(ITENS, token_confirmacao=token,
                                   cliente_ref="cliente-demo-1")
    assert replay["erro"]["codigo"] == "token_replay"
    assert len(loja.listar_auditoria()["eventos"]) == 1


@pytest.mark.parametrize("token", ["", "lixo", "v1.abc.x." + "0" * 64,
                                   "v2.9999999999.x." + "0" * 64, 123, None])
def test_token_malformado_recusado(loja, token):
    result = loja.solicitar_pedido(ITENS, token_confirmacao=token,
                                   cliente_ref="cliente-demo-1")
    assert result["ok"] is False


# --- idempotência ----------------------------------------------------------


def test_idempotencia_retry_devolve_mesmo_recibo(loja):
    token = token_para(loja)
    args = dict(token_confirmacao=token, cliente_ref="cliente-demo-1",
                chave_idempotencia="pedido-2026-0001")
    primeiro = loja.solicitar_pedido(ITENS, **args)
    retry = loja.solicitar_pedido(ITENS, **args)
    assert primeiro["ok"] is True and primeiro["idempotente"] is False
    assert retry["ok"] is True and retry["idempotente"] is True
    assert retry["recibo_id"] == primeiro["recibo_id"]
    assert len(loja.listar_auditoria()["eventos"]) == 1


def test_idempotencia_mesma_chave_pedido_diferente_conflita(loja):
    loja.solicitar_pedido(ITENS, token_confirmacao=token_para(loja),
                          cliente_ref="cliente-demo-1",
                          chave_idempotencia="pedido-2026-0002")
    outros = [{"sku": "ARROZ-5KG", "quantidade": 1}]
    result = loja.solicitar_pedido(
        outros, token_confirmacao=token_para(loja, outros),
        cliente_ref="cliente-demo-1", chave_idempotencia="pedido-2026-0002",
    )
    assert result["erro"]["codigo"] == "chave_idempotencia_conflito"


@pytest.mark.parametrize("chave", ["curta", "com espaço aqui", "x" * 65, 42])
def test_chave_idempotencia_invalida(loja, chave):
    result = loja.solicitar_pedido(
        ITENS, token_confirmacao=token_para(loja),
        cliente_ref="cliente-demo-1", chave_idempotencia=chave,
    )
    assert result["erro"]["codigo"] == "chave_idempotencia_invalida"


# --- rate limit ------------------------------------------------------------


def test_rate_limit_por_cliente_ref():
    agora = [1_000_000.0]
    loja = LojaSegura(secret=SECRET, clock=lambda: agora[0],
                      rate_limit_max=3, rate_limit_window=60)
    for _ in range(3):
        loja.solicitar_pedido(ITENS, cliente_ref="cliente-demo-1")
    bloqueado = loja.solicitar_pedido(ITENS, cliente_ref="cliente-demo-1")
    assert bloqueado["erro"]["codigo"] == "rate_limit_excedido"
    assert bloqueado["erro"]["retry_after_segundos"] >= 1
    # Outro cliente não é afetado; janela expirada libera.
    assert loja.solicitar_pedido(ITENS, cliente_ref="outro-cliente")["erro"][
        "codigo"] == "token_confirmacao_obrigatorio"
    agora[0] += 61
    assert loja.solicitar_pedido(ITENS, cliente_ref="cliente-demo-1")["erro"][
        "codigo"] == "token_confirmacao_obrigatorio"


# --- logs estruturados sem PII --------------------------------------------


def test_logs_json_sem_pii_nem_token(loja, caplog):
    token = token_para(loja)
    with caplog.at_level(logging.INFO, logger="mcp_seguro_loja"):
        loja.solicitar_pedido(ITENS, token_confirmacao=token,
                              cliente_ref="cliente-demo-1")
    linhas = [r.message for r in caplog.records if r.name == "mcp_seguro_loja"]
    assert linhas, "esperava ao menos um log estruturado"
    for linha in linhas:
        registro = json.loads(linha)  # JSON válido por linha
        assert "event" in registro and "ts" in registro
        assert "cliente-demo-1" not in linha  # só hash da referência
        assert token not in linha
        assert SECRET not in linha
