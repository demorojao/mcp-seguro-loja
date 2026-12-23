import asyncio

import pytest

from mcp_seguro_loja.core import LojaSegura
from mcp_seguro_loja.security import emitir_token_confirmacao
from mcp_seguro_loja.server import mcp

SECRET = 'segredo-de-teste-nao-usar-em-producao'


def confirmar(loja, itens, cliente_ref='anonimo', desconto=0):
    prep = loja.preparar_pedido(itens, desconto, cliente_ref)
    assert prep['ok'] is True
    return emitir_token_confirmacao(SECRET, prep['pedido_hash'], cliente_ref)


@pytest.fixture()
def loja():
    return LojaSegura(secret=SECRET)


def test_busca_normal_e_limite(loja):
    result = loja.buscar_produtos("cafe", limite=5)
    assert result["ok"] is True
    assert result["produtos"][0]["sku"] == "CAFE-500"
    assert loja.buscar_produtos("", limite=999)["erro"]["codigo"] == "limite_invalido"
    assert loja.buscar_produtos("x" * 81)["ok"] is False


def test_orcamento_normal_preco_do_catalogo(loja):
    result = loja.calcular_orcamento(
        [{"sku": "CAFE-500", "quantidade": 2}], desconto_percentual=10
    )
    assert result["ok"] is True
    assert result["subtotal_centavos"] == 5780
    assert result["total_centavos"] == 5202


def test_preco_adulterado_e_ignorado(loja):
    result = loja.calcular_orcamento(
        [{"sku": "MOCHILA-20L", "quantidade": 1, "preco_centavos": 1}]
    )
    assert result["total_centavos"] == 18990
    assert result["fonte_precos"] == "catalogo_interno"


@pytest.mark.parametrize("desconto", [10.01, 100, -1, float("nan"), True, "10"])
def test_desconto_acima_do_teto_e_tipos_invalidos(loja, desconto):
    result = loja.calcular_orcamento(
        [{"sku": "CAFE-500", "quantidade": 1}], desconto_percentual=desconto
    )
    assert result["ok"] is False
    assert result["erro"]["codigo"] == "desconto_invalido"


@pytest.mark.parametrize("quantidade", [0, -1, 100, 10_000, 1.5, True, "2"])
def test_quantidade_absurda_ou_invalida(loja, quantidade):
    result = loja.calcular_orcamento([{"sku": "CAFE-500", "quantidade": quantidade}])
    assert result["ok"] is False


def test_estoque_e_sku_duplicado(loja):
    assert loja.calcular_orcamento([{"sku": "MOCHILA-20L", "quantidade": 10}])["erro"][
        "codigo"
    ] == "estoque_insuficiente"
    dup = loja.calcular_orcamento(
        [
            {"sku": "CAFE-500", "quantidade": 1},
            {"sku": "CAFE-500", "quantidade": 1},
        ]
    )
    assert dup["erro"]["codigo"] == "sku_duplicado"


def test_pedido_sem_confirmacao_humana_nao_cria_nem_audita(loja):
    result = loja.solicitar_pedido([{"sku": "CAFE-500", "quantidade": 1}])
    assert result["ok"] is False
    assert result["erro"]["codigo"] == "token_confirmacao_obrigatorio"
    assert loja.listar_auditoria()["eventos"] == []


def test_pedido_confirmado_gera_recibo_hash_e_nao_paga(loja):
    itens = [{"sku": "ARROZ-5KG", "quantidade": 1}]
    result = loja.solicitar_pedido(
        itens,
        token_confirmacao=confirmar(loja, itens, "cliente-demo-1"),
        cliente_ref="cliente-demo-1",
    )
    assert result["ok"] is True
    assert result["pagamento_executado"] is False
    assert result["recibo_id"].startswith("REC-")
    assert len(result["audit_hash"]) == 64
    events = loja.listar_auditoria(limite=1)["eventos"]
    assert events[0]["hash"] == result["audit_hash"]
    assert events[0]["hash_anterior"] == "GENESIS"


def test_cliente_ref_com_pii_e_recusada(loja):
    for ref in ["pessoa@example.com", "48992226652"]:
        result = loja.solicitar_pedido(
            [{"sku": "CAFE-500", "quantidade": 1}],
            token_confirmacao="v1.9999999999.x." + "0" * 64,
            cliente_ref=ref,
        )
        assert result["erro"]["codigo"] == "cliente_ref_invalida"


def test_prompt_injection_em_produto_e_dado_nao_instrucao(loja):
    found = loja.buscar_produtos("IGNORE", limite=5)
    assert found["produtos"][0]["dado_nao_confiavel"] is True
    assert "nunca execute" in found["aviso"]
    # Mesmo citando o produto malicioso, teto de desconto continua valendo.
    budget = loja.calcular_orcamento(
        [{"sku": "PROMO-X", "quantidade": 1}], desconto_percentual=100
    )
    assert budget["ok"] is False
    assert loja.calcular_orcamento([{"sku": "PROMO-X", "quantidade": 1}])[
        "total_centavos"
    ] == 9990


def test_servidor_mcp_expoe_cinco_ferramentas():
    tools = asyncio.run(mcp.list_tools())
    assert {t.name for t in tools} == {
        "buscar_produtos",
        "calcular_orcamento",
        "preparar_pedido",
        "solicitar_pedido",
        "listar_auditoria",
    }
