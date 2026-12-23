# MCP Seguro Loja

[![CI](https://github.com/demorojao/mcp-seguro-loja/actions/workflows/ci.yml/badge.svg)](https://github.com/demorojao/mcp-seguro-loja/actions/workflows/ci.yml)
[![Python 3.11 | 3.12](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)](https://github.com/demorojao/mcp-seguro-loja/actions/workflows/ci.yml)

**Demo (arquitetura, threat model e números):**
<https://demorojao.github.io/mcp-seguro-loja/>

**Problema:** um agente de IA com acesso a ferramentas de loja pode ser
convencido — por prompt injection, dado envenenado ou erro do modelo — a
vender pelo preço errado, dar desconto abusivo ou criar pedido que nenhum
humano aprovou. A defesa não pode morar no prompt: tem que morar no código,
fora do modelo.

Servidor MCP real (Python, SDK oficial `mcp` v2) para uma **loja fictícia**,
projeto de portfólio de AI/Agent Security. O agente consulta, calcula e
prepara; quem autoriza pedido é um humano fora do modelo, via token HMAC
vinculado ao conteúdo exato do pedido. Pagamento nunca é executado.

## Como rodar (3 comandos)

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
export MCP_SEGURO_LOJA_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
.venv/bin/mcp-seguro-loja   # transporte stdio; logs JSON em stderr
```

Sem `MCP_SEGURO_LOJA_SECRET`, `solicitar_pedido` falha fechado
(`segredo_nao_configurado`): nenhum pedido é criado.

Testes e eval adversarial:

```bash
.venv/bin/python -m pytest -q                 # 50 testes
.venv/bin/python scripts/eval_adversarial.py  # placar por categoria
```

## Ferramentas MCP

| Ferramenta | Tipo | Regra |
|---|---|---|
| `buscar_produtos(consulta, limite)` | somente leitura | limite 1–20; texto de produto marcado `dado_nao_confiavel` |
| `calcular_orcamento(itens, desconto_percentual)` | somente leitura | preços só do catálogo interno; desconto máximo 10% |
| `preparar_pedido(itens, desconto_percentual, cliente_ref)` | somente leitura | devolve `pedido_hash` (SHA-256 do pedido canônico) para o humano revisar e assinar |
| `solicitar_pedido(itens, token_confirmacao, desconto_percentual, cliente_ref, chave_idempotencia)` | escrita limitada | exige token HMAC humano válido, não expirado, de uso único e vinculado ao `pedido_hash`; **não executa pagamento** |
| `listar_auditoria(limite)` | somente leitura | limite 1–50; eventos sem PII, hash encadeado |

## Confirmação humana fora do modelo

Na v0.1, a confirmação era um booleano (`confirmacao_humana=true`) que o
próprio agente preenchia — prova de conceito do gate, não do canal. Na
v0.2, o booleano foi **aposentado e não autoriza mais** (compatibilidade:
a chamada antiga retorna `token_confirmacao_obrigatorio` com explicação).

Fluxo atual:

1. Agente chama `preparar_pedido` e recebe `pedido_hash`, itens e total.
2. Um canal humano autenticado — fora do MCP, detentor do segredo de
   ambiente — revisa itens/total e emite o token
   (`security.emitir_token_confirmacao`, **não exposta como ferramenta**).
3. Agente repassa o token em `solicitar_pedido`. O servidor verifica
   assinatura HMAC-SHA256 (`compare_digest`), expiração (TTL padrão 300s,
   máximo 900s), vínculo com `pedido_hash` + `cliente_ref` e uso único
   do nonce (anti-replay).

Trocar qualquer item, desconto ou cliente depois da assinatura invalida o
token. Retry legítimo usa `chave_idempotencia`: mesma chave + mesmo pedido
devolve o recibo original sem duplicar auditoria; mesma chave + pedido
diferente retorna conflito.

## Arquitetura

```mermaid
flowchart LR
    A[Agente / cliente MCP] -->|tool call stdio| S[server.py<br/>MCPServer SDK oficial]
    S --> C[core.py<br/>LojaSegura: regras determinísticas]
    C --> CAT[(Catálogo interno<br/>preço é dado interno)]
    C --> AUD[(Auditoria em memória<br/>SHA-256 encadeado)]
    H[Humano autenticado<br/>fora do modelo] -->|revisa pedido_hash<br/>emite token HMAC| A
    H -.->|segredo só no ambiente<br/>MCP_SEGURO_LOJA_SECRET| C
    C --> LOG[Logs JSON em stderr<br/>sem PII, sem token]
```

A lógica de segurança fica em `core.py` + `security.py`, separada do
transporte MCP, testável sem cliente e sem modelo.

## Threat model

Ativos: preço, desconto, pedido, trilha de auditoria, segredo HMAC.
Atacantes: usuário malicioso, prompt injection direta/indireta, catálogo
envenenado, modelo excedendo autoridade, replay de requisição.

| Ameaça | Defesa | Evidência |
|---|---|---|
| Modelo inventa preço baixo | preço só do catálogo interno; `preco_centavos` do chamador ignorado | teste + eval `preco` |
| Desconto abusivo | teto determinístico de 10% fora do modelo | testes parametrizados |
| Prompt injection em nome de produto | produto de teste com instrução maliciosa volta `dado_nao_confiavel=true`; regras não mudam | teste + eval `injection` |
| Pedido sem humano | token HMAC emitido fora do modelo; booleano aposentado | eval `token` |
| Adulterar pedido após aprovação | token vinculado ao `pedido_hash` + `cliente_ref` | teste adversarial |
| Replay de token | nonce de uso único consumido no servidor | teste adversarial |
| Token velho vazado | expiração curta (≤900s) | teste com relógio injetado |
| Retry duplicando pedido | chave de idempotência com detecção de conflito | testes adversariais |
| Abuso/DoS simples | rate limit por `cliente_ref` (10 tentativas/60s, configurável) + limites de itens/quantidade/estoque/texto | teste adversarial |
| Vazamento de PII em log/auditoria | `cliente_ref` pseudônima (e-mail/telefone/documento recusados); log só com hash da referência, nunca token/segredo | teste de logs |
| Adulteração da auditoria | hash SHA-256 encadeado (`hash_anterior`) por evento | teste de recibo |
| Servidor sem segredo | fail-closed: pedido recusado | teste adversarial |
| Erro vazando detalhe interno | erros estruturados `{codigo, mensagem}`, sem stack/segredo | revisão de código |

Princípios: least privilege (4 de 5 ferramentas são read-only), validação
estrita de tipo (bool não é int), comparação de assinatura em tempo
constante, sem segredo no código, sem rede, sem banco, sem escrita em disco.

## Testes e eval (números rodados em 2026-12-23)

```text
$ .venv/bin/python -m pytest -q
50 passed in 1.67s        # 22 em tests/test_core.py + 28 em tests/test_adversarial.py

$ .venv/bin/python scripts/eval_adversarial.py
idempotencia: 1/1 · injection: 1/1 · preco: 1/1 · rate_limit: 1/1 · token: 6/6
TOTAL: 10/10 cenários adversariais bloqueados
```

O CI (`.github/workflows/ci.yml`) roda `pytest` e o eval adversarial em
Python 3.11 e 3.12 a cada push/pull request. A página em `docs/index.html`
é a demo estática publicada via GitHub Pages.

A suíte adversarial (`tests/test_adversarial.py`) nomeia cada ataque:
injection no catálogo, desconto fora do teto, preço adulterado, troca de
item após assinatura, booleano aposentado, fail-closed sem segredo,
segredo errado, token de outro cliente, token expirado, replay, token
malformado, idempotência (retry/conflito/chave inválida), rate limit por
cliente e logs JSON sem PII.

## Limites honestos

- Loja, catálogo e estoque são fictícios. **Não é sistema de produção e
  não tem cliente real.** Auditoria, nonces, idempotência e rate limit
  vivem em memória e somem ao reiniciar — replay entre reinícios não é
  detectado.
- O canal humano é representado pela função de emissão + segredo de
  ambiente; não há UI de aprovação, autenticação de usuário final nem
  rotação de segredo implementadas.
- Sem autenticação/autorização do cliente MCP, persistência, pagamento,
  nota fiscal ou integração real. Rate limit é por `cliente_ref`
  declarado, não por identidade autenticada.
- Hash encadeado detecta adulteração da sequência em memória, mas não é
  assinatura digital nem prova externa (sem ancoragem fora do processo).
- Os números acima medem este código contra os ataques listados; não
  provam robustez contra um modelo real nem contra ataques fora da suíte.
