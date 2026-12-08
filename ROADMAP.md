# ATL4SVULN — Roadmap

Cada item lista **benefício**, **impacto** e **complexidade** para o dono da
suíte priorizar. A complexidade é relativa à base de código atual em Bash + jq.
Itens marcados com ✅ já foram entregues na v1.1.0.

---

## v1.1 — Performance e profundidade de inteligência (curto prazo)

| # | Item | Benefício | Impacto | Complexidade |
|---|------|---------|--------|------------|
| 1 | **Engines paralelas** (`xargs -P` / workers limitados por engine) | Grande redução de tempo de parede em superfícies grandes | Alto | Média |
| 2 | ✅ **jq único em streaming por engine** (fim dos spawns de `jq` por linha) | Parsing 5–20× mais rápido em escala | Alto | Baixa |
| 3 | ✅ **Ingestão de EPSS** junto da KEV (CVSS ainda pendente) | Priorização reflete a probabilidade real de exploração | Alto | Média |
| 4 | **Extração de parâmetros via OpenAPI** (gerar sugestões de IDOR/mass-assignment/SSRF a partir dos specs Swagger) | Sugestões de teste de qualidade muito maior | Alto | Média |
| 5 | ✅ **Arquivo de baseline / accepted-risk** (`.atl4s-baseline`) | Cada run mostra apenas risco *novo* | Alto | Baixa |
| 6 | **Integração com Dalfox** para parâmetros de XSS refletido (apenas Suspected) | Cobre uma lacuna em relação ao Nuclei | Médio | Baixa |
| 7 | **Governador de taxa/escopo** (`--max-rps`, `--scope-file`) compartilhado com o ATL4SAPP | Varredura mais segura e alinhada a políticas | Médio | Baixa |

**Tema:** deixar rápido e afiar a inteligência, sem mudar o modelo.

---

## v1.2 — Correlação mais esperta e verificação segura

| # | Item | Benefício | Impacto | Complexidade |
|---|------|---------|--------|------------|
| 1 | **DSL de regras de correlação** (regras YAML carregadas em runtime) | Analistas adicionam regras sem editar Bash | Alto | Média |
| 2 | **Verificação ativa opt-in** (`--verify`, com gate de escopo): canário SSRF, follow de open-redirect, sonda de JWT `alg=none` | Promove um *subconjunto* de Suspected → Confirmed com prova | Alto | Alta |
| 3 | **Manifesto de evidência por achado** (chaveado por hash do alvo) | Vínculo confiável de evidência/screenshot entre CDNs | Médio | Média |
| 4 | ✅ **Relatório HTML interativo** (todos os achados, filtro/busca no cliente) | Triagem do analista em um único arquivo | Alto | Média |
| 5 | **Checagens profundas de GraphQL** (matriz de autorização de campos ciente do schema) | Cobertura real de GraphQL, não só a flag de introspection | Médio | Alta |
| 6 | **Validação de segredos** (verificar, com segurança, se chaves vazadas estão ativas) | Reduz drasticamente os FPs de segredos | Alto | Média |

**Tema:** mover a fronteira Suspected/Confirmed com *evidência*, com cuidado.

---

## v2.0 — Plataforma e escala

| # | Item | Benefício | Impacto | Complexidade |
|---|------|---------|--------|------------|
| 1 | **Índice SQLite** construído a partir do JSONL (consultas entre projetos, tendências) | "Todo achado KEV em todos os engagements" em uma consulta | Alto | Média |
| 2 | **Modo contínuo** (`--continuous`, alertas guiados por diff) alinhado ao ATL4SAPP | Postura de monitoramento, não disparo único | Alto | Média |
| 3 | **Hooks de notificação** (Slack/Jira/webhook) em novo Confirmed/KEV | Fecha o ciclo com humanos/ticketing | Médio | Baixa |
| 4 | **Contrato de hand-off do ATL4SREPORT** (schema estável + gerador de resumo executivo) | Relatório limpo em nível de suíte | Alto | Média |
| 5 | **API de plugin para engines** (`lib/engines/*.sh` plug-and-play com manifesto) | Engines de terceiros/comunidade sem mexer no core | Médio | Média |
| 6 | **Core opcional em Go/Python** para o caminho quente (parsing/correlação) mantendo a UX em Bash | Teto de performance removido | Alto | Alta |
| 7 | **Scoring de risco v2** (criticidade do ativo × explorabilidade × exposição) | Priorização alinhada ao negócio | Alto | Alta |

**Tema:** de ferramenta por engagement a plataforma de risco de toda a suíte.

---

## Princípios norteadores (todas as versões)

1. **Menos achados, porém melhores.** Toda feature precisa reduzir ruído ou
   aumentar sinal.
2. **Nunca promover automaticamente sem evidência.** A linha Confirmed/Suspected
   é sagrada; a verificação precisa ser explícita e com gate de escopo.
3. **Contrato de dados acima de acoplamento de código.** Os módulos se integram
   por `atl4s.project` + JSONL, não por bibliotecas compartilhadas.
4. **Seguro por construção.** Novas engines herdam execução só por argv, guardas
   de caminho e logging redatado.
