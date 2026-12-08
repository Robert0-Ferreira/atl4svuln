# Changelog — ATL4SVULN

Todas as mudanças relevantes deste módulo são documentadas aqui.
Formato baseado no *Keep a Changelog*; a suíte usa versionamento semântico
alinhado ao ATL4SDNS e ao ATL4SAPP.

## [1.1.0] — 2026-12-05

Triagem, priorização e performance.

### Adicionado
- **Baseline / accepted-risk**: `--baseline FILE` suprime findings já triados
  (por `dedup_key`); `--save-baseline` grava as chaves atuais em
  `<projeto>/.atl4s-baseline`. Cada run passa a destacar apenas risco **novo**.
  Suprimidos vão para `suppressed.jsonl` e saem das contagens do dashboard.
- **Relatório HTML interativo** (`findings.html`): tabela filtrável e ordenável
  (prioridade, severidade, confiança, KEV, categoria, app) com busca — gerado
  junto do dashboard em `--html`.
- **EPSS** (FIRST.org): baixado no `--update` (cache `intel/epss.csv`) e somado
  ao score de `priority`; offline-safe (ignora se não houver cache).

### Alterado
- **Parser do Nuclei** reescrito para uma única extração `jq` por match
  (antes ~8 chamadas/linha) — bem mais rápido em superfícies grandes.
- `priority` agora inclui o componente EPSS (severidade + confiança + KEV +
  categoria + EPSS).

## [1.0.0] — 2026-12-02

Primeira versão do terceiro módulo da Atlas Security Suite.

### Adicionado
- **Banner da suíte**: planeta + wordmark ATL4S (ANSI Shadow) + linha de nós do
  escudo + tag do módulo (**A T L 4 S V U L N · Vulnerability Intelligence**),
  na cor vermelha do módulo (`ATL4S_COLOR` padrão 196). Revela de cima para
  baixo e depois fica estático.
- **`--self-update`**: puxa o framework do GitHub (`ATL4SVULN_REPO`) e reinstala
  em `/opt`, alinhado ao resto da suíte.
- **Modelo de projeto workspace-agnóstico** (`--project` / `--workspace` /
  `$ATL4S_WORKSPACE` / `atl4s.project`), igual ao ATL4SDNS e ao ATL4SAPP. Sem
  caminhos fixos.
- **Intake da superfície** dos artefatos do ATL4SDNS/ATL4SAPP: `alive`, `urls`,
  `paths`, `params`, `api`, `graphql`, `swagger`, `js`, `files`,
  `technologies`, `discovered-subs`, `all-assets`, `all-urls`, `all-api`,
  `all-files`.
- **Engine principal Nuclei** com escopo por categoria e seleção de tags
  **orientada por tecnologia**, guiada pelo `technologies.txt`.
- Engines de descoberta: **segredos** (gitleaks / trufflehog / SecretFinder),
  **segurança de API** (exposição de Swagger/OpenAPI, APIs admin/debug),
  **GraphQL** (introspection / GraphiQL / batching), **cloud** (buckets públicos
  S3 / Azure / GCS), **screenshots** (GoWitness).
- **Modelo de achados de dois eixos**: severidade × confiança.
- **Deduplicação** em um único achado consolidado por problema (ferramentas,
  evidências, referências e CVEs mesclados).
- **Rede de segurança na classificação**: IDOR / SSRF / Open Redirect / bypass
  de autenticação / lógica de negócio / mass-assignment / sessão nunca são
  promovidos a *Confirmed* sem evidência objetiva.
- **Motor de correlação** (ex.: Swagger + Spring Boot + Actuator → Confirmed/
  High; GraphQL + Introspection → Confirmed; JWT + Admin API → Suspected).
- **Inteligência de ameaças**: correlação com a CISA KEV + score de prioridade.
- Camada de **sugestões de teste** com detecção de cenários (IDOR, abuso de JWT,
  SSRF, open redirect, sequestro de sessão, abuso de upload, abuso de
  GraphQL/Swagger, …).
- **Isolamento por aplicação** de achados/evidências/screenshots/sugestões.
- **Histórico de runs** com symlink `latest/` e deltas em `new-findings.jsonl`.
- **Dashboards**: por app e consolidado `summary.json` + `summary.html`.
- **Exportações**: `--json`, `--csv`, `--html`.
- **Manutenção**: `--check`, `--install-deps`, `--update`, `dashboard`.
- **Identidade visual**: planeta Atlas compartilhado; estático após a animação
  de abertura.
- Endurecimento: sem `eval`, chamada de ferramentas apenas via argv, guardas
  anti path-traversal, escritas atômicas e log de segredos redatado.

### Limitações conhecidas
- A exploração ativa está intencionalmente fora de escopo (daí a separação
  Confirmed/Suspected). Integração com Dalfox e verificação ativa estão
  planejadas (veja `ROADMAP.md`).
- O enriquecimento NVD/MITRE é, por ora, em nível de link; a ingestão completa
  de CVSS está no roadmap (o EPSS já foi incorporado na v1.1.0).
