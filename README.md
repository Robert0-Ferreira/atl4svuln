# ATL4SVULN

**Atlas Security Suite — Módulo 3**
*Descoberta, correlação e priorização inteligente de vulnerabilidades.*

O ATL4SVULN **não** é um wrapper do Nuclei. É uma camada de inteligência que
consome a superfície de ataque mapeada pelo resto da suíte e responde a uma
única pergunta:

> **Dentro de toda a superfície descoberta, quais riscos realmente merecem atenção?**

Ele prioriza **menos achados, porém melhores** em vez de ruído, e traça uma
linha rígida entre o que é **CONFIRMED** (evidência objetiva) e o que é
**SUSPECTED** (uma hipótese que vale testar).

```
ATL4SDNS  ──►  ATL4SAPP  ──►  ATL4SVULN  ──►  (ATL4SREPORT)
 hosts/DNS     urls/apis/js    achados &         relatórios
               tecnologias     inteligência
```

> ⚠️ **Uso somente autorizado.** O ATL4SVULN orquestra ferramentas de segurança
> open-source para avaliações que você tem permissão de executar. Escaneie
> apenas ativos próprios ou com autorização escrita explícita.

---

## Destaques

- **Consome os artefatos da suíte** — `alive.txt`, `urls.txt`, `api.txt`,
  `swagger.txt`, `graphql.txt`, `technologies.txt`, `all-*.txt`, … — sem
  caminhos fixos.
- **Varredura orientada por tecnologia** — stacks detectados (Grafana, Spring
  Boot, Keycloak, Jenkins, WordPress, …) direcionam conjuntos de tags focados
  do Nuclei em vez de toda a árvore de templates.
- **Dois eixos independentes** em cada achado: **severidade**
  (critical/high/medium/low/info) × **confiança** (confirmed/suspected).
- **Deduplicação** — o mesmo problema visto por Nuclei + httpx + SecretFinder
  vira **um** achado consolidado, listando todas as ferramentas, evidências,
  referências e CVEs mesclados.
- **Motor de correlação** — regras de cruzamento de sinais (ex.: *Swagger +
  Spring Boot + Actuator → Confirmed/High*).
- **Inteligência de ameaças** — os CVEs são cruzados com a **CISA KEV** e com o
  **EPSS** (probabilidade de exploração); cada achado recebe um **score de
  prioridade** para você triar o que importa agora.
- **Baseline / accepted-risk** — registra o que já foi triado e, nos próximos
  runs, destaca apenas o **risco novo**.
- **Sugestões de teste** — uma camada *acima* dos achados que propõe testes
  manuais concretos (IDOR, abuso de JWT, SSRF, open redirect, sessão, upload,
  abuso de GraphQL/Swagger, …).
- **Sem promoção automática** de IDOR / SSRF / Open Redirect / bypass de
  autenticação / lógica de negócio para *Confirmed* sem evidência objetiva.
- **Isolamento por aplicação** — achados, evidências, screenshots e sugestões
  nunca se misturam entre apps.
- **Dashboards e exportações** — `summary.json` + `summary.html`, relatório
  interativo `findings.html` (busca, filtros e ordenação) e `--json` /
  `--csv` / `--html`.

---

## Instalação

```bash
sudo ./install.sh                 # -> /opt/atl4svuln + /usr/local/bin/atl4svuln
sudo ./install.sh --with-deps     # também tenta instalar as ferramentas
atl4svuln --check                 # verifica o ambiente
atl4svuln --install-deps          # instalação best-effort (precisa de Go p/ as ferramentas PD)
```

Atualização:

```bash
atl4svuln --update                # atualiza CISA KEV + EPSS + templates do Nuclei
sudo atl4svuln --self-update      # puxa o framework do GitHub e reinstala em /opt
```

Desinstalação:

```bash
sudo ./uninstall.sh               # remove o programa + symlink
sudo ./uninstall.sh --purge       # também remove ~/.atl4svuln (logs/intel)
```

### Dependências

| Ferramenta | Papel | Dica de instalação |
|------|------|--------------|
| `jq` | **obrigatória** | `apt/brew install jq` |
| `curl` | **obrigatória** | `apt/brew install curl` |
| `nuclei` | engine principal | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| `httpx` | sondagem | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| `gowitness` | screenshots | `go install github.com/sensepost/gowitness@latest` |
| `gitleaks` | segredos | `go install github.com/gitleaks/gitleaks/v8@latest` |
| `trufflehog` | segredos | `trufflesecurity/trufflehog` |
| `dalfox` | XSS | `go install github.com/hahwul/dalfox/v2@latest` |

Ferramentas opcionais ausentes são ignoradas com elegância — o ATL4SVULN roda mesmo assim.

---

## Workspace (agnóstico — idêntico ao ATL4SDNS/ATL4SAPP)

Ordem de resolução:

1. `--project DIR`
2. `--workspace DIR` → projeto = `DIR/<nome>`
3. `$ATL4S_WORKSPACE` → projeto = `$ATL4S_WORKSPACE/<nome>`
4. `./atl4s.project` presente → o diretório atual é o projeto
5. fallback → `./atl4s-workspace/<nome>`

Um projeto é marcado pelo descritor `atl4s.project`. O ATL4SDNS e o ATL4SAPP
gravam seus artefatos no mesmo projeto; o ATL4SVULN lê de lá (adicione mais com
`--input-dir`).

---

## Uso

```bash
# Escaneia a superfície já mapeada no projeto atual
atl4svuln --project ./engagements/acme --profile normal --html

# Varredura profunda + exportações
atl4svuln --project ./engagements/acme -p deep --json --csv --html

# Escaneia um alvo único explícito (semeia a superfície)
atl4svuln -u https://portal.example.com --only-input --passive

# Triagem accepted-risk
atl4svuln --project ./engagements/acme --save-baseline
atl4svuln --project ./engagements/acme --baseline ./engagements/acme/.atl4s-baseline --html

# Manutenção
atl4svuln --check
atl4svuln --update          # atualiza CISA KEV + EPSS + templates do Nuclei
atl4svuln dashboard         # reconstrói apenas o dashboard consolidado
```

### Perfis

| Perfil | Escopo do Nuclei | Ajuste | Uso |
|---------|--------------|--------|-----|
| `light` | exposure, misconfig | leve | varredura rápida / alvos frágeis |
| `normal` | + cve, tech, default-login | equilibrado | padrão |
| `aggressive` | + takeover, config | rápido | avaliação com tempo limitado |
| `deep` | conjunto completo de templates | rápido + screenshots-all | revisão minuciosa |

`--passive` desativa a sondagem ativa de HTTP/GraphQL (o Nuclei ainda roda).
`--preserve` mantém os artefatos de staging/raw para fins forenses.

---

## Estrutura de saída

```
<projeto>/atl4svuln/
├── apps/
│   └── portal.example.com/
│       ├── runs/<timestamp>/
│       │   ├── findings/
│       │   │   ├── confirmed/{critical,high,medium,low,info}/<id>.json
│       │   │   └── suspected/{critical,high,medium,low,info}/<id>.json
│       │   ├── test-suggestions/   (suggestions.jsonl + *.md por cenário)
│       │   ├── evidence/
│       │   ├── screenshots/
│       │   ├── findings.jsonl
│       │   ├── new-findings.jsonl  (delta vs. run anterior)
│       │   └── summary.json
│       └── latest -> runs/<timestamp>
├── intel/                  (cache da CISA KEV + EPSS, etc.)
├── export/                 (findings.json / findings.csv)
├── summary.json            (visão consolidada do projeto)
├── summary.html            (dashboard)
└── findings.html           (relatório interativo)
```

### O modelo de achados

```json
{
  "id": "…", "app": "portal.example.com",
  "title": "Spring Boot Heapdump", "category": "cve",
  "severity": "high", "confidence": "confirmed",
  "target": "https://…/actuator/heapdump",
  "tools": ["nuclei","httpx"],
  "evidence": ["evidence/…"], "cve": ["CVE-2021-21234"],
  "kev": true, "epss": 0.974, "priority": 100,
  "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-21234"],
  "tags": ["cve","springboot"], "detections": 2
}
```

**CONFIRMED** = sustentado por evidência objetiva (Swagger servido, bucket
listável, introspection retornou schema, segredo visível, heapdump acessível).
**SUSPECTED** = indicadores fortes sem prova de exploração (possível IDOR,
SSRF, abuso de JWT, …). Esses **nunca** são promovidos automaticamente.

---

## Segurança da própria ferramenta

Sem `eval`, sem `source` de entrada não confiável, sem construção de comando por
string de shell (toda ferramenta externa é chamada via um array `argv`
explícito), guardas anti path-traversal em todas as escritas no workspace,
escritas atômicas e log de segredos redatado.

Veja `ARQUITETURA.md` para a análise crítica de design e `ROADMAP.md` para o
plano v1.1 / v1.2 / v2.0.
