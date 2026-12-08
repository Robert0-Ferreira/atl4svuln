# Changelog — ATL4SVULN

All notable changes to this module are documented here.
Format based on *Keep a Changelog*; the suite uses semantic-ish versioning
aligned with ATL4SDNS and ATL4SAPP.

## [1.1.0] — 2026-12-05

Triagem, priorização e performance.

### Added
- **Baseline / accepted-risk**: `--baseline FILE` suprime findings já triados
  (por `dedup_key`); `--save-baseline` grava as chaves atuais em
  `<project>/.atl4s-baseline`. Cada run passa a destacar apenas risco **novo**.
  Suprimidos vão para `suppressed.jsonl` e saem das contagens do dashboard.
- **Relatório HTML interativo** (`findings.html`): tabela filtrável e ordenável
  (prioridade, severidade, confiança, KEV, categoria, app) com busca — gerado
  junto do dashboard em `--html`.
- **EPSS** (FIRST.org): baixado no `--update` (cache `intel/epss.csv`) e somado
  ao score de `priority`; offline-safe (ignora se não houver cache).

### Changed
- **Parser do Nuclei** reescrito para uma única extração `jq` por match
  (antes ~8 chamadas/linha) — bem mais rápido em superfícies grandes.
- `priority` agora inclui o componente EPSS (severidade + confiança + KEV +
  categoria + EPSS).

## [1.0.0] — 2026-12-02

First release of the third Atlas Security Suite module.

### Added
- **Suite banner**: globe + ATL4S wordmark (ANSI Shadow) + shield node line +
  module tag (**A T L 4 S V U L N · Vulnerability Intelligence**), in the module
  color red (`ATL4S_COLOR` default 196). Reveals top-down, then stays static.
- **`--self-update`**: pulls the framework from GitHub
  (`ATL4SVULN_REPO`) and reinstalls to `/opt`, aligned with the rest of the suite.
- **Workspace-agnostic** project model (`--project` / `--workspace` /
  `$ATL4S_WORKSPACE` / `atl4s.project`), matching ATL4SDNS v1.1 and
  ATL4SAPP v1.1. No fixed paths.
- **Surface intake** of ATL4SDNS/ATL4SAPP artifacts: `alive`, `urls`, `paths`,
  `params`, `api`, `graphql`, `swagger`, `js`, `files`, `technologies`,
  `discovered-subs`, `all-assets`, `all-urls`, `all-api`, `all-files`.
- **Nuclei core engine** with category scoping and **technology-aware** tag
  selection driven by `technologies.txt`.
- Discovery engines: **secrets** (gitleaks / trufflehog / SecretFinder),
  **API security** (Swagger/OpenAPI exposure, admin/debug APIs), **GraphQL**
  (introspection / GraphiQL / batching), **cloud** (S3 / Azure / GCS public
  buckets), **screenshots** (GoWitness).
- **Two-axis finding model**: severity × confidence.
- **Deduplication** into a single consolidated finding per issue (tools,
  evidence, references, CVEs merged).
- **Classification safety net**: IDOR / SSRF / Open Redirect / Auth-bypass /
  Business-logic / Mass-assignment / Session issues are never auto-promoted to
  *Confirmed* without objective evidence.
- **Correlation engine** (e.g. Swagger + Spring Boot + Actuator → Confirmed/
  High; GraphQL + Introspection → Confirmed; JWT + Admin API → Suspected).
- **Threat intelligence**: CISA KEV correlation + priority scoring.
- **Test suggestions** layer with scenario detection (IDOR, JWT abuse, SSRF,
  open redirect, session hijacking, upload abuse, GraphQL/Swagger abuse, …).
- **Per-application isolation** of findings/evidence/screenshots/suggestions.
- **Run history** with `latest/` symlink and `new-findings.jsonl` deltas.
- **Dashboards**: per-app and consolidated `summary.json` + `summary.html`.
- **Exports**: `--json`, `--csv`, `--html`.
- **Maintenance**: `--check`, `--install-deps`, `--update`, `dashboard`.
- **Branding**: shared Atlas planet; static after the intro animation.
- Hardening: no `eval`, argv-only tool invocation, path-traversal guards,
  atomic writes, redacted secret logging.

### Known limitations
- Active exploitation is intentionally out of scope (hence the
  Confirmed/Suspected split). Dalfox integration and active verification are
  planned (see `ROADMAP.md`).
- NVD/MITRE enrichment is currently link-level; full CVSS/EPSS ingestion is on
  the v1.1 roadmap.
