# ATL4SVULN — Roadmap

Each item lists **benefit**, **impact** and **complexity** so the suite owner
can prioritize. Complexity is relative to the current Bash + jq codebase.

---

## v1.1 — Performance & intel depth (near term)

| # | Item | Benefit | Impact | Complexity |
|---|------|---------|--------|------------|
| 1 | **Parallel engines** (`xargs -P` / bounded workers per engine) | Big wall-clock reduction on large surfaces | High | Medium |
| 2 | **Single streaming jq per engine** (stop per-line `jq` spawns) | 5–20× faster parsing at scale | High | Low |
| 3 | **EPSS + CVSS ingestion** alongside KEV | Prioritization reflects real-world exploit likelihood | High | Medium |
| 4 | **OpenAPI-driven parameter extraction** (drive IDOR/mass-assignment/SSRF suggestions from swagger specs) | Much higher-quality test suggestions | High | Medium |
| 5 | **Baseline / accept-risk file** (`.atl4s-baseline`) | Each run surfaces only *new* risk | High | Low |
| 6 | **Dalfox integration** for reflected-XSS parameters (Suspected only) | Covers a gap vs. Nuclei | Medium | Low |
| 7 | **Rate/scope governor** (`--max-rps`, `--scope-file`) shared with ATL4SAPP | Safer, policy-aligned scanning | Medium | Low |

**Theme:** make it fast and make the intel sharper, without changing the model.

---

## v1.2 — Smarter correlation & safe verification

| # | Item | Benefit | Impact | Complexity |
|---|------|---------|--------|------------|
| 1 | **Correlation rule DSL** (YAML rules loaded at runtime) | Analysts add rules without editing Bash | High | Medium |
| 2 | **Opt-in active verification** (`--verify`, scope-gated): SSRF canary, open-redirect follow, JWT `alg=none` probe | Promotes a *subset* of Suspected → Confirmed with proof | High | High |
| 3 | **Per-finding evidence manifest** (target-hash keyed) | Reliable evidence/screenshot linkage across CDNs | Medium | Medium |
| 4 | **Interactive HTML report** (all findings, client-side filter/search, evidence preview) | Analyst triage in one file | High | Medium |
| 5 | **GraphQL deep checks** (schema-aware field authz matrix) | Real GraphQL coverage, not just introspection flag | Medium | High |
| 6 | **Secret validation** (verify leaked keys are live, safely) | Cuts secret FPs dramatically | High | Medium |

**Theme:** move the Suspected/Confirmed boundary with *evidence*, carefully.

---

## v2.0 — Platform & scale

| # | Item | Benefit | Impact | Complexity |
|---|------|---------|--------|------------|
| 1 | **SQLite index** built from the JSONL (cross-project queries, trends) | "Every KEV finding across all engagements" in one query | High | Medium |
| 2 | **Continuous mode** (`--continuous`, diff-driven alerts) aligned with ATL4SAPP | Monitoring posture, not one-shot | High | Medium |
| 3 | **Notifier hooks** (Slack/Jira/webhook) on new Confirmed/KEV | Closes the loop to humans/ticketing | Medium | Low |
| 4 | **ATL4SREPORT hand-off contract** (stable schema + exec summary generator) | Clean suite-level reporting | High | Medium |
| 5 | **Plugin API for engines** (drop-in `lib/engines/*.sh` with a manifest) | Community/third-party engines without core changes | Medium | Medium |
| 6 | **Optional Go/Python core** for the hot path (parsing/correlation) while keeping the Bash UX | Performance ceiling lifted | High | High |
| 7 | **Risk scoring v2** (asset criticality × exploitability × exposure) | Business-aligned prioritization | High | High |

**Theme:** from a per-engagement tool to a suite-wide risk platform.

---

## Guiding principles (all versions)

1. **Fewer, better findings.** Every feature must reduce noise or raise signal.
2. **Never auto-promote without evidence.** The Confirmed/Suspected line is
   sacred; verification must be explicit and scope-gated.
3. **Data contract over code coupling.** Modules integrate through
   `atl4s.project` + JSONL, not shared libraries.
4. **Safe by construction.** New engines inherit argv-only execution, path
   guards and redacted logging.
