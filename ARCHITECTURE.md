# ATL4SVULN — Architecture & Critical Analysis

*Written from the perspective of an offensive-security / ASM architect
reviewing the module as built, not just as specified.*

---

## 1. Design in one page

ATL4SVULN is a **pipeline of small, single-responsibility Bash modules**
coordinated by one orchestrator (`atl4svuln.sh`). Data — not control — is the
integration contract: every engine emits **raw findings** as JSONL, and the
intelligence layer transforms that stream.

```
intake → engines(emit raw) → dedup → classify → correlate → threat-intel
       → test-suggestions → screenshots → distribute(per-app) → dashboard/export
```

Key decisions:

- **jq as the data plane.** Findings are JSON end-to-end. This keeps the
  engines dumb (just emit) and the intelligence declarative (jq transforms),
  which is far more maintainable than string-munging in Bash.
- **Scan once, attribute per app.** The surface is scanned as a whole (Nuclei
  is far more efficient batched), then findings are *distributed* to
  `apps/<host>/…` by the host of each finding's target. This satisfies
  "never mix applications" without N× rescans.
- **Two orthogonal axes.** Severity and confidence are independent. This is the
  single most important modelling choice: it lets us be loud about *impact*
  while staying honest about *proof*.
- **Staging vs. published.** Heavy raw tool output lives in `.staging/<ts>/`
  and is pruned unless `--preserve`; only clean, per-app results are kept.

---

## 2. What the design does well

- **False-positive pressure is structural, not cosmetic.** The no-auto-promote
  policy is enforced in `classify.sh` as a safety net *independent* of what an
  engine claims, so a future noisy engine cannot silently inflate Confirmed.
- **Deduplication is identity-based** (`app + target + template + title`),
  excluding category on purpose, so cross-tool detections of one issue
  collapse into one finding with merged provenance.
- **Prioritization is actionable**: severity + confidence + KEV + category
  weighting yields a single `priority` integer that survives export to CSV and
  feeds triage directly.
- **Graceful degradation**: every external tool is optional; missing tools log
  a warning and are skipped. The tool is useful even with only `jq`+`curl`.
- **Safety of the tool itself** is treated as a first-class requirement
  (argv-only execution, no `eval`, path guards, atomic writes).

---

## 3. Limitations & blind spots (honest list)

1. **Bash concurrency ceiling.** Engines run sequentially. Nuclei parallelises
   internally, but secrets/API/GraphQL/cloud loops are serial and curl-bound.
   For large surfaces this is the main latency source. → *Roadmap v1.1: bounded
   `xargs -P` fan-out per engine.*
2. **jq per-line spawning.** `nuclei_parse` shells out to `jq` once per match.
   Correct but slow at 10k+ matches. → *Roadmap v1.1: single streaming jq
   program per engine.*
3. **Evidence linking is host-based for screenshots.** Captures are matched to
   apps by hostname substring; a CDN/shared-host target can mis-bucket. →
   *Roadmap v1.2: per-finding evidence manifest keyed by target hash.*
4. **Threat intel is KEV + NVD-link only.** No CVSS vector, no EPSS, no vendor
   advisory recency. Prioritization would sharpen a lot with EPSS. → *Roadmap
   v1.1.*
5. **No active verification.** By design, but it means Suspected findings stay
   Suspected forever without a human. A *safe*, opt-in verifier (e.g. Dalfox
   for reflected XSS, a bounded SSRF canary) could promote a subset. →
   *Roadmap v1.2, behind an explicit `--verify` flag and scope gate.*
6. **Correlation rules are hand-coded.** Powerful but finite. A small rule DSL
   (YAML) would let analysts add rules without touching Bash. → *Roadmap v1.2.*
7. **State is files, not a database.** Great for portability and git, weaker
   for cross-project queries ("every KEV finding across all engagements"). →
   *Roadmap v2.0: optional SQLite index built from the JSONL.*
8. **Parameter parsing for test-suggestions is URL-query based.** Body/JSON
   params and path parameters (`/users/{id}`) are only partially covered. →
   *Roadmap v1.1: path-template + OpenAPI-driven parameter extraction.*

---

## 4. False-positive reduction — how, concretely

- **Confidence gate**: engines must earn *Confirmed* with objective evidence
  (a served document, a returned schema, a listable bucket). Fuzz/DAST Nuclei
  templates are forced to *Suspected*.
- **No-auto-promote vocabulary**: a denylist clamps the classic
  authorization/logic classes to Suspected regardless of engine claims.
- **Deduplication**: removes the most common "FP" complaint — the same issue
  reported five times by five tools.
- **Correlation as corroboration**: a Suspected signal plus an independent
  corroborating signal is what *earns* a Confirmed correlated finding, rather
  than any single tool's say-so.

Future: a **baseline/accept-risk** file (`.atl4s-baseline`) to suppress
previously-triaged findings so each run surfaces only *new* risk (the
`new-findings.jsonl` delta already lays the groundwork).

---

## 5. UX & reporting

- Consistent suite logging (human + JSONL event stream per run).
- `summary.html` is self-contained, dark-themed, accessible severity palette,
  no external assets — openable from an air-gapped box.
- `latest/` symlink + per-run history make "what changed?" a first-class view.

Opportunities: a single-file HTML that embeds *all* findings (not just
tallies) with client-side filtering; and an ATL4SREPORT hand-off format
(the JSONL is already report-ready).

---

## 6. Suite-level view

ATL4SVULN deliberately consumes, never re-discovers. It assumes:

- ATL4SDNS owns hosts/DNS/HTTP liveness.
- ATL4SAPP owns URLs/APIs/JS/technologies.
- ATL4SVULN owns risk intelligence.
- ATL4SREPORT (future) owns narrative/exec reporting and should consume
  `export/findings.json` + per-app `summary.json` directly.

The shared `atl4s.project` descriptor is the contract that lets the modules
compose without shared code. Keeping that contract small and stable is the
most important long-term architectural guardrail.
