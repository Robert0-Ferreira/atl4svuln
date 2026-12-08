# ATL4SVULN

**Atlas Security Suite — Module 3**
*Intelligent vulnerability discovery, correlation & prioritization.*

ATL4SVULN is **not** a Nuclei wrapper. It is an intelligence layer that
consumes the attack surface mapped by the rest of the suite and answers one
question:

> **Within the entire discovered surface, which risks actually deserve attention?**

It favours **fewer, better findings** over noise, and it draws a hard line
between what is **CONFIRMED** (objective evidence) and what is **SUSPECTED**
(a hypothesis worth testing).

```
ATL4SDNS  ──►  ATL4SAPP  ──►  ATL4SVULN  ──►  (ATL4SREPORT)
 hosts/DNS     urls/apis/js    findings &        reporting
               technologies    intelligence
```

> ⚠️ **Authorized use only.** ATL4SVULN orchestrates open-source security
> tooling for assessments you are permitted to run. Scan only assets you own
> or have explicit written permission to test.

---

## Highlights

- **Consumes the suite's artifacts** — `alive.txt`, `urls.txt`, `api.txt`,
  `swagger.txt`, `graphql.txt`, `technologies.txt`, `all-*.txt`, … — with no
  fixed paths.
- **Technology-aware scanning** — detected stacks (Grafana, Spring Boot,
  Keycloak, Jenkins, WordPress, …) drive focused Nuclei tag sets instead of
  the whole template tree.
- **Two independent axes** on every finding: **severity**
  (critical/high/medium/low/info) × **confidence** (confirmed/suspected).
- **Deduplication** — the same issue seen by Nuclei + httpx + SecretFinder
  becomes **one** consolidated finding listing every tool, merged evidence,
  references and CVEs.
- **Correlation engine** — cross-signal rules (e.g. *Swagger + Spring Boot +
  Actuator → Confirmed/High*).
- **Threat intelligence** — CVEs are correlated against **CISA KEV**; findings
  get a **priority score** so you triage what matters now.
- **Test suggestions** — a layer *above* findings that proposes concrete
  manual tests (IDOR, JWT abuse, SSRF, open redirect, session, upload,
  GraphQL/Swagger abuse, …).
- **No auto-promotion** of IDOR / SSRF / Open Redirect / Auth-bypass /
  Business-logic to *Confirmed* without objective evidence.
- **Per-application isolation** — findings, evidence, screenshots and
  suggestions never mix between apps.
- **Dashboards & exports** — `summary.json` + `summary.html`, plus
  `--json` / `--csv` / `--html`.

---

## Install

```bash
sudo ./install.sh                 # -> /opt/atl4svuln + /usr/local/bin/atl4svuln
sudo ./install.sh --with-deps     # also attempt tool installation
atl4svuln --check                 # verify tooling
atl4svuln --install-deps          # best-effort install (needs Go for PD tools)
```

Uninstall:

```bash
sudo ./uninstall.sh               # remove program + symlink
sudo ./uninstall.sh --purge       # also remove ~/.atl4svuln (logs/intel)
```

### Dependencies

| Tool | Role | Install hint |
|------|------|--------------|
| `jq` | **required** | `apt/brew install jq` |
| `curl` | **required** | `apt/brew install curl` |
| `nuclei` | core engine | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| `httpx` | probing | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| `gowitness` | screenshots | `go install github.com/sensepost/gowitness@latest` |
| `gitleaks` | secrets | `go install github.com/gitleaks/gitleaks/v8@latest` |
| `trufflehog` | secrets | `trufflesecurity/trufflehog` |
| `dalfox` | XSS (roadmap) | `go install github.com/hahwul/dalfox/v2@latest` |

Missing optional tools are skipped gracefully — ATL4SVULN still runs.

---

## Workspace (agnostic — identical to ATL4SDNS/ATL4SAPP v1.1)

Resolution order:

1. `--project DIR`
2. `--workspace DIR` → project = `DIR/<name>`
3. `$ATL4S_WORKSPACE` → project = `$ATL4S_WORKSPACE/<name>`
4. `./atl4s.project` present → current dir is the project
5. fallback → `./atl4s-workspace/<name>`

A project is marked by an `atl4s.project` descriptor. ATL4SDNS and ATL4SAPP
write their artifacts into the same project; ATL4SVULN reads them from there
(add more with `--input-dir`).

---

## Usage

```bash
# Scan the surface already mapped into the current project
atl4svuln --project ./engagements/acme --profile normal --html

# Deep scan + exports
atl4svuln --project ./engagements/acme -p deep --json --csv --html

# Scan an explicit single target (seeds the surface)
atl4svuln -u https://portal.example.com --only-input --passive

# Maintenance
atl4svuln --check
atl4svuln --update          # refresh CISA KEV + nuclei templates
atl4svuln dashboard         # rebuild the consolidated dashboard only
```

### Profiles

| Profile | Nuclei scope | Tuning | Use |
|---------|--------------|--------|-----|
| `light` | exposure, misconfig | gentle | quick sweep / fragile targets |
| `normal` | + cve, tech, default-login | balanced | default |
| `aggressive` | + takeover, config | fast | time-boxed assessment |
| `deep` | full template set | fast + screenshots-all | thorough review |

`--passive` disables active HTTP/GraphQL probing (Nuclei still runs).
`--preserve` keeps the staging/raw artifacts for forensics.

---

## Output layout

```
<project>/atl4svuln/
├── apps/
│   └── portal.example.com/
│       ├── runs/<timestamp>/
│       │   ├── findings/
│       │   │   ├── confirmed/{critical,high,medium,low,info}/<id>.json
│       │   │   └── suspected/{critical,high,medium,low,info}/<id>.json
│       │   ├── test-suggestions/   (suggestions.jsonl + *.md per scenario)
│       │   ├── evidence/
│       │   ├── screenshots/
│       │   ├── findings.jsonl
│       │   ├── new-findings.jsonl  (delta vs previous run)
│       │   └── summary.json
│       └── latest -> runs/<timestamp>
├── intel/                  (CISA KEV cache, etc.)
├── export/                 (findings.json / findings.csv)
├── summary.json            (consolidated project view)
└── summary.html            (dashboard)
```

### The finding model

```json
{
  "id": "…", "app": "portal.example.com",
  "title": "Spring Boot Heapdump", "category": "cve",
  "severity": "high", "confidence": "confirmed",
  "target": "https://…/actuator/heapdump",
  "tools": ["nuclei","httpx"],
  "evidence": ["evidence/…"], "cve": ["CVE-2021-21234"],
  "kev": true, "priority": 95,
  "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-21234"],
  "tags": ["cve","springboot"], "detections": 2
}
```

**CONFIRMED** = backed by objective evidence (Swagger served, bucket listable,
introspection returned a schema, secret visible, heapdump reachable).
**SUSPECTED** = strong indicators without proof of exploitation (possible IDOR,
SSRF, JWT abuse, …). These are **never** auto-promoted.

---

## Security of the tool itself

No `eval`, no `source` of untrusted input, no shell-string command building
(every external tool is invoked via an explicit `argv` array), path-traversal
guards on all workspace writes, atomic writes, and redacted secret logging.

See `ARCHITECTURE.md` for the critical design analysis and `ROADMAP.md` for the
v1.1 / v1.2 / v2.0 plan.
