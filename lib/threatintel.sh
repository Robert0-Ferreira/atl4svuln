#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/threatintel.sh
# Correlate findings with live threat intelligence and compute a priority
# score so analysts triage what actually matters right now.
#
#   - CISA KEV (Known Exploited Vulnerabilities)  -> .kev flag + priority boost
#   - CVE presence                                -> links to NVD / MITRE
#   - Nuclei template freshness (ProjectDiscovery) handled at scan time
#
# Intel is cached under <project>/atl4svuln/intel and refreshed by `--update`.
# All network use is optional; offline runs simply skip enrichment.
# =============================================================================

ATL_KEV_URL="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ATL_EPSS_URL="https://epss.cyentia.com/epss_scores-current.csv.gz"
ATL_INTEL_DIR_DEFAULT="$HOME/.atl4svuln/intel"

_intel_dir() { printf '%s' "${ATL_OUT_DIR:+$ATL_OUT_DIR/intel}"; }

# Download / refresh KEV catalog (used by --update).
threat_update() {
  local dir="${ATL_OUT_DIR:+$ATL_OUT_DIR/intel}"; dir="${dir:-$ATL_INTEL_DIR_DEFAULT}"
  atl_mkdir "$dir" || return 1
  have curl || { log_warn "curl required to update intel"; return 1; }
  log_step "Updating CISA KEV catalog"
  if curl -sS -k -m 60 -o "$dir/kev.json" "$ATL_KEV_URL" 2>/dev/null \
     && [[ -s "$dir/kev.json" ]] && jq -e . "$dir/kev.json" >/dev/null 2>&1; then
    local n; n="$(jq '.vulnerabilities | length' "$dir/kev.json" 2>/dev/null)"
    printf '%s\n' "$(now_iso)" >"$dir/kev.updated"
    log_ok "KEV catalog updated (${n:-?} entries)"
  else
    log_warn "KEV update failed (offline or blocked) — keeping existing cache"
  fi

  log_step "Updating EPSS scores (FIRST.org)"
  if curl -sS -k -m 120 -o "$dir/epss.csv.gz" "$ATL_EPSS_URL" 2>/dev/null && [[ -s "$dir/epss.csv.gz" ]]; then
    if gunzip -f "$dir/epss.csv.gz" 2>/dev/null && [[ -s "$dir/epss.csv" ]]; then
      printf '%s\n' "$(now_iso)" >"$dir/epss.updated"
      log_ok "EPSS scores updated ($(grep -c '^CVE-' "$dir/epss.csv" 2>/dev/null || echo '?') entries)"
    else
      log_warn "EPSS gunzip failed"
    fi
  else
    log_warn "EPSS update failed (offline or blocked) — keeping existing cache"
  fi
}

# Resolve the EPSS CSV path (project intel, else default cache).
_epss_file() {
  local dir; dir="$(_intel_dir)"; [[ -z "$dir" ]] && dir="$ATL_INTEL_DIR_DEFAULT"
  [[ -s "$dir/epss.csv" ]] && { printf '%s' "$dir/epss.csv"; return; }
  [[ -s "$ATL_INTEL_DIR_DEFAULT/epss.csv" ]] && printf '%s' "$ATL_INTEL_DIR_DEFAULT/epss.csv"
}

# Build a flat set of KEV CVE IDs (one per line) from the cache, if present.
_kev_set() {
  local dir; dir="$(_intel_dir)"; [[ -z "$dir" ]] && dir="$ATL_INTEL_DIR_DEFAULT"
  local f="$dir/kev.json"
  [[ -s "$f" ]] || f="$ATL_INTEL_DIR_DEFAULT/kev.json"
  [[ -s "$f" ]] || return 0
  jq -r '.vulnerabilities[]?.cveID' "$f" 2>/dev/null
}

# Enrich findings.jsonl in place: add .kev, .kev_cves, .references(NVD), .priority.
threat_run() {
  local run_dir="$1"
  local f="$run_dir/findings.jsonl"
  [[ -s "$f" ]] || return 0
  have jq || return 0
  log_step "Threat intelligence correlation + prioritization"

  local kevfile="$run_dir/raw/kev-set.txt"
  _kev_set >"$kevfile" 2>/dev/null
  local kev_count; kev_count="$(atl_count "$kevfile")"

  local tmp; tmp="$(mktemp)"
  # Load KEV set as a jq array once.
  local kev_json; kev_json="$(jq -R . "$kevfile" 2>/dev/null | jq -cs . 2>/dev/null)"
  [[ -z "$kev_json" ]] && kev_json='[]'

  # Build an EPSS map {cve: score} for the CVEs present in this run (offline-safe).
  local epss_file epss_json='{}'
  epss_file="$(_epss_file)"
  if [[ -n "$epss_file" ]]; then
    local cves="$run_dir/raw/cves.txt"
    jq -r '.cve[]?' "$f" 2>/dev/null | awk 'NF' | sort -u >"$cves"
    if [[ -s "$cves" ]]; then
      local pairs="$run_dir/raw/epss-pairs.txt"; : >"$pairs"
      local cve sc
      while IFS= read -r cve; do
        sc="$(grep -m1 "^${cve}," "$epss_file" 2>/dev/null | cut -d, -f2)"
        [[ -n "$sc" ]] && printf '%s %s\n' "$cve" "$sc" >>"$pairs"
      done <"$cves"
      [[ -s "$pairs" ]] && epss_json="$(jq -Rn '[inputs|split(" ")|select(length==2)|{(.[0]):(.[1]|tonumber)}]|add // {}' "$pairs" 2>/dev/null)"
      [[ -z "$epss_json" ]] && epss_json='{}'
    fi
  fi

  jq -c --argjson kev "$kev_json" --argjson epss "$epss_json" '
    def sevbase: {"critical":90,"high":70,"medium":45,"low":20,"info":5}[.severity] // 5;
    ( [ .cve[]? | select(. as $c | $kev | index($c)) ] ) as $hit
    | .kev      = (($hit|length) > 0)
    | .kev_cves = $hit
    | .references = ((.references // []) + ([ .cve[]? | "https://nvd.nist.gov/vuln/detail/" + . ]) | unique)
    | .epss = ([ .cve[]? | $epss[.] // empty ] | max // 0)
    | .priority = (
        (sevbase)
        + (if .confidence=="confirmed" then 10 else 0 end)
        + (if .kev then 15 else 0 end)
        + (if (.category|IN("secrets","cloud","exposure")) then 5 else 0 end)
        + ((.epss * 25) | floor)
        | if . > 100 then 100 else . end
      )
  ' "$f" >"$tmp" 2>/dev/null

  if [[ -s "$tmp" ]]; then
    mv -f "$tmp" "$f"
    local kev_findings
    kev_findings="$(jq -s '[.[]|select(.kev==true)]|length' "$f" 2>/dev/null)"
    local epss_note="no EPSS cache"; [[ -n "$epss_file" ]] && epss_note="EPSS enriched"
    log_ok "threat intel: KEV set=${kev_count} · findings on KEV=${kev_findings:-0} · ${epss_note}"
  else
    rm -f "$tmp"
    log_warn "threat intel: enrichment produced no output"
  fi
}
