#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/screenshots.sh
# Evidence capture with GoWitness. By default we screenshot the targets of
# CONFIRMED findings (highest evidentiary value); profile deep screenshots the
# full alive surface. Captures land in <run>/screenshots/ and are linked back
# to their finding via the shared target URL.
# =============================================================================

screenshots_run() {
  local run_dir="$1" app_slug="$2" profile="$3"
  if ! have gowitness; then
    log_debug "gowitness not present — skipping screenshots"
    return 0
  fi
  log_step "Evidence screenshots (gowitness)"

  local list="$run_dir/raw/shot-targets.txt"
  if [[ "$profile" == "deep" ]]; then
    inputs_collect alive "$run_dir" >"$list"
  else
    # Targets of confirmed findings only.
    if [[ -s "$run_dir/findings.jsonl" ]] && have jq; then
      jq -r 'select(.confidence=="confirmed") | .target' "$run_dir/findings.jsonl" 2>/dev/null \
        | awk 'NF' | awk '!seen[$0]++' >"$list"
    else
      : >"$list"
    fi
  fi

  [[ -s "$list" ]] || { log_info "screenshots: no targets"; return 0; }

  # gowitness file mode; keep DB + images inside the run for portability.
  ( cd "$run_dir/screenshots" && \
    gowitness file -f "$list" --disable-db >/dev/null 2>&1 ) \
    || gowitness scan file -f "$list" -s "$run_dir/screenshots" >/dev/null 2>&1 \
    || log_warn "gowitness run failed (version/flags mismatch)"

  local n; n="$(find "$run_dir/screenshots" -type f \( -name '*.png' -o -name '*.jpeg' \) 2>/dev/null | wc -l | tr -d ' ')"
  log_ok "screenshots: ${n:-0} capture(s)"
}
