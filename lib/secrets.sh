#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/secrets.sh
# Secret discovery over the assets ATL4SAPP already downloaded/listed
# (js.txt, files.txt) plus any local source in the project.
# Tools: gitleaks, trufflehog, SecretFinder. Output consolidated under
# <run>/secrets/ and emitted as findings (category=secrets).
#
# A *visible* secret is objective evidence -> confirmed/high (or critical for
# cloud / private-key material). We never print the secret value to the log,
# only its location + a redacted fingerprint.
# =============================================================================

_secret_redact() {
  # Keep first 4 chars, redact the rest; stable fingerprint for dedup.
  local s="$1"
  printf '%s%s' "${s:0:4}" "***($(atl_hash "$s"))"
}

secrets_run() {
  local run_dir="$1" app_slug="$2" profile="$3"
  local sdir="$run_dir/secrets"; atl_mkdir "$sdir"
  log_step "Secret discovery"

  local any=0

  # --- gitleaks: scan any git repo / source tree in the project -------------
  if have gitleaks; then
    local report="$sdir/gitleaks.json"
    if gitleaks detect --no-banner --redact -f json -r "$report" \
         -s "$ATL_PROJECT_DIR" >/dev/null 2>&1; then
      log_debug "gitleaks: clean"
    fi
    if [[ -s "$report" ]] && have jq; then
      local c; c="$(jq 'length' "$report" 2>/dev/null || echo 0)"
      if [[ "${c:-0}" -gt 0 ]]; then
        jq -c '.[]' "$report" 2>/dev/null | while IFS= read -r item; do
          local desc file sev
          desc="$(jq -r '.Description // "secret"' <<<"$item")"
          file="$(jq -r '.File // ""' <<<"$item")"
          finding_emit --app "_project" --title "Secret in source: $desc" \
            --category secrets --severity high --confidence confirmed \
            --target "$file" --tool gitleaks --tag secret \
            --desc "Detected by gitleaks in tracked source."
        done
        any=1
      fi
    fi
  else
    log_debug "gitleaks not present"
  fi

  # --- trufflehog: filesystem scan with verified-only when possible ---------
  if have trufflehog; then
    local th="$sdir/trufflehog.jsonl"
    trufflehog filesystem "$ATL_PROJECT_DIR" --json >"$th" 2>/dev/null || true
    if [[ -s "$th" ]] && have jq; then
      while IFS= read -r item; do
        [[ -z "$item" ]] && continue
        local det verified file sev conf
        det="$(jq -r '.DetectorName // "secret"' <<<"$item" 2>/dev/null)"
        verified="$(jq -r '.Verified // false' <<<"$item" 2>/dev/null)"
        file="$(jq -r '.SourceMetadata.Data.Filesystem.file // ""' <<<"$item" 2>/dev/null)"
        if [[ "$verified" == "true" ]]; then sev=critical; conf=confirmed
        else sev=medium; conf=suspected; fi
        finding_emit --app "_project" --title "Secret ($det)${verified:+ [verified]}" \
          --category secrets --severity "$sev" --confidence "$conf" \
          --target "$file" --tool trufflehog --tag secret \
          --desc "trufflehog detector=$det verified=$verified"
      done <"$th"
      any=1
    fi
  else
    log_debug "trufflehog not present"
  fi

  # --- SecretFinder over discovered JS -------------------------------------
  local sf; sf="$(first_tool secretfinder SecretFinder.py secretfinder.py)"
  if [[ -n "$sf" ]]; then
    local js; js="$run_dir/raw/in-js.txt"; inputs_collect js "$run_dir" >/dev/null
    local out="$sdir/secretfinder.txt"; : >"$out"
    local url
    while IFS= read -r url; do
      [[ -z "$url" ]] && continue
      "$sf" -i "$url" -o cli 2>/dev/null >>"$out" || true
    done < <(inputs_collect js "$run_dir")
    if [[ -s "$out" ]]; then
      finding_emit --app "_project" \
        --title "Potential secrets in JavaScript (SecretFinder)" \
        --category secrets --severity medium --confidence suspected \
        --target "js.txt" --tool secretfinder --tag secret --tag js \
        --evidence "$(printf '%s' "$out" | sed "s#$run_dir/##")" \
        --desc "Review SecretFinder matches; confirm before treating as live."
      any=1
    fi
  else
    log_debug "SecretFinder not present"
  fi

  [[ "$any" == "1" ]] && log_ok "secrets: findings recorded" || log_info "secrets: none"
}
