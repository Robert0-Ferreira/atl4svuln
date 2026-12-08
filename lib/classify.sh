#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/classify.sh
# Safety net for the two-axis model. Enforces the hard rule:
#
#   NEVER auto-promote these to CONFIRMED without objective evidence:
#     IDOR · Authorization Bypass · Business Logic · SSRF · Open Redirect
#     Authentication Issues · Mass Assignment · Session Hijacking
#
# Objective evidence = a finding explicitly tagged `proven` (reserved for
# future active-verification modules). Everything matching the non-promotable
# vocabulary without that tag is clamped to confidence=suspected.
#
# Also normalises severity/confidence to the known enums.
# =============================================================================

classify_run() {
  local run_dir="$1"
  local f="$run_dir/findings.jsonl"
  [[ -s "$f" ]] || return 0
  have jq || return 0
  local tmp; tmp="$(mktemp)"

  jq -c '
    def norm_sev: if IN("critical","high","medium","low","info") then . else "info" end;
    def norm_conf: if IN("confirmed","suspected") then . else "suspected" end;

    # Vocabulary that must stay SUSPECTED unless objectively proven.
    ( ["idor","authorization bypass","authz bypass","business logic",
       "ssrf","open redirect","authentication issue","auth bypass",
       "mass assignment","session hijack","session fixation"] ) as $noauto

    | .severity   = (.severity   | norm_sev)
    | .confidence = (.confidence | norm_conf)
    | ( (.title + " " + ((.tags // [])|join(" ")) + " " + (.description // ""))
        | ascii_downcase ) as $hay
    | ( ([ $noauto[] as $term | select( $hay | contains($term) ) ] | length) > 0 ) as $is_noauto
    | ( ((.tags // []) | index("proven")) != null ) as $proven
    | if ($is_noauto and ($proven|not)) then
        .confidence = "suspected"
        | .tags = ((.tags // []) + ["policy:no-auto-promote"] | unique)
      else . end
  ' "$f" >"$tmp" 2>/dev/null

  if [[ -s "$tmp" ]]; then
    mv -f "$tmp" "$f"
    local clamped
    clamped="$(jq -s '[ .[] | select((.tags//[])|index("policy:no-auto-promote")) ] | length' "$f" 2>/dev/null)"
    [[ "${clamped:-0}" -gt 0 ]] && log_info "classify: kept ${clamped} hypothesis finding(s) as SUSPECTED (no-auto-promote policy)"
  else
    rm -f "$tmp"
  fi
}
