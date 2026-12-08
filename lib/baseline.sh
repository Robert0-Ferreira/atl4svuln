#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/baseline.sh
# Baseline / accepted-risk support. A baseline file lists dedup_keys that have
# already been triaged (accepted or reported); on the next run those findings
# are suppressed so each scan surfaces only NEW risk.
#
#   --baseline FILE     suppress findings whose dedup_key is listed in FILE
#   --save-baseline     after the scan, write the current keys to
#                       <project>/.atl4s-baseline (accept everything found now)
#
# FILE format: one dedup_key per line; blank lines and '#' comments ignored.
# A findings.jsonl also works as input (keys are extracted from it).
# =============================================================================

# Normalise a baseline source (plain keys OR a findings.jsonl) into a key list.
_baseline_keys() {
  local src="$1"
  [[ -s "$src" ]] || return 0
  if head -c1 "$src" 2>/dev/null | grep -q '{'; then
    # looks like JSON lines -> extract dedup_key
    have jq && jq -r '.dedup_key // .id // empty' "$src" 2>/dev/null
  else
    grep -Ev '^[[:space:]]*(#|$)' "$src" | awk '{print $1}'
  fi | awk 'NF' | sort -u
}

# Filter the staging findings.jsonl against the baseline (run before distribute).
baseline_apply() {
  local run_dir="$1"
  [[ -n "${OPT_BASELINE:-}" ]] || return 0
  if [[ ! -f "$OPT_BASELINE" ]]; then
    log_warn "baseline file not found: $OPT_BASELINE"; return 0
  fi
  local f="$run_dir/findings.jsonl"
  [[ -s "$f" ]] || return 0
  have jq || { log_warn "jq required for baseline"; return 0; }

  local keys="$run_dir/raw/baseline-keys.txt"
  _baseline_keys "$OPT_BASELINE" >"$keys"
  [[ -s "$keys" ]] || { log_info "baseline: no keys to suppress"; return 0; }

  local keys_json; keys_json="$(jq -R . "$keys" | jq -cs .)"
  local kept="$run_dir/raw/kept.jsonl" supp="$run_dir/suppressed.jsonl"
  jq -c --argjson k "$keys_json" 'select((.dedup_key as $x | $k|index($x))|not)' "$f" >"$kept" 2>/dev/null
  jq -c --argjson k "$keys_json" 'select( .dedup_key as $x | $k|index($x))' "$f" >"$supp" 2>/dev/null
  mv -f "$kept" "$f"

  local ns; ns="$(wc -l <"$supp" 2>/dev/null | tr -d ' ')"
  ATL_SUPPRESSED="${ns:-0}"
  log_ok "baseline: ${ns:-0} finding(s) suppressed as accepted risk"
}

# After the scan, persist the current keys as the new baseline.
baseline_save() {
  local out="$1"
  have jq || return 0
  local tmp; tmp="$(mktemp)"
  local d
  for d in "$ATL_OUT_DIR/apps"/*/latest; do
    [[ -e "$d/findings.jsonl" ]] && jq -r '.dedup_key' "$d/findings.jsonl" 2>/dev/null >>"$tmp"
  done
  # include the ones suppressed this run so they stay accepted
  [[ -s "$ATL_OUT_DIR/.staging"/*/suppressed.jsonl ]] 2>/dev/null
  for s in "$ATL_OUT_DIR/.staging"/*/suppressed.jsonl; do
    [[ -e "$s" ]] && jq -r '.dedup_key' "$s" 2>/dev/null >>"$tmp"
  done
  {
    printf '# ATL4SVULN baseline — accepted/triaged findings (dedup_key per line)\n'
    printf '# generated %s\n' "$(now_iso)"
    sort -u "$tmp" | awk 'NF'
  } >"$out"
  rm -f "$tmp"
  local n; n="$(grep -cvE '^#' "$out" 2>/dev/null || echo 0)"
  log_ok "baseline saved: $out (${n} key(s))"
}
