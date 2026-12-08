#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/dedup.sh
# MANDATORY requirement: the same finding must never appear more than once.
# When nuclei + SecretFinder + httpx report the same exposure, we emit a single
# consolidated finding carrying:
#   - every tool that detected it
#   - merged evidence / references / cve / tags
#   - the worst severity observed
#   - the strongest confidence observed (confirmed > suspected)
#
# Input : <run>/raw/raw-findings.jsonl
# Output: <run>/findings.jsonl  (one consolidated finding per line)
# =============================================================================

dedup_run() {
  local run_dir="$1"
  local raw="$run_dir/raw/raw-findings.jsonl"
  local out="$run_dir/findings.jsonl"
  : >"$out"
  [[ -s "$raw" ]] || { log_info "dedup: nothing to consolidate"; return 0; }
  have jq || { cp -f "$raw" "$out"; return 0; }

  # Group by dedup_key, reduce to a single consolidated object.
  jq -s '
    # severity/confidence ranking helpers
    def sev_rank: {"critical":5,"high":4,"medium":3,"low":2,"info":1}[.] // 0;
    def conf_rank: {"confirmed":2,"suspected":1}[.] // 0;

    group_by(.dedup_key)
    | map(
        ( sort_by(.severity|sev_rank) | last ) as $worst
      | ( sort_by(.confidence|conf_rank) | last ) as $strong
      | {
          id: .[0].dedup_key,
          dedup_key: .[0].dedup_key,
          app: .[0].app,
          title: $worst.title,
          category: .[0].category,
          severity: $worst.severity,
          confidence: $strong.confidence,
          target: .[0].target,
          tools:       ([ .[].tools[]? ]      | unique),
          evidence:    ([ .[].evidence[]? ]   | unique),
          references:  ([ .[].references[]? ] | unique),
          cve:         ([ .[].cve[]? ]        | unique),
          tags:        ([ .[].tags[]? ]       | unique),
          template_id: ([ .[].template_id? | select(.!="" and .!=null) ] | unique | join(",")),
          description: ([ .[].description? | select(.!="" and .!=null) ] | unique | join(" | ")),
          detected_at: (.[0].detected_at),
          detections:  length
        }
      )
    | .[]
  ' "$raw" | jq -c . >"$out" 2>/dev/null

  local total raw_total
  total="$(wc -l <"$out" | tr -d ' ')"
  raw_total="$(wc -l <"$raw" | tr -d ' ')"
  log_ok "dedup: $raw_total raw -> $total consolidated finding(s)"
}
