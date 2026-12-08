#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/findings.sh
# The finding data model. One canonical shape, two independent axes:
#   severity   : critical | high | medium | low | info
#   confidence : confirmed | suspected
#
# Engines never write to the final tree directly. They EMIT raw findings into
# <run>/raw/raw-findings.jsonl. The intelligence layer (dedup -> classify ->
# correlate) consolidates them into <run>/findings.jsonl and the on-disk tree.
# =============================================================================

ATL_RAW_FINDINGS=""     # set by findings_init

findings_init() {
  local run_dir="$1"
  ATL_RAW_FINDINGS="$run_dir/raw/raw-findings.jsonl"
  : >"$ATL_RAW_FINDINGS"
}

# Severity rank for comparisons (higher = worse).
sev_rank() {
  case "$1" in
    critical) printf 5 ;; high) printf 4 ;; medium) printf 3 ;;
    low) printf 2 ;; info) printf 1 ;; *) printf 0 ;;
  esac
}

# -----------------------------------------------------------------------------
# finding_emit — append one raw finding.
# Usage (all optional except app/title/category):
#   finding_emit \
#     --app  "$slug"        --title "Swagger UI exposed" \
#     --category exposure   --severity high  --confidence confirmed \
#     --target "https://..." --tool nuclei   --template-id swagger-ui \
#     --evidence "evidence/swagger.txt" \
#     --cve "CVE-2021-1234" --ref "https://..." \
#     --tag swagger --tag api \
#     --desc "Interactive API docs reachable without auth."
#
# The dedup_key decides consolidation; if not given it is derived from
# app + category + a normalised target + template-id.
# -----------------------------------------------------------------------------
finding_emit() {
  local app="" title="" category="misc" severity="info" confidence="suspected"
  local target="" tool="" template_id="" desc="" dedup=""
  local -a evidence=() cves=() refs=() tags=()

  while (( $# )); do
    case "$1" in
      --app)        app="$2"; shift 2 ;;
      --title)      title="$2"; shift 2 ;;
      --category)   category="$2"; shift 2 ;;
      --severity)   severity="$2"; shift 2 ;;
      --confidence) confidence="$2"; shift 2 ;;
      --target)     target="$2"; shift 2 ;;
      --tool)       tool="$2"; shift 2 ;;
      --template-id) template_id="$2"; shift 2 ;;
      --evidence)   evidence+=("$2"); shift 2 ;;
      --cve)        cves+=("$2"); shift 2 ;;
      --ref)        refs+=("$2"); shift 2 ;;
      --tag)        tags+=("$2"); shift 2 ;;
      --desc)       desc="$2"; shift 2 ;;
      --dedup-key)  dedup="$2"; shift 2 ;;
      *) shift ;;
    esac
  done

  [[ -z "$title" ]] && return 0
  have jq || return 0

  # Normalise target for a stable dedup key (strip scheme + query noise).
  # NOTE: category is deliberately EXCLUDED — different tools may bucket the
  # same issue differently; the issue (app+target+template+title) is the key,
  # so cross-tool detections of one exposure consolidate into one finding.
  local norm="${target#http://}"; norm="${norm#https://}"; norm="${norm%%\?*}"
  [[ -z "$dedup" ]] && dedup="$(atl_hash "$app" "$norm" "$template_id" "$title")"

  # Build JSON arrays from bash arrays safely via jq --args.
  local ev_json cve_json ref_json tag_json
  ev_json="$(printf '%s\n' "${evidence[@]}" | jq -R . | jq -cs 'map(select(length>0))')"
  cve_json="$(printf '%s\n' "${cves[@]}"    | jq -R . | jq -cs 'map(select(length>0))')"
  ref_json="$(printf '%s\n' "${refs[@]}"    | jq -R . | jq -cs 'map(select(length>0))')"
  tag_json="$(printf '%s\n' "${tags[@]}"    | jq -R . | jq -cs 'map(select(length>0))')"

  jq -cn \
    --arg app "$app" --arg title "$title" --arg cat "$category" \
    --arg sev "$severity" --arg conf "$confidence" --arg target "$target" \
    --arg tool "$tool" --arg tpl "$template_id" --arg desc "$desc" \
    --arg dk "$dedup" --arg ts "$(now_iso)" \
    --argjson ev "$ev_json" --argjson cve "$cve_json" \
    --argjson ref "$ref_json" --argjson tag "$tag_json" \
    '{
       dedup_key:$dk, app:$app, title:$title, category:$cat,
       severity:$sev, confidence:$conf, target:$target,
       tools: (if $tool|length>0 then [$tool] else [] end),
       template_id:$tpl, evidence:$ev, cve:$cve, references:$ref,
       tags:$tag, description:$desc, detected_at:$ts
     }' >>"$ATL_RAW_FINDINGS"
}

# Save an evidence blob and echo its run-relative path (for --evidence).
# Reads evidence from stdin so callers can pipe tool output safely.
finding_save_evidence() {
  local run_dir="$1" name="$2"
  local safe; safe="$(printf '%s' "$name" | sed -E 's/[^A-Za-z0-9._-]/_/g')"
  local dest="$run_dir/evidence/$safe"
  cat >"$dest"
  printf 'evidence/%s' "$safe"
}
