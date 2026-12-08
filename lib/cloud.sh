#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/cloud.sh
# Detect cloud storage references across assets/urls/files and test public
# readability where safe.
#   AWS S3 · Azure Blob · Google Cloud Storage
# A publicly listable/readable bucket -> confirmed/high.
# A referenced-but-unproven bucket     -> suspected/medium.
# =============================================================================

cloud_run() {
  local run_dir="$1" app_slug="$2" profile="$3"
  log_step "Cloud storage exposure"
  local any=0 line

  # Gather candidate bucket URLs from every asset-ish input.
  local cand="$run_dir/raw/cloud-candidates.txt"
  {
    inputs_collect all-assets "$run_dir"
    inputs_collect all-urls   "$run_dir"
    inputs_collect urls       "$run_dir"
    inputs_collect files      "$run_dir"
    inputs_collect all-files  "$run_dir"
  } | grep -iE 's3\.amazonaws\.com|s3-[a-z0-9-]+\.amazonaws\.com|\.s3\.|blob\.core\.windows\.net|storage\.googleapis\.com|storage\.cloud\.google\.com' \
    | awk '!seen[$0]++' >"$cand" 2>/dev/null

  [[ -s "$cand" ]] || { log_info "cloud: no references"; return 0; }

  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    local provider="cloud"
    case "$line" in
      *amazonaws.com*)            provider="AWS S3" ;;
      *blob.core.windows.net*)    provider="Azure Blob" ;;
      *googleapis.com*|*storage.cloud.google.com*) provider="Google Storage" ;;
    esac

    # Reduce to the bucket root for a listing probe.
    local status body conf sev title
    status="$(atl_http_status "$line" 8)"
    body="$(atl_http "$line" GET 8 | tail -n +2)"
    if printf '%s' "$body" | grep -qiE '<ListBucketResult|<Contents>|"items"\s*:|EnumerationResults'; then
      conf=confirmed; sev=high; title="Public cloud bucket listing ($provider)"
      local ev
      ev="$(printf '%s' "$body" | head -c 4000 | finding_save_evidence "$run_dir" "cloud-$(atl_hash "$line").xml")"
      finding_emit --app "$(atl_app_slug "$line")" --title "$title" --category cloud \
        --severity "$sev" --confidence "$conf" --target "$line" \
        --tool atl4svuln --tag cloud --tag "$provider" --evidence "$ev" \
        --desc "Bucket contents enumerable without authentication."
    else
      finding_emit --app "$(atl_app_slug "$line")" --title "Cloud storage reference ($provider)" \
        --category cloud --severity medium --confidence suspected \
        --target "$line" --tool atl4svuln --tag cloud --tag "$provider" \
        --desc "Referenced bucket; verify ACLs, object listing and per-object access (status=$status)."
    fi
    any=1
  done <"$cand"

  [[ "$any" == "1" ]] && log_ok "cloud: findings recorded" || log_info "cloud: none"
}
