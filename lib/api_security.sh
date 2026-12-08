#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/api_security.sh
# Analyse api.txt / swagger.txt / graphql.txt for:
#   - Exposed OpenAPI / Swagger documents
#   - Admin / debug APIs
#   - (GraphQL handled in lib/graphql.sh)
#
# Evidence-backed exposures (a doc actually served) -> confirmed.
# Pattern-only signals (an /admin path we did not prove reachable) -> suspected.
# =============================================================================

api_run() {
  local run_dir="$1" app_slug="$2" profile="$3"
  log_step "API security analysis"
  local any=0

  # --- Swagger / OpenAPI exposure ------------------------------------------
  # Probe candidate doc URLs from swagger.txt and api.txt plus common paths.
  local -a doc_candidates=()
  while IFS= read -r u; do [[ -n "$u" ]] && doc_candidates+=("$u"); done \
    < <({ inputs_collect swagger "$run_dir"; inputs_collect api "$run_dir"; } | awk '!seen[$0]++')

  local u status body
  for u in "${doc_candidates[@]}"; do
    # Only probe things that look like a doc endpoint to stay surgical.
    case "$u" in
      *swagger*|*openapi*|*api-docs*|*/v2/api-docs*|*/v3/api-docs*|*redoc*) ;;
      *) continue ;;
    esac
    status="$(atl_http_status "$u" 8)"
    [[ "$status" == "200" ]] || continue
    body="$(atl_http "$u" GET 8 | tail -n +2)"
    if printf '%s' "$body" | grep -qiE '"swagger"|"openapi"|swagger-ui|redoc'; then
      local ev
      ev="$(printf '%s' "$body" | head -c 4000 | finding_save_evidence "$run_dir" "swagger-$(atl_hash "$u").txt")"
      finding_emit --app "$(atl_app_slug "$u")" --title "Swagger/OpenAPI documentation exposed" \
        --category api --severity medium --confidence confirmed \
        --target "$u" --tool httpx --tag swagger --tag api --tag exposure \
        --evidence "$ev" \
        --desc "Interactive API definition reachable; enumerate operations and auth requirements."
      any=1
    fi
  done

  # --- Admin / debug API surfaces (pattern -> suspected) --------------------
  local path
  while IFS= read -r path; do
    [[ -z "$path" ]] && continue
    case "$path" in
      *admin*|*/manage*|*/internal*)
        finding_emit --app "$(atl_app_slug "$path")" --title "Possible admin API surface" \
          --category api --severity medium --confidence suspected \
          --target "$path" --tool atl4svuln --tag api --tag admin \
          --desc "Administrative-looking endpoint; verify authentication and authorization."
        any=1 ;;
      *debug*|*/actuator*|*/trace*|*/env*|*/heapdump*)
        finding_emit --app "$(atl_app_slug "$path")" --title "Possible debug/management endpoint" \
          --category api --severity high --confidence suspected \
          --target "$path" --tool atl4svuln --tag api --tag debug \
          --desc "Debug/management endpoint pattern; confirm exposure (see Spring Boot correlation)."
        any=1 ;;
    esac
  done < <({ inputs_collect api "$run_dir"; inputs_collect paths "$run_dir"; } | awk '!seen[$0]++')

  [[ "$any" == "1" ]] && log_ok "api: findings recorded" || log_info "api: none"
}
