#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/graphql.sh
# Validate GraphQL endpoints for:
#   Introspection (enabled)   -> confirmed  (objective: schema returned)
#   GraphiQL / playground UI  -> confirmed  (objective: UI served)
#   Batching / alias abuse    -> suspected  (capability, needs manual proof)
# =============================================================================

_GQL_INTROSPECT='{"query":"query{__schema{queryType{name}}}"}'

graphql_run() {
  local run_dir="$1" app_slug="$2" profile="$3"
  log_step "GraphQL analysis"
  local any=0 u status body

  while IFS= read -r u; do
    [[ -z "$u" ]] && continue

    # 1) Introspection probe (POST).
    if [[ "${ATL_PASSIVE:-0}" != "1" ]] && have curl; then
      body="$(curl -sS -k -m 10 -X POST \
                -H 'Content-Type: application/json' \
                --data "$_GQL_INTROSPECT" \
                -A "ATL4SVULN/${ATL_VERSION:-0}" "$u" 2>/dev/null)"
      if printf '%s' "$body" | grep -qiE '"__schema"|"queryType"|"data"'; then
        local ev
        ev="$(printf '%s' "$body" | head -c 4000 | finding_save_evidence "$run_dir" "graphql-introspection-$(atl_hash "$u").json")"
        finding_emit --app "$(atl_app_slug "$u")" --title "GraphQL introspection enabled" \
          --category graphql --severity medium --confidence confirmed \
          --target "$u" --tool atl4svuln --tag graphql --tag introspection \
          --evidence "$ev" \
          --desc "Schema is enumerable; map types/mutations and review authorization per field."
        any=1
      fi
    fi

    # 2) GraphiQL / playground UI (GET).
    status="$(atl_http_status "$u" 8)"
    if [[ "$status" == "200" ]]; then
      body="$(atl_http "$u" GET 8 | tail -n +2)"
      if printf '%s' "$body" | grep -qiE 'graphiql|graphql-playground|GraphQL Playground'; then
        finding_emit --app "$(atl_app_slug "$u")" --title "GraphQL IDE (GraphiQL/Playground) exposed" \
          --category graphql --severity low --confidence confirmed \
          --target "$u" --tool atl4svuln --tag graphql --tag graphiql \
          --desc "Interactive GraphQL IDE reachable in this environment."
        any=1
      fi
    fi

    # 3) Capability-level signals -> suspected (become test suggestions).
    finding_emit --app "$(atl_app_slug "$u")" --title "GraphQL batching/alias abuse (to test)" \
      --category graphql --severity low --confidence suspected \
      --target "$u" --tool atl4svuln --tag graphql --tag batching \
      --desc "Endpoint present: test query batching, alias-based amplification and field-level authz."
    any=1
  done < <(inputs_collect graphql "$run_dir")

  [[ "$any" == "1" ]] && log_ok "graphql: findings recorded" || log_info "graphql: none"
}
