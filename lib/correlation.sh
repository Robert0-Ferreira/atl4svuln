#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/correlation.sh
# The correlation engine cross-references signals within a single application
# to produce higher-value, higher-confidence findings than any one tool alone.
#
# Example rules (extensible):
#   Swagger exposed + Spring Boot + Actuator reachable -> Confirmed / High
#   GraphQL endpoint + Introspection enabled           -> Confirmed
#   JWT in use      + Admin API surface                -> Suspected
#
# Operates on the staging <run>/findings.jsonl (each line carries .app), and
# appends consolidated correlated findings tagged category="correlation".
# =============================================================================

# Append a ready-made consolidated finding to findings.jsonl.
_corr_emit() {
  local run_dir="$1" app="$2" title="$3" sev="$4" conf="$5" desc="$6"; shift 6
  local -a tags=(correlation "$@")
  have jq || return 0
  local key; key="$(atl_hash "$app" "correlation" "$title")"
  local tag_json; tag_json="$(printf '%s\n' "${tags[@]}" | jq -R . | jq -cs 'map(select(length>0))')"
  jq -cn --arg id "$key" --arg app "$app" --arg title "$title" \
     --arg sev "$sev" --arg conf "$conf" --arg desc "$desc" \
     --arg ts "$(now_iso)" --argjson tags "$tag_json" \
     '{id:$id,dedup_key:$id,app:$app,title:$title,category:"correlation",
       severity:$sev,confidence:$conf,target:$app,tools:["atl4svuln:correlation"],
       evidence:[],references:[],cve:[],tags:$tags,template_id:"",
       description:$desc,detected_at:$ts,detections:1}' \
     >>"$run_dir/findings.jsonl"
  log_finding "$conf" "$sev" "[correlation] $title"
}

# Does app X have a finding whose title/tags/target match a regex?
_corr_has() {
  local run_dir="$1" app="$2" rx="$3"
  jq -e -s --arg app "$app" --arg rx "$rx" '
    any(.[];
        .app==$app and
        ((.title + " " + ((.tags//[])|join(" ")) + " " + (.target//"") + " " + (.description//""))
         | ascii_downcase | test($rx)))
  ' "$run_dir/findings.jsonl" >/dev/null 2>&1
}

correlation_run() {
  local run_dir="$1"
  local f="$run_dir/findings.jsonl"
  [[ -s "$f" ]] || return 0
  have jq || return 0
  log_step "Correlation engine"

  # Technologies are project-wide signals.
  local tech_all; tech_all="$(tech_detected "$run_dir" | tr '\n' ' ')"

  local app
  while IFS= read -r app; do
    [[ -z "$app" ]] && continue

    # Rule 1: Swagger + Spring Boot + Actuator -> Confirmed/High
    if _corr_has "$run_dir" "$app" 'swagger|openapi' \
       && [[ "$tech_all" == *spring* ]] \
       && _corr_has "$run_dir" "$app" 'actuator|heapdump|/env|mappings'; then
      _corr_emit "$run_dir" "$app" \
        "Spring Boot Actuator exposure corroborated by Swagger + stack" \
        high confirmed \
        "Swagger/OpenAPI exposed on a Spring Boot host with reachable Actuator-style endpoints — enumerate /actuator/env, /heapdump, /mappings for credentials and config leakage." \
        springboot actuator swagger
    fi

    # Rule 2: GraphQL + Introspection -> Confirmed
    if _corr_has "$run_dir" "$app" 'graphql' \
       && _corr_has "$run_dir" "$app" 'introspection'; then
      _corr_emit "$run_dir" "$app" \
        "GraphQL attack surface confirmed (endpoint + introspection)" \
        medium confirmed \
        "Introspection-enabled GraphQL endpoint; prioritise field-level authorization and mutation review." \
        graphql introspection
    fi

    # Rule 3: JWT + Admin API -> Suspected
    if _corr_has "$run_dir" "$app" 'jwt|bearer|authorization' \
       && _corr_has "$run_dir" "$app" 'admin'; then
      _corr_emit "$run_dir" "$app" \
        "JWT-protected admin surface (privilege review)" \
        medium suspected \
        "Admin-looking API alongside JWT usage — test alg=none, weak secret, kid injection and role claims against admin operations." \
        jwt admin auth
    fi

  done < <(jq -r '.app' "$f" 2>/dev/null | awk 'NF' | awk '!seen[$0]++')

  log_ok "correlation: rules evaluated"
}
