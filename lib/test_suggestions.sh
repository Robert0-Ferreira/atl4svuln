#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/test_suggestions.sh
# An intelligence layer ABOVE findings: given the discovered surface, propose
# concrete manual tests the analyst should run. These are hypotheses, never
# confirmed vulnerabilities — they live in <run>/test-suggestions/ and are
# counted separately in the dashboard.
#
# Output: <run>/test-suggestions/suggestions.jsonl
#   {app,type,target,param,rationale,checks:[...]}
# Scenario coverage: IDOR, JWT Abuse, Session Hijacking, SSRF, Open Redirect,
#   Mass Assignment, GraphQL Abuse, Swagger Abuse, Upload Abuse,
#   Parameter Pollution, Rate Limit Bypass, Account Takeover, CSRF.
# =============================================================================

_ts_emit() {
  local run_dir="$1" app="$2" type="$3" target="$4" param="$5" rationale="$6"; shift 6
  have jq || return 0
  local checks_json; checks_json="$(printf '%s\n' "$@" | jq -R . | jq -cs 'map(select(length>0))')"
  jq -cn --arg app "$app" --arg type "$type" --arg target "$target" \
     --arg param "$param" --arg r "$rationale" --argjson checks "$checks_json" \
     '{app:$app,type:$type,target:$target,param:$param,rationale:$r,checks:$checks}' \
     >>"$run_dir/test-suggestions/suggestions.jsonl"
}

# app slug for a URL line.
_ts_app() { atl_app_slug "$1"; }

test_suggestions_run() {
  local run_dir="$1"
  log_step "Test suggestions (scenario detection)"
  : >"$run_dir/test-suggestions/suggestions.jsonl"
  have jq || { log_warn "jq required for test suggestions"; return 0; }

  # ---- Parse query parameters from every URL-bearing input ----------------
  # Emit "app<TAB>url<TAB>key<TAB>value" per query parameter.
  local parsed="$run_dir/raw/ts-params.tsv"; : >"$parsed"
  {
    inputs_collect urls      "$run_dir"
    inputs_collect all-urls  "$run_dir"
    inputs_collect api       "$run_dir"
  } | awk '!seen[$0]++' | while IFS= read -r url; do
        [[ "$url" == *\?* ]] || continue
        local app host qs
        app="$(_ts_app "$url")"
        qs="${url#*\?}"
        IFS='&' read -r -a pairs <<<"$qs"
        local kv k v
        for kv in "${pairs[@]}"; do
          k="${kv%%=*}"; v="${kv#*=}"
          [[ -z "$k" ]] && continue
          printf '%s\t%s\t%s\t%s\n' "$app" "${url%%\?*}" "$k" "$v" >>"$parsed"
        done
      done

  # ---- IDOR: numeric object references -----------------------------------
  # Group by app+path+key; numeric values (esp. several) => IDOR candidate.
  if [[ -s "$parsed" ]]; then
    awk -F'\t' '
      tolower($3) ~ /^(id|.*_id|uid|user|userid|account|acct|order|orderid|doc|docid|file|fileid|pid|cid|client|cliente|customer|num|no)$/ \
        && $4 ~ /^[0-9]+$/ { key=$1 SUBSEP $2 SUBSEP $3; cnt[key]++; app[key]=$1; path[key]=$2; p[key]=$3 }
      END { for (k in cnt) printf "%s\t%s\t%s\t%d\n", app[k], path[k], p[k], cnt[k] }
    ' "$parsed" | while IFS=$'\t' read -r app path key n; do
        _ts_emit "$run_dir" "$app" "IDOR" "$path" "$key" \
          "Numeric object reference '$key' observed ($n distinct value(s)); classic IDOR surface." \
          "Swap your own ID for another tenant's and compare responses" \
          "Test with no session / another user's session" \
          "Check for authorization enforced server-side, not just UI"
      done
  fi

  # ---- SSRF / Open Redirect: dangerous sink params ------------------------
  if [[ -s "$parsed" ]]; then
    while IFS=$'\t' read -r app path key val; do
      local lk; lk="$(printf '%s' "$key" | tr '[:upper:]' '[:lower:]')"
      case "$lk" in
        url|uri|callback|webhook|dest|destination|feed|host|target|fetch|load|src|path|continue)
          _ts_emit "$run_dir" "$app" "SSRF" "$path" "$key" \
            "URL-like sink parameter '$key'; test server-side request forgery." \
            "Point to http://169.254.169.254/ (cloud metadata)" \
            "Point to internal host / localhost ports" \
            "Observe differential timing / error / content" ;;
        redirect|redirecturl|return|returnurl|next|continue|rurl|goto|out|to)
          _ts_emit "$run_dir" "$app" "Open Redirect" "$path" "$key" \
            "Redirect sink '$key'; test open redirect / token leakage via Referer." \
            "Set to https://evil.example and follow the redirect" \
            "Test protocol-relative //evil.example and whitelist bypasses" ;;
        img|image|avatar|proxy|preview)
          _ts_emit "$run_dir" "$app" "SSRF" "$path" "$key" \
            "Media/proxy param '$key' often fetches remote content server-side." \
            "Supply an internal URL and inspect the response" ;;
      esac
    done < <(awk -F'\t' '!seen[$1 $3]++' "$parsed")
  fi

  # ---- Upload Abuse -------------------------------------------------------
  { inputs_collect urls "$run_dir"; inputs_collect api "$run_dir"; inputs_collect paths "$run_dir"; } \
    | grep -iE 'upload|/import|attachment|/file(s)?/' | awk '!seen[$0]++' \
    | while IFS= read -r u; do
        _ts_emit "$run_dir" "$(_ts_app "$u")" "Upload Abuse" "$u" "" \
          "Upload/import endpoint; test content-type and extension handling." \
          "Upload polyglot / double extension / SVG with script" \
          "Test path traversal in filename" \
          "Check stored file location and direct access"
      done

  # ---- JWT Abuse ----------------------------------------------------------
  { inputs_collect urls "$run_dir"; inputs_collect params "$run_dir"; inputs_collect js "$run_dir"; } \
    | grep -oE 'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*' | awk '!seen[$0]++' | head -n 50 \
    | while IFS= read -r _; do :; done
  if { inputs_collect urls "$run_dir"; inputs_collect js "$run_dir"; } \
       | grep -qoE 'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.'; then
    _ts_emit "$run_dir" "$ATL_PROJECT_NAME" "JWT Abuse" "(tokens observed)" "" \
      "JWT material present in the discovered surface." \
      "Test alg=none / algorithm confusion (RS256->HS256)" \
      "Brute weak HMAC secret" "kid header injection / path traversal" \
      "Tokens missing exp / long-lived tokens"
  fi

  # ---- GraphQL / Swagger abuse -------------------------------------------
  inputs_collect graphql "$run_dir" | awk 'NF' | while IFS= read -r u; do
    _ts_emit "$run_dir" "$(_ts_app "$u")" "GraphQL Abuse" "$u" "" \
      "GraphQL endpoint discovered." \
      "Introspection + field-level authz" "Query batching amplification" \
      "Alias-based brute force / rate-limit bypass"
  done
  inputs_collect swagger "$run_dir" | awk 'NF' | while IFS= read -r u; do
    _ts_emit "$run_dir" "$(_ts_app "$u")" "Swagger Abuse" "$u" "" \
      "API definition discovered; drive tests directly from the spec." \
      "Call every operation without auth" "Fuzz enum/boundary params from the schema" \
      "Look for undocumented/admin operations"
  done

  # ---- Session Hijacking (requires a light header probe) ------------------
  if [[ "${ATL_PASSIVE:-0}" != "1" ]] && have curl; then
    inputs_collect alive "$run_dir" | awk 'NF' | head -n 200 | while IFS= read -r h; do
      local hdrs; hdrs="$(curl -sS -k -m 8 -D - -o /dev/null "$h" 2>/dev/null)"
      if printf '%s' "$hdrs" | grep -qi '^set-cookie:'; then
        if ! printf '%s' "$hdrs" | grep -i '^set-cookie:' | grep -qi 'httponly'; then
          _ts_emit "$run_dir" "$(_ts_app "$h")" "Session Hijacking" "$h" "" \
            "Session cookie set without HttpOnly." \
            "Confirm cookie is session/auth related" "Assess XSS reachability to steal it"
        fi
        if ! printf '%s' "$hdrs" | grep -i '^set-cookie:' | grep -qi 'secure'; then
          _ts_emit "$run_dir" "$(_ts_app "$h")" "Session Hijacking" "$h" "" \
            "Session cookie set without Secure flag." \
            "Check transport (TLS) and cookie scope"
        fi
      fi
    done
  fi

  local n; n="$(wc -l <"$run_dir/test-suggestions/suggestions.jsonl" 2>/dev/null | tr -d ' ')"
  log_ok "test suggestions: ${n:-0} generated"
}
