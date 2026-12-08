#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/dashboard.sh
# Generates summary.json + summary.html at two levels:
#   - per application  : apps/<slug>/runs/<stamp>/summary.json
#   - whole project    : atl4svuln/summary.{json,html}  (consolidated view)
# Includes confidence x severity matrices, test-suggestion tallies,
# technologies, a run timeline and run-to-run comparison.
# =============================================================================

# Count helper: emit a jq object of severity counts for a confidence level.
_count_matrix() {
  local file="$1" conf="$2"
  jq -s --arg c "$conf" '
    [ .[] | select(.confidence==$c) ] as $f
    | { critical: ([$f[]|select(.severity=="critical")]|length),
        high:     ([$f[]|select(.severity=="high")]|length),
        medium:   ([$f[]|select(.severity=="medium")]|length),
        low:      ([$f[]|select(.severity=="low")]|length),
        info:     ([$f[]|select(.severity=="info")]|length),
        total:    ($f|length) }
  ' "$file" 2>/dev/null
}

# Per-application summary.json
dashboard_app_summary() {
  local app_run="$1" slug="$2" stamp="$3"
  have jq || return 0
  local f="$app_run/findings.jsonl" ts="$app_run/test-suggestions/suggestions.jsonl"
  [[ -s "$f" ]] || echo '' >"$f"

  local confirmed suspected tstally top
  confirmed="$(_count_matrix "$f" confirmed)"; [[ -n "$confirmed" ]] || confirmed='{}'
  suspected="$(_count_matrix "$f" suspected)"; [[ -n "$suspected" ]] || suspected='{}'
  if [[ -s "$ts" ]]; then
    tstally="$(jq -s 'group_by(.type)|map({key:.[0].type,value:length})|from_entries' "$ts" 2>/dev/null)"
  fi
  [[ -n "$tstally" ]] || tstally='{}'
  # Top findings by priority.
  top="$(jq -s 'sort_by(-(.priority//0))|.[0:10]|map({title,app,severity,confidence,priority:(.priority//0),kev:(.kev//false),target})' "$f" 2>/dev/null)"
  top="${top:-[]}"

  jq -n --arg app "$slug" --arg run "$stamp" --arg gen "$(now_iso)" \
     --arg ver "${ATL_VERSION:-0}" \
     --argjson confirmed "$confirmed" --argjson suspected "$suspected" \
     --argjson ts "$tstally" --argjson top "$top" \
     '{app:$app,run:$run,generated:$gen,version:$ver,
       confirmed:$confirmed,suspected:$suspected,
       test_suggestions:$ts,top_findings:$top}' \
     >"$app_run/summary.json" 2>/dev/null
}

# Consolidated project dashboard.
dashboard_project() {
  local stamp="$1"
  have jq || { log_warn "jq required for dashboard"; return 0; }
  log_step "Building consolidated project dashboard"

  local apps_root="$ATL_OUT_DIR/apps"
  atl_mkdir "$ATL_OUT_DIR/.staging/$stamp" || return 1
  local combined="$ATL_OUT_DIR/.staging/$stamp/all-findings.jsonl"
  : >"$combined"
  # Gather latest findings per app.
  local d
  for d in "$apps_root"/*/latest; do
    [[ -e "$d/findings.jsonl" ]] && cat "$d/findings.jsonl" >>"$combined"
  done

  local confirmed suspected tstally apps_json techs runs
  confirmed="$(_count_matrix "$combined" confirmed)"; [[ -n "$confirmed" ]] || confirmed='{}'
  suspected="$(_count_matrix "$combined" suspected)"; [[ -n "$suspected" ]] || suspected='{}'

  # Test suggestion tally across all apps' latest.
  : >"$ATL_OUT_DIR/.staging/$stamp/all-ts.jsonl"
  for d in "$apps_root"/*/latest; do
    [[ -e "$d/test-suggestions/suggestions.jsonl" ]] && \
      cat "$d/test-suggestions/suggestions.jsonl" >>"$ATL_OUT_DIR/.staging/$stamp/all-ts.jsonl"
  done
  if [[ -s "$ATL_OUT_DIR/.staging/$stamp/all-ts.jsonl" ]]; then
    tstally="$(jq -s 'group_by(.type)|map({key:.[0].type,value:length})|from_entries' "$ATL_OUT_DIR/.staging/$stamp/all-ts.jsonl" 2>/dev/null)"
  fi
  [[ -n "$tstally" ]] || tstally='{}'

  # Per-app rollup.
  apps_json="$(
    for d in "$apps_root"/*/latest; do
      [[ -e "$d/summary.json" ]] || continue
      cat "$d/summary.json"
    done | jq -s 'map({app,run,
        confirmed_total:(.confirmed.total//0),
        suspected_total:(.suspected.total//0),
        confirmed:.confirmed,suspected:.suspected,
        test_suggestions:.test_suggestions})' 2>/dev/null
  )"; apps_json="${apps_json:-[]}"

  techs="$(tech_detected "$ATL_OUT_DIR/.staging/$stamp" 2>/dev/null | jq -R . | jq -cs . 2>/dev/null)"
  techs="${techs:-[]}"
  runs="$(find "$apps_root" -maxdepth 3 -type d -path '*/runs/*' -printf '%f\n' 2>/dev/null | awk '!seen[$0]++' | sort | jq -R . | jq -cs . 2>/dev/null)"
  runs="${runs:-[]}"

  local kev_total
  kev_total="$(jq -s '[.[]|select(.kev==true)]|length' "$combined" 2>/dev/null)"

  [[ -n "$kev_total" ]] || kev_total=0
  jq -n --arg project "$ATL_PROJECT_NAME" --arg gen "$(now_iso)" \
     --arg ver "${ATL_VERSION:-0}" --arg run "$stamp" \
     --argjson confirmed "$confirmed" --argjson suspected "$suspected" \
     --argjson ts "$tstally" --argjson apps "$apps_json" \
     --argjson techs "$techs" --argjson runs "$runs" \
     --argjson kev "$kev_total" \
     '{project:$project,generated:$gen,version:$ver,latest_run:$run,
       kev_findings:$kev,
       confirmed:$confirmed,suspected:$suspected,test_suggestions:$ts,
       technologies:$techs,runs:$runs,applications:$apps}' \
     >"$ATL_OUT_DIR/summary.json" 2>/dev/null

  dashboard_html "$ATL_OUT_DIR/summary.json" "$ATL_OUT_DIR/summary.html"
  log_ok "dashboard: $ATL_OUT_DIR/summary.html"
}

# Render summary.json -> self-contained summary.html using the template.
# The JSON is injected LITERALLY by splitting the template around the marker,
# so URLs with '&' and JSON backslash escapes are never mangled.
dashboard_html() {
  local json="$1" html="$2"
  local tpl="$ATL_ROOT/templates/dashboard.html.tpl"
  [[ -f "$tpl" ]] || { log_warn "dashboard template missing"; return 0; }
  local marker='__ATL4S_DATA__'
  : >"$html"
  # 1) everything up to (and the prefix of) the marker line.
  awk -v m="$marker" '
    { i=index($0,m);
      if(i>0){ printf "%s", substr($0,1,i-1); exit }
      print }' "$tpl" >>"$html"
  # 2) the JSON payload, verbatim.
  cat "$json" >>"$html"
  # 3) the suffix of the marker line and everything after it.
  awk -v m="$marker" '
    found { print; next }
    { i=index($0,m);
      if(i>0){ print substr($0,i+length(m)); found=1 } }' "$tpl" >>"$html"
}
