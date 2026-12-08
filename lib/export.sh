#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/export.sh
# Export the consolidated results in the requested formats.
#   --json : atl4svuln/export/findings.json   (array of all latest findings)
#   --csv  : atl4svuln/export/findings.csv
#   --html : atl4svuln/summary.html           (the dashboard)
# =============================================================================

export_run() {
  local stamp="$1" want_json="$2" want_csv="$3" want_html="$4"
  have jq || { log_warn "jq required for export"; return 0; }
  local edir="$ATL_OUT_DIR/export"; atl_mkdir "$edir"

  # Combine the latest findings across all apps.
  local combined="$edir/.all.jsonl"; : >"$combined"
  local d
  for d in "$ATL_OUT_DIR/apps"/*/latest; do
    [[ -e "$d/findings.jsonl" ]] && cat "$d/findings.jsonl" >>"$combined"
  done

  if [[ "$want_json" == "1" ]]; then
    jq -s 'sort_by(-(.priority//0))' "$combined" >"$edir/findings.json" 2>/dev/null
    log_ok "export: $edir/findings.json"
  fi

  if [[ "$want_csv" == "1" ]]; then
    {
      printf 'app,confidence,severity,priority,kev,category,title,target,tools,cve,template_id\n'
      jq -r '
        [ .app, .confidence, .severity, (.priority//0|tostring),
          (.kev//false|tostring), .category, .title, .target,
          ((.tools//[])|join("|")), ((.cve//[])|join("|")), (.template_id//"") ]
        | @csv' "$combined" 2>/dev/null
    } >"$edir/findings.csv"
    log_ok "export: $edir/findings.csv"
  fi

  if [[ "$want_html" == "1" ]]; then
    [[ -f "$ATL_OUT_DIR/summary.html" ]] || dashboard_project "$stamp"
    log_ok "export: $ATL_OUT_DIR/summary.html"
    export_findings_html "$combined" "$ATL_OUT_DIR/findings.html"
  fi

  rm -f "$combined"
}

# Build the interactive, filterable findings report from the combined findings.
# JSON is injected LITERALLY (template split at the marker) so URLs with '&'
# and JSON escapes are never mangled.
export_findings_html() {
  local combined="$1" html="$2"
  have jq || return 0
  local tpl="$ATL_ROOT/templates/findings.html.tpl"
  [[ -f "$tpl" ]] || { log_warn "findings template missing"; return 0; }
  local json="$ATL_OUT_DIR/export/.findings.json"
  jq -s 'sort_by(-(.priority//0))
         | map({app,title,category,severity,confidence,target,priority:(.priority//0),
                kev:(.kev//false),cve:(.cve//[]),tools:(.tools//[])})' \
     "$combined" >"$json" 2>/dev/null
  [[ -s "$json" ]] || printf '[]' >"$json"
  local marker='__ATL4S_FINDINGS__'
  : >"$html"
  awk -v m="$marker" '{ i=index($0,m); if(i>0){ printf "%s", substr($0,1,i-1); exit } print }' "$tpl" >>"$html"
  cat "$json" >>"$html"
  awk -v m="$marker" 'found{print;next} { i=index($0,m); if(i>0){ print substr($0,i+length(m)); found=1 } }' "$tpl" >>"$html"
  rm -f "$json"
  log_ok "export: $html"
}
