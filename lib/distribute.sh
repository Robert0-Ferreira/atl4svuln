#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/distribute.sh
# Split the staging run into per-application trees. Applications are NEVER
# mixed: each gets independent findings, evidence, screenshots and
# test-suggestions under apps/<slug>/runs/<stamp>/.
# =============================================================================

distribute_run() {
  local staging="$1" stamp="$2"
  local sf="$staging/findings.jsonl"
  local ss="$staging/test-suggestions/suggestions.jsonl"
  have jq || { log_warn "jq required to distribute"; return 1; }
  log_step "Distributing findings per application"

  # The set of applications = union of apps in findings + suggestions.
  local apps_file="$staging/raw/app-set.txt"
  {
    [[ -s "$sf" ]] && jq -r '.app' "$sf" 2>/dev/null
    [[ -s "$ss" ]] && jq -r '.app' "$ss" 2>/dev/null
  } | awk 'NF' | awk '!seen[$0]++' >"$apps_file"

  [[ -s "$apps_file" ]] || { log_warn "no applications to distribute"; return 0; }

  local app
  while IFS= read -r app; do
    [[ -z "$app" ]] && continue
    local slug; slug="$(atl_app_slug "$app")"
    local app_run; app_run="$(ws_app_run "$slug" "$stamp")" || continue

    # --- findings for this app -------------------------------------------
    local appf="$app_run/findings.jsonl"; : >"$appf"
    [[ -s "$sf" ]] && jq -c --arg a "$app" 'select(.app==$a)' "$sf" >"$appf" 2>/dev/null

    # Write one JSON file per finding into the two-axis tree + copy evidence.
    if [[ -s "$appf" ]]; then
      while IFS= read -r line; do
        local id conf sev
        id="$(jq -r '.id // .dedup_key' <<<"$line")"
        conf="$(jq -r '.confidence' <<<"$line")"
        sev="$(jq -r '.severity' <<<"$line")"
        [[ "$conf" == "confirmed" || "$conf" == "suspected" ]] || conf="suspected"
        case "$sev" in critical|high|medium|low|info) ;; *) sev="info" ;; esac
        local dest="$app_run/findings/$conf/$sev"
        atl_mkdir "$dest"
        # Copy referenced evidence into the app run and rewrite paths.
        local -a evs=(); mapfile -t evs < <(jq -r '.evidence[]?' <<<"$line" 2>/dev/null)
        local newline="$line" ev base
        for ev in "${evs[@]}"; do
          [[ -z "$ev" ]] && continue
          base="$(basename "$ev")"
          if [[ -f "$staging/$ev" ]]; then
            cp -f "$staging/$ev" "$app_run/evidence/$base" 2>/dev/null
          fi
        done
        # Rewrite evidence array to app-relative basenames.
        newline="$(jq -c '.evidence = ((.evidence // []) | map("evidence/" + (split("/")|last)))' <<<"$line" 2>/dev/null)"
        printf '%s\n' "$newline" | jq . >"$dest/$id.json" 2>/dev/null
      done <"$appf"
    fi

    # --- test suggestions for this app -----------------------------------
    local appts="$app_run/test-suggestions/suggestions.jsonl"; : >"$appts"
    [[ -s "$ss" ]] && jq -c --arg a "$app" 'select(.app==$a)' "$ss" >"$appts" 2>/dev/null
    # Human-readable markdown per type.
    if [[ -s "$appts" ]]; then
      _distribute_ts_markdown "$appts" "$app_run/test-suggestions"
    fi

    # --- screenshots: copy captures whose filename references this host ---
    local host; host="${app#*://}"; host="${host%%/*}"
    find "$staging/screenshots" -type f \( -name '*.png' -o -name '*.jpeg' -o -name '*.jpg' \) 2>/dev/null \
      | grep -iF "$host" 2>/dev/null \
      | while IFS= read -r shot; do cp -f "$shot" "$app_run/screenshots/" 2>/dev/null; done

    # --- per-app summary --------------------------------------------------
    dashboard_app_summary "$app_run" "$slug" "$stamp"
    _distribute_diff "$slug" "$stamp" "$app_run"
    ws_mark_latest "$slug" "$stamp"
    log_ok "app: $slug -> $(jq -s length "$appf" 2>/dev/null) finding(s)"
  done <"$apps_file"
}

# Render suggestions.jsonl into one markdown file per scenario type.
_distribute_ts_markdown() {
  local src="$1" outdir="$2"
  local type
  jq -r '.type' "$src" 2>/dev/null | awk 'NF' | awk '!seen[$0]++' | while IFS= read -r type; do
    local slug; slug="$(printf '%s' "$type" | tr '[:upper:] ' '[:lower:]-')"
    {
      printf '# %s — test suggestions\n\n' "$type"
      jq -r --arg t "$type" '
        select(.type==$t)
        | "## " + (.target // "(surface)")
          + (if .param!="" and .param!=null then "  (param: `" + .param + "`)" else "" end)
          + "\n\n" + (.rationale // "") + "\n\n"
          + ((.checks // []) | map("- [ ] " + .) | join("\n")) + "\n"
      ' "$src" 2>/dev/null
    } >"$outdir/$slug.md"
  done
}

# Compare with the previous run of the same app: new findings since last time.
_distribute_diff() {
  local slug="$1" stamp="$2" app_run="$3"
  local runs_dir="$ATL_OUT_DIR/apps/$slug/runs"
  local prev
  prev="$(find "$runs_dir" -maxdepth 1 -mindepth 1 -type d ! -name "$stamp" 2>/dev/null | sort | tail -1)"
  [[ -n "$prev" && -s "$prev/findings.jsonl" ]] || return 0
  have jq || return 0
  jq -s -c '.[0] as $prev | .[1] | map(select(.dedup_key as $k | ($prev|map(.dedup_key)|index($k))|not))' \
     <(jq -s . "$prev/findings.jsonl") <(jq -s . "$app_run/findings.jsonl") \
     2>/dev/null | jq -c '.[]?' >"$app_run/new-findings.jsonl" 2>/dev/null
  local n; n="$(wc -l <"$app_run/new-findings.jsonl" 2>/dev/null | tr -d ' ')"
  [[ "${n:-0}" -gt 0 ]] && log_info "app $slug: ${n} new finding(s) since previous run"
}
