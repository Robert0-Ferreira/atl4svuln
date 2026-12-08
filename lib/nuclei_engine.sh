#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/nuclei_engine.sh
# Nuclei is the primary engine. We drive it with:
#   - technology-aware tags (from lib/tech.sh)
#   - category scoping by profile
#   - JSONL output parsed into the canonical finding model
#
# Categories mirrored on disk/intel:
#   exposure cve misconfiguration technologies cloud git secrets files api auth
#
# All invocations are argv arrays (no eval, no shell string building).
# =============================================================================

# Map nuclei template severity -> our severity (identity, clamped).
_nuclei_sev() {
  case "$1" in
    critical|high|medium|low|info) printf '%s' "$1" ;;
    unknown|"") printf 'info' ;;
    *) printf 'info' ;;
  esac
}

# Decide confidence from template tags/category.
# Nuclei "matched-at" is objective evidence -> confirmed, EXCEPT fuzzing/
# intrusive/dast templates which only indicate a *possible* issue -> suspected.
_nuclei_conf() {
  local tags="$1"
  case ",$tags," in
    *,fuzz,*|*,fuzzing,*|*,dast,*|*,intrusive,*|*,blind,*|*,oast,*)
      printf 'suspected' ;;
    *) printf 'confirmed' ;;
  esac
}

# Profile -> nuclei tuning + category tag set.
_nuclei_profile_args() {
  local profile="$1"
  case "$profile" in
    light)      printf '%s\n' "-rl" "80" "-c" "20" "-timeout" "8" ;;
    normal)     printf '%s\n' "-rl" "150" "-c" "25" "-timeout" "10" ;;
    aggressive) printf '%s\n' "-rl" "300" "-c" "40" "-timeout" "10" ;;
    deep)       printf '%s\n' "-rl" "300" "-c" "50" "-timeout" "12" ;;
    *)          printf '%s\n' "-rl" "150" "-c" "25" "-timeout" "10" ;;
  esac
}

# Base categories (nuclei tags) scanned by profile, before tech-aware tags.
_nuclei_profile_tags() {
  local profile="$1"
  case "$profile" in
    light)      printf 'exposure,misconfig' ;;
    normal)     printf 'exposure,misconfig,cve,tech,default-login' ;;
    aggressive) printf 'exposure,misconfig,cve,tech,default-login,takeover,config' ;;
    deep)       printf '' ;;   # empty = full template set (no tag filter)
    *)          printf 'exposure,misconfig,cve' ;;
  esac
}

nuclei_run() {
  local run_dir="$1" app_slug="$2" profile="$3"

  if ! have nuclei; then
    log_warn "nuclei not found — skipping core engine (install with --install-deps)"
    return 0
  fi

  local target_file; target_file="$(inputs_build_target_file "$run_dir")"
  if [[ ! -s "$target_file" ]]; then
    log_warn "no upstream targets to scan (alive/all-assets/urls empty)"
    return 0
  fi

  local out="$run_dir/raw/nuclei.jsonl"
  : >"$out"

  # Assemble tags: profile base + technology-aware.
  local base_tags tech_tags all_tags
  base_tags="$(_nuclei_profile_tags "$profile")"
  tech_tags="$(tech_tags_for "$run_dir")"
  all_tags="$base_tags"
  [[ -n "$tech_tags" ]] && all_tags="${all_tags:+$all_tags,}$tech_tags"

  # Build argv safely.
  local -a args=(nuclei -l "$target_file" -jsonl -o "$out"
                 -stats -silent -no-color -disable-update-check)
  # Tuning per profile.
  local line
  while IFS= read -r line; do args+=("$line"); done < <(_nuclei_profile_args "$profile")
  # Tag scoping (deep = full set, so skip -tags).
  [[ -n "$all_tags" ]] && args+=(-tags "$all_tags")
  # Aggressive/deep enable severity breadth; light trims info noise.
  [[ "$profile" == "light" ]] && args+=(-severity "low,medium,high,critical")

  log_step "Nuclei engine ($profile) · tags=${all_tags:-<full>}"
  log_debug "nuclei argv: ${args[*]}"

  # Run. Never let a non-zero exit abort the whole orchestrator.
  "${args[@]}" 2>>"$run_dir/raw/nuclei.stderr" || \
    log_warn "nuclei exited non-zero (partial results kept)"

  nuclei_parse "$run_dir" "$app_slug" "$out"
}

# Parse nuclei JSONL -> raw findings.
nuclei_parse() {
  local run_dir="$1" app_slug="$2" out="$3"
  [[ -s "$out" ]] || { log_info "nuclei: no matches"; return 0; }

  local n=0 line
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    # Extract every field in ONE jq pass (TSV), then split in bash.
    local tsv tid name sev tags matched host cve refs extracted category
    # Join with a unit separator (0x1F, non-whitespace) so empty fields are
    # preserved by `read` (a tab would be collapsed and shift the columns).
    tsv="$(jq -r '[
        (."template-id" // .template_id // "nuclei"),
        (.info.name // ."template-id" // "Nuclei match"),
        (.info.severity // "info"),
        ((.info.tags // []) | if type=="array" then join(",") else tostring end),
        (."matched-at" // .matched_at // .host // ""),
        (.host // ""),
        ((.info.classification."cve-id" // []) | if type=="array" then join(" ") else tostring end),
        ((.info.reference // []) | if type=="array" then join(" ") else tostring end),
        ((."extracted-results" // []) | if type=="array" then join(" ") else tostring end)
      ] | map(tostring | gsub("[\r\n\u001f]";" ")) | join("\u001f")' <<<"$line" 2>/dev/null)"
    IFS=$'\037' read -r tid name sev tags matched host cve refs extracted <<<"$tsv"
    [[ -z "$tid" ]] && tid="nuclei"

    sev="$(_nuclei_sev "$sev")"
    local conf; conf="$(_nuclei_conf "$tags")"
    # Map tags to our category buckets.
    category="$(_nuclei_category "$tags")"

    # Evidence: the raw nuclei json line.
    local ev
    ev="$(printf '%s' "$line" | jq . 2>/dev/null | finding_save_evidence "$run_dir" "nuclei-$tid-$(atl_hash "$matched").json")"

    local -a extra=()
    [[ -n "$cve"  ]] && for c in $cve;  do extra+=(--cve "$c"); done
    [[ -n "$refs" ]] && for r in $refs; do extra+=(--ref "$r"); done

    finding_emit \
      --app "$(atl_app_slug "${matched:-$host}")" --title "$name" --category "$category" \
      --severity "$sev" --confidence "$conf" \
      --target "${matched:-$host}" --tool nuclei --template-id "$tid" \
      --evidence "$ev" --tag nuclei \
      --desc "${extracted:+Extracted: $extracted}" "${extra[@]}"
    ((n++))
  done <"$out"
  log_ok "nuclei: parsed $n raw finding(s)"
}

# Tag set -> our on-disk category.
_nuclei_category() {
  local tags=",$1,"
  case "$tags" in
    *,cve,*)        printf 'cve' ;;
    *,secret,*|*,token,*) printf 'secrets' ;;
    *,exposure,*|*,exposed,*) printf 'exposure' ;;
    *,misconfig,*|*,config,*) printf 'misconfiguration' ;;
    *,cloud,*|*,aws,*|*,azure,*|*,gcp,*) printf 'cloud' ;;
    *,git,*)        printf 'git' ;;
    *,auth,*|*,default-login,*|*,oauth,*) printf 'auth' ;;
    *,api,*|*,swagger,*|*,openapi,*|*,graphql,*) printf 'api' ;;
    *,file,*|*,files,*|*,backup,*) printf 'files' ;;
    *,tech,*|*,detect,*) printf 'technologies' ;;
    *) printf 'exposure' ;;
  esac
}
