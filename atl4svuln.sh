#!/usr/bin/env bash
# =============================================================================
#  ATL4SVULN — Atlas Security Suite · Module 3
#  Intelligent vulnerability discovery, correlation & prioritization.
#  Consumes ATL4SDNS + ATL4SAPP artifacts. Fewer findings, better findings.
#
#  Usage:
#    atl4svuln [NAME] [options]
#    atl4svuln --project ./proj --profile deep --html
#    atl4svuln -u https://portal.example.com --passive
#
#  This is an ORCHESTRATOR of open-source tooling for authorized security
#  assessment. Scan only assets you are permitted to test.
# =============================================================================
set -o pipefail
IFS=$' \t\n'

ATL_VERSION="1.1.0"

# --- Resolve our own location (symlink-safe) --------------------------------
_self="${BASH_SOURCE[0]}"
while [[ -h "$_self" ]]; do
  _dir="$(cd -P "$(dirname "$_self")" >/dev/null 2>&1 && pwd)"
  _self="$(readlink "$_self")"; [[ "$_self" != /* ]] && _self="$_dir/$_self"
done
ATL_ROOT="$(cd -P "$(dirname "$_self")" >/dev/null 2>&1 && pwd)"
ATL_LIB_DIR="$ATL_ROOT/lib"

# --- Load libraries (trusted, shipped with the tool) ------------------------
# shellcheck source=/dev/null
for _m in utils logging banner workspace inputs tech findings \
          nuclei_engine secrets api_security graphql cloud screenshots \
          dedup classify correlation test_suggestions threatintel \
          baseline distribute dashboard export deps; do
  if [[ -r "$ATL_LIB_DIR/$_m.sh" ]]; then
    source "$ATL_LIB_DIR/$_m.sh"
  else
    echo "FATAL: missing library $ATL_LIB_DIR/$_m.sh" >&2; exit 2
  fi
done

# --- Defaults / option state ------------------------------------------------
OPT_NAME="" OPT_PROJECT="" OPT_WORKSPACE="" OPT_INPUT_DIR=""
OPT_PROFILE="normal" OPT_URL="" OPT_TARGETS=""
OPT_JSON=0 OPT_CSV=0 OPT_HTML=0
OPT_PRESERVE=0 DO_SCAN=1
OPT_BASELINE="" OPT_SAVE_BASELINE=0
ACTION="scan"

usage() {
  cat <<EOF
${C_BOLD}ATL4SVULN v$ATL_VERSION${C_RESET} — Atlas Security Suite · Vulnerability Intelligence

${C_BOLD}USAGE${C_RESET}
  atl4svuln [NAME] [options]

${C_BOLD}WORKSPACE${C_RESET} (agnostic — no fixed paths)
  --project DIR        use DIR as the project directory
  --workspace DIR      workspace root (project = DIR/NAME)
  --name NAME          project name (default: current dir name)
  \$ATL4S_WORKSPACE     env workspace root (same contract as ATL4SDNS/APP)

${C_BOLD}INPUTS${C_RESET}
  --input-dir DIR      extra dir to read ATL4SDNS/ATL4SAPP artifacts from
  -u, --url URL        scan a single target (seeds the surface)
  -t, --targets FILE   scan targets from FILE (one per line)
  --only-input         ignore upstream artifacts; use -u/-t seed only

${C_BOLD}SCAN${C_RESET}
  -p, --profile P      light | normal | aggressive | deep   (default: normal)
  --passive            no active HTTP/GraphQL probes (nuclei still runs)
  --preserve           forensic: keep staging + raw artifacts
  --baseline FILE      suppress accepted-risk findings (dedup_keys in FILE)
  --save-baseline      write current keys to <project>/.atl4s-baseline

${C_BOLD}OUTPUT${C_RESET}
  --json               export export/findings.json
  --csv                export export/findings.csv
  --html               (re)build summary.html dashboard

${C_BOLD}MAINTENANCE${C_RESET}
  --check              check dependencies
  --install-deps       best-effort install of supported tools
  --update             refresh threat-intel (CISA KEV) + nuclei templates
  --self-update        pull the framework from GitHub and reinstall (/opt)
  dashboard            rebuild the consolidated dashboard only
  -v, --verbose        verbose logging
  -q, --quiet          quiet (errors only)
  --no-anim            skip the intro animation
  -V, --version        print version
  -h, --help           this help

${C_DIM}CONFIRMED = objective evidence · SUSPECTED = hypothesis to verify.
IDOR/SSRF/Open Redirect/Auth-bypass/Business-logic are never auto-promoted.${C_RESET}
EOF
}

version() {
  printf 'ATL4SVULN %s (Atlas Security Suite)\n' "$ATL_VERSION"
  local t
  for t in nuclei httpx gowitness gitleaks trufflehog dalfox jq curl; do
    if have "$t"; then printf '  %-11s %s\n' "$t" "$("$t" --version 2>/dev/null | head -1 || echo present)"
    else printf '  %-11s %s\n' "$t" "-"; fi
  done
}

# --- Argument parsing (no eval; explicit cases) -----------------------------
parse_args() {
  while (( $# )); do
    case "$1" in
      scan)          ACTION="scan"; shift ;;
      dashboard)     ACTION="dashboard"; shift ;;
      update)        ACTION="update"; shift ;;
      check)         ACTION="check"; shift ;;
      --project)     OPT_PROJECT="${2:?}"; shift 2 ;;
      --workspace)   OPT_WORKSPACE="${2:?}"; shift 2 ;;
      --name)        OPT_NAME="${2:?}"; shift 2 ;;
      --input-dir)   OPT_INPUT_DIR="${2:?}"; shift 2 ;;
      -u|--url)      OPT_URL="${2:?}"; shift 2 ;;
      -t|--targets)  OPT_TARGETS="${2:?}"; shift 2 ;;
      --only-input)  ATL_ONLY_INPUT=1; shift ;;
      -p|--profile)  OPT_PROFILE="${2:?}"; shift 2 ;;
      --passive)     ATL_PASSIVE=1; shift ;;
      --preserve)    OPT_PRESERVE=1; shift ;;
      --baseline)    OPT_BASELINE="${2:?}"; shift 2 ;;
      --save-baseline) OPT_SAVE_BASELINE=1; shift ;;
      --json)        OPT_JSON=1; shift ;;
      --csv)         OPT_CSV=1; shift ;;
      --html)        OPT_HTML=1; shift ;;
      --check)       ACTION="check"; shift ;;
      --install-deps) ACTION="install-deps"; shift ;;
      --update)      ACTION="update"; shift ;;
      --self-update) ACTION="self-update"; shift ;;
      -v|--verbose)  ATL_VERBOSE=1; shift ;;
      -q|--quiet)    ATL_QUIET=1; shift ;;
      --no-anim)     ATL4S_NO_ANIM=1; shift ;;
      -V|--version)  version; exit 0 ;;
      -h|--help)     usage; exit 0 ;;
      --)            shift; break ;;
      -*)            log_err "unknown option: $1"; usage; exit 2 ;;
      *)             [[ -z "$OPT_NAME" ]] && OPT_NAME="$1"; shift ;;
    esac
  done
  export ATL_VERBOSE ATL_QUIET ATL4S_NO_ANIM ATL_PASSIVE ATL_ONLY_INPUT
}

# --- Seed the surface from -u/-t into an override input dir -----------------
seed_inputs() {
  local staging="$1"
  [[ -z "$OPT_URL$OPT_TARGETS" ]] && return 0
  local seed="$staging/raw/seed"; atl_mkdir "$seed"
  {
    [[ -n "$OPT_URL" ]] && printf '%s\n' "$OPT_URL"
    [[ -n "$OPT_TARGETS" && -f "$OPT_TARGETS" ]] && atl_read_list "$OPT_TARGETS"
  } | awk 'NF' | awk '!seen[$0]++' >"$seed/alive.txt"
  cp -f "$seed/alive.txt" "$seed/all-assets.txt"
  cp -f "$seed/alive.txt" "$seed/urls.txt"
  ATL_INPUT_OVERRIDE="$seed"
  log_info "seeded $(atl_count "$seed/alive.txt") target(s) from -u/-t"
}

# --- The scan pipeline ------------------------------------------------------
run_scan() {
  local stamp; stamp="$(now_stamp)"
  local staging; staging="$(ws_new_staging "$stamp")" || { log_err "staging failed"; exit 1; }
  log_bind_run "$staging"
  findings_init "$staging"
  ws_touch_module

  [[ -n "$OPT_INPUT_DIR" ]] && ATL_INPUT_OVERRIDE="$OPT_INPUT_DIR"
  seed_inputs "$staging"

  log_step "Surface intake (ATL4SDNS + ATL4SAPP artifacts)"
  inputs_report "$staging" | tee "$staging/inputs-report.txt" | sed 's/^/    /'
  local tgtfile; tgtfile="$(inputs_build_target_file "$staging")"
  log_info "scan surface: $(atl_count "$tgtfile") target(s) · profile=$OPT_PROFILE${ATL_PASSIVE:+ · passive}"

  # --- Discovery engines (emit raw findings) -------------------------------
  nuclei_run      "$staging" "_surface" "$OPT_PROFILE"
  secrets_run     "$staging" "_surface" "$OPT_PROFILE"
  api_run         "$staging" "_surface" "$OPT_PROFILE"
  graphql_run     "$staging" "_surface" "$OPT_PROFILE"
  cloud_run       "$staging" "_surface" "$OPT_PROFILE"

  # --- Intelligence layer --------------------------------------------------
  dedup_run          "$staging"     # consolidate (single finding per issue)
  classify_run       "$staging"     # enforce two-axis + no-auto-promote rule
  correlation_run    "$staging"     # cross-signal correlated findings
  threat_run         "$staging"     # KEV/EPSS correlation + priority scoring
  baseline_apply     "$staging"     # suppress accepted-risk findings (--baseline)
  test_suggestions_run "$staging"   # scenario-based manual test hypotheses

  # --- Evidence ------------------------------------------------------------
  screenshots_run "$staging" "_surface" "$OPT_PROFILE"

  # --- Per-application distribution + dashboards ---------------------------
  distribute_run  "$staging" "$stamp"
  dashboard_project "$stamp"

  # --- Exports -------------------------------------------------------------
  [[ "$OPT_JSON$OPT_CSV$OPT_HTML" != "000" ]] && \
    export_run "$stamp" "$OPT_JSON" "$OPT_CSV" "$OPT_HTML"

  # Persist current keys as the new baseline (accept everything found now).
  [[ "${OPT_SAVE_BASELINE:-0}" == "1" ]] && baseline_save "$ATL_PROJECT_DIR/.atl4s-baseline"

  # --- Housekeeping --------------------------------------------------------
  if [[ "$OPT_PRESERVE" == "1" ]]; then
    log_info "preserve: staging kept at $staging"
  else
    # Keep events + reports; drop heavy raw staging unless forensic.
    rm -rf "$staging/raw" 2>/dev/null
  fi

  scan_summary "$stamp"
}

scan_summary() {
  local stamp="$1" s="$ATL_OUT_DIR/summary.json"
  [[ -s "$s" ]] || return 0
  have jq || return 0
  printf '\n%s==== ATL4SVULN summary · %s ====%s\n' "$C_BOLD" "$ATL_PROJECT_NAME" "$C_RESET"
  jq -r '
    "  Confirmed : C:\(.confirmed.critical) H:\(.confirmed.high) M:\(.confirmed.medium) L:\(.confirmed.low) I:\(.confirmed.info)  (total \(.confirmed.total))",
    "  Suspected : C:\(.suspected.critical) H:\(.suspected.high) M:\(.suspected.medium) L:\(.suspected.low) I:\(.suspected.info)  (total \(.suspected.total))",
    "  On KEV    : \(.kev_findings)",
    "  Apps      : \(.applications|length)",
    "  Tests     : " + ((.test_suggestions|to_entries|map("\(.key):\(.value)")|join("  ")) // "none")
  ' "$s"
  printf '  %sDashboard%s : %s\n' "$C_CYAN" "$C_RESET" "$ATL_OUT_DIR/summary.html"
}

# --- Self-update (pull framework from GitHub + reinstall) -------------------
ATL4SVULN_REPO="${ATL4SVULN_REPO:-https://github.com/Robert0-Ferreira/atl4svuln}"
cmd_self_update() {
  have git || { log_err "git is required for --self-update"; return 1; }
  local tmp; tmp="$(mktemp -d)" || return 1
  log_step "Self-update from $ATL4SVULN_REPO"
  if git clone --depth 1 "$ATL4SVULN_REPO" "$tmp/src" >/dev/null 2>&1; then
    if [[ -x "$tmp/src/install.sh" ]]; then
      log_info "running installer (needs sudo for /opt)"
      ( cd "$tmp/src" && sudo ./install.sh ) && log_ok "ATL4SVULN updated" || { log_err "install failed"; rm -rf "$tmp"; return 1; }
    else
      log_err "install.sh not found in repository"; rm -rf "$tmp"; return 1
    fi
  else
    log_err "clone failed — repo private/offline? set ATL4SVULN_REPO or reinstall manually"
    rm -rf "$tmp"; return 1
  fi
  rm -rf "$tmp"
}

# --- Main -------------------------------------------------------------------
main() {
  parse_args "$@"
  log_init

  if ! atl_valid_profile "$OPT_PROFILE"; then
    log_err "invalid profile: $OPT_PROFILE (light|normal|aggressive|deep)"; exit 2
  fi

  case "$ACTION" in
    check)        banner_show "Dependency check"; deps_check; exit $? ;;
    install-deps) banner_show "Install dependencies"; deps_install; exit 0 ;;
    update)
      banner_show "Threat-intel update"
      ws_resolve "$OPT_PROJECT" "$OPT_WORKSPACE" "$OPT_NAME" || exit 1
      threat_update
      have nuclei && { log_step "Updating nuclei templates"; nuclei -update-templates -silent 2>/dev/null || log_warn "nuclei template update failed"; }
      exit 0 ;;
    self-update)  banner_show "Self-update"; cmd_self_update; exit $? ;;
    dashboard)
      ws_resolve "$OPT_PROJECT" "$OPT_WORKSPACE" "$OPT_NAME" || exit 1
      banner_show "Rebuild dashboard"; dashboard_project "manual-$(now_stamp)"; exit 0 ;;
    scan)
      banner_show
      have jq || { log_err "jq is required (run: atl4svuln --install-deps)"; exit 2; }
      ws_resolve "$OPT_PROJECT" "$OPT_WORKSPACE" "$OPT_NAME" || exit 1
      log_info "project: $ATL_PROJECT_DIR"
      run_scan ;;
    *) usage; exit 2 ;;
  esac
}

main "$@"
