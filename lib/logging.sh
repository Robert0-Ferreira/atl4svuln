#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/logging.sh
# Same logging contract as ATL4SDNS / ATL4SAPP:
#   - human line on stdout/stderr (respecting --quiet / --verbose)
#   - persistent run log under ~/.atl4svuln/logs/
#   - machine JSONL event stream inside the run directory
# =============================================================================

ATL_LOG_DIR="${ATL_LOG_DIR:-$HOME/.atl4svuln/logs}"
ATL_LOG_FILE=""          # set by log_init
ATL_EVENT_FILE=""        # set by log_bind_run (JSONL, per run)
ATL_VERBOSE="${ATL_VERBOSE:-0}"
ATL_QUIET="${ATL_QUIET:-0}"

log_init() {
  atl_mkdir "$ATL_LOG_DIR" || return 1
  ATL_LOG_FILE="$ATL_LOG_DIR/atl4svuln-$(date -u +%Y%m%d).log"
  : >>"$ATL_LOG_FILE"
}

# Bind a per-run JSONL event file (called once the run dir exists).
log_bind_run() {
  local run_dir="$1"
  [[ -d "$run_dir" ]] || return 0
  ATL_EVENT_FILE="$run_dir/events.jsonl"
  : >>"$ATL_EVENT_FILE"
}

_log_write_file() {
  local level="$1" msg="$2"
  [[ -n "$ATL_LOG_FILE" ]] && printf '%s [%s] %s\n' "$(now_iso)" "$level" "$msg" >>"$ATL_LOG_FILE"
  if [[ -n "$ATL_EVENT_FILE" ]] && have jq; then
    jq -cn --arg ts "$(now_iso)" --arg lvl "$level" --arg msg "$msg" \
       '{ts:$ts,level:$lvl,msg:$msg}' >>"$ATL_EVENT_FILE" 2>/dev/null
  fi
}

log_info() {
  local m="$*"; _log_write_file INFO "$m"
  [[ "$ATL_QUIET" == "1" ]] && return 0
  printf '%s[*]%s %s\n' "$C_BLUE" "$C_RESET" "$m"
}
log_ok() {
  local m="$*"; _log_write_file OK "$m"
  [[ "$ATL_QUIET" == "1" ]] && return 0
  printf '%s[+]%s %s\n' "$C_GREEN" "$C_RESET" "$m"
}
log_warn() {
  local m="$*"; _log_write_file WARN "$m"
  printf '%s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$m" >&2
}
log_err() {
  local m="$*"; _log_write_file ERROR "$m"
  printf '%s[x]%s %s\n' "$C_RED" "$C_RESET" "$m" >&2
}
log_step() {
  local m="$*"; _log_write_file STEP "$m"
  [[ "$ATL_QUIET" == "1" ]] && return 0
  printf '%s==>%s %s%s%s\n' "$C_MAGENTA" "$C_RESET" "$C_BOLD" "$m" "$C_RESET"
}
log_debug() {
  local m="$*"; _log_write_file DEBUG "$m"
  [[ "$ATL_VERBOSE" == "1" ]] || return 0
  printf '%s[d]%s %s\n' "$C_GREY" "$C_RESET" "$m" >&2
}

# A finding was recorded — single consistent surface for the UI.
log_finding() {
  local conf="$1" sev="$2" title="$3"
  local color="$C_GREY"
  case "$sev" in
    critical) color="$C_RED" ;;  high) color="$C_MAGENTA" ;;
    medium)   color="$C_YELLOW" ;; low) color="$C_CYAN" ;;
  esac
  local tag="SUSPECTED"; [[ "$conf" == "confirmed" ]] && tag="CONFIRMED"
  _log_write_file FINDING "[$tag][$sev] $title"
  [[ "$ATL_QUIET" == "1" ]] && return 0
  printf '  %s%-9s%s %s%-8s%s %s\n' \
    "$C_BOLD" "$tag" "$C_RESET" "$color" "$sev" "$C_RESET" "$title"
}
