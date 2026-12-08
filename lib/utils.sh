#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/utils.sh
# Safe, dependency-light helpers shared by every module.
# No `eval`, no unquoted expansion of untrusted data, no `source` of inputs.
# =============================================================================

# --- Strict-ish defaults (callers may relax locally) ------------------------
# We do NOT set -e globally because the orchestrator must survive a single
# tool failing on a single asset. We fail loud, log, and continue.
set -o pipefail

# --- Colors (disabled automatically when not a TTY or NO_COLOR set) ---------
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_RESET=$'\033[0m';  C_DIM=$'\033[2m';   C_BOLD=$'\033[1m'
  C_RED=$'\033[31m';   C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'
  C_BLUE=$'\033[34m';  C_MAGENTA=$'\033[35m'; C_CYAN=$'\033[36m'
  C_GREY=$'\033[90m'
else
  C_RESET='' C_DIM='' C_BOLD='' C_RED='' C_GREEN='' C_YELLOW='' \
  C_BLUE='' C_MAGENTA='' C_CYAN='' C_GREY=''
fi

# --- Time helpers ------------------------------------------------------------
now_iso()  { date -u +"%Y-%m-%dT%H:%M:%SZ"; }
now_stamp(){ date -u +"%Y%m%d-%H%M%S"; }
epoch()    { date -u +%s; }

# --- Safety: refuse to operate on obviously dangerous paths ------------------
# Guards against path traversal / accidental root operations.
atl_is_safe_path() {
  local p="$1"
  [[ -z "$p" ]] && return 1
  case "$p" in
    /|/root|/home|/etc|/usr|/bin|/sbin|/var|/boot|/dev|/proc|/sys) return 1 ;;
    *../*) return 1 ;;
  esac
  return 0
}

# Create a directory tree only if the path is safe.
atl_mkdir() {
  local d="$1"
  atl_is_safe_path "$d" || { echo "refusing unsafe path: $d" >&2; return 1; }
  mkdir -p -- "$d"
}

# --- Command existence -------------------------------------------------------
have() { command -v -- "$1" >/dev/null 2>&1; }

# Return the first tool in a list that exists, or empty.
first_tool() {
  local t
  for t in "$@"; do have "$t" && { printf '%s' "$t"; return 0; }; done
  return 1
}

# --- Deterministic IDs (no external uuid dependency) -------------------------
# sha1 of the joined, newline-separated arguments -> stable dedup / finding id.
atl_hash() {
  local joined
  joined="$(printf '%s\n' "$@")"
  if have sha1sum; then
    printf '%s' "$joined" | sha1sum | cut -c1-16
  elif have shasum; then
    printf '%s' "$joined" | shasum | cut -c1-16
  else
    # Last-resort stable-ish fallback.
    printf '%s' "$joined" | cksum | tr -d ' ' | cut -c1-16
  fi
}

# --- URL / host sanitation ---------------------------------------------------
# Extract a filesystem-safe slug from a host or URL (used for apps/<slug>/).
atl_app_slug() {
  local raw="$1" host
  host="${raw#http://}"; host="${host#https://}"
  host="${host%%/*}"       # strip path
  host="${host%%:*}"       # strip port
  host="${host%%\?*}"      # strip query just in case
  # Keep only characters legal and sane for a directory name.
  host="$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]' \
            | sed -E 's/[^a-z0-9._-]/_/g')"
  [[ -z "$host" ]] && host="unknown-app"
  printf '%s' "$host"
}

# --- jq wrapper with a clear error if jq is missing --------------------------
atl_jq() {
  if ! have jq; then
    echo "FATAL: jq is required (install with --install-deps)" >&2
    return 127
  fi
  jq "$@"
}

# --- Atomic write: build in tmp, move into place -----------------------------
atl_atomic_write() {
  local dest="$1"; shift
  local tmp
  tmp="$(mktemp "${dest}.XXXXXX")" || return 1
  if "$@" >"$tmp" 2>/dev/null; then
    mv -f -- "$tmp" "$dest"
  else
    rm -f -- "$tmp"; return 1
  fi
}

# --- Count non-empty lines in a file (0 if absent) ---------------------------
atl_count() {
  local f="$1"
  [[ -s "$f" ]] || { printf '0'; return; }
  grep -cve '^[[:space:]]*$' -- "$f" 2>/dev/null || printf '0'
}

# --- Bounded, safe reader of a line-oriented asset file ----------------------
# Emits unique, trimmed, comment-free lines. Never sources the file.
atl_read_list() {
  local f="$1"
  [[ -s "$f" ]] || return 0
  sed -E 's/\r$//; s/^[[:space:]]+//; s/[[:space:]]+$//' -- "$f" \
    | grep -Ev '^(#|$)' \
    | awk '!seen[$0]++'
}

# --- Clamp a profile string to a known value --------------------------------
atl_valid_profile() {
  case "$1" in light|normal|aggressive|deep) return 0 ;; *) return 1 ;; esac
}

# --- Safe HTTP probe ---------------------------------------------------------
# Passive-friendly GET with tight timeouts. Returns "STATUS\n<body>" on stdout.
# Uses --form-string-free argv; never interpolates the URL into a shell string.
# Honours a global read-only mode (ATL_PASSIVE=1 blocks all network probes).
atl_http() {
  local url="$1" method="${2:-GET}" maxtime="${3:-10}"
  [[ "${ATL_PASSIVE:-0}" == "1" ]] && { printf '000\n'; return 0; }
  [[ "$url" == http://* || "$url" == https://* ]] || url="https://$url"
  if have curl; then
    curl -sS -k -m "$maxtime" -X "$method" \
      -A "ATL4SVULN/${ATL_VERSION:-0} (Atlas Security Suite)" \
      -w $'\n%{http_code}' "$url" 2>/dev/null \
      | awk 'BEGIN{b=""} {lines[NR]=$0} END{code=lines[NR]; for(i=1;i<NR;i++) b=b lines[i]"\n"; print code; printf "%s", b}'
  else
    printf '000\n'
  fi
}

# Just the status code of a URL (0/000 on failure or passive mode).
atl_http_status() {
  local url="$1" maxtime="${2:-10}"
  [[ "${ATL_PASSIVE:-0}" == "1" ]] && { printf '000'; return 0; }
  [[ "$url" == http://* || "$url" == https://* ]] || url="https://$url"
  have curl || { printf '000'; return 0; }
  curl -sS -k -o /dev/null -m "$maxtime" -w '%{http_code}' \
    -A "ATL4SVULN/${ATL_VERSION:-0}" "$url" 2>/dev/null || printf '000'
}
