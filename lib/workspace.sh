#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/workspace.sh
# Workspace-agnostic project resolution — identical contract to ATL4SDNS v1.1
# and ATL4SAPP v1.1. NO fixed ~/hacking path.
#
# Resolution order (highest priority first):
#   1. --project <dir>          explicit project directory
#   2. --workspace <dir>        workspace root; project = <ws>/<name|cwd-name>
#   3. $ATL4S_WORKSPACE          env workspace root
#   4. ./atl4s.project present   current dir is the project
#   5. fallback: ./atl4s-workspace/<name>
#
# A project is marked by an `atl4s.project` descriptor file.
# =============================================================================

ATL_PROJECT_DIR=""
ATL_PROJECT_NAME=""
ATL_UPSTREAM_DIR=""      # where ATL4SDNS/ATL4SAPP artifacts are read from
ATL_OUT_DIR=""           # <project>/atl4svuln

ws_resolve() {
  local opt_project="$1" opt_workspace="$2" opt_name="$3"
  local base=""

  if [[ -n "$opt_project" ]]; then
    base="$opt_project"
  elif [[ -n "$opt_workspace" ]]; then
    base="$opt_workspace/${opt_name:-$(basename "$PWD")}"
  elif [[ -n "${ATL4S_WORKSPACE:-}" ]]; then
    base="$ATL4S_WORKSPACE/${opt_name:-$(basename "$PWD")}"
  elif [[ -f "./atl4s.project" ]]; then
    base="$PWD"
  else
    base="$PWD/atl4s-workspace/${opt_name:-$(basename "$PWD")}"
  fi

  atl_is_safe_path "$base" || { log_err "unsafe project path: $base"; return 1; }
  atl_mkdir "$base" || return 1
  # Normalise to an absolute path.
  ATL_PROJECT_DIR="$(cd "$base" && pwd)"
  ATL_PROJECT_NAME="${opt_name:-$(basename "$ATL_PROJECT_DIR")}"

  # Write/refresh the project descriptor (never sourced; data only).
  local desc="$ATL_PROJECT_DIR/atl4s.project"
  if [[ ! -f "$desc" ]]; then
    if have jq; then
      jq -cn --arg n "$ATL_PROJECT_NAME" --arg c "$(now_iso)" \
        '{name:$n,created:$c,suite:"atl4s",modules:[]}' >"$desc"
    else
      printf 'name=%s\ncreated=%s\nsuite=atl4s\n' \
        "$ATL_PROJECT_NAME" "$(now_iso)" >"$desc"
    fi
  fi

  ATL_OUT_DIR="$ATL_PROJECT_DIR/atl4svuln"
  atl_mkdir "$ATL_OUT_DIR/apps" || return 1
  atl_mkdir "$ATL_OUT_DIR/intel" || return 1

  # Upstream artifacts default to the same project (ATL4SDNS/ATL4SAPP write here).
  ATL_UPSTREAM_DIR="$ATL_PROJECT_DIR"
  log_debug "project=$ATL_PROJECT_DIR name=$ATL_PROJECT_NAME out=$ATL_OUT_DIR"
  return 0
}

# Record that atl4svuln ran in this project's descriptor (best-effort).
ws_touch_module() {
  local desc="$ATL_PROJECT_DIR/atl4s.project"
  [[ -f "$desc" ]] || return 0
  have jq || return 0
  local tmp; tmp="$(mktemp)" || return 0
  if jq --arg v "${ATL_VERSION:-0.0.0}" --arg t "$(now_iso)" \
      '.modules = ((.modules // []) - [ (.modules[]? | select(.name=="atl4svuln")) ]
                   + [{name:"atl4svuln",version:$v,last_run:$t}])' \
      "$desc" >"$tmp" 2>/dev/null; then
    mv -f -- "$tmp" "$desc"
  else
    rm -f -- "$tmp"
  fi
}

# Create and return a project-level STAGING run dir.
# The whole surface is scanned once here; findings are then distributed into
# each application's own tree (never mixing applications).
ws_new_staging() {
  local stamp="$1"
  local run_dir="$ATL_OUT_DIR/.staging/$stamp"
  atl_mkdir "$run_dir/raw" || return 1
  atl_mkdir "$run_dir/evidence" || return 1
  atl_mkdir "$run_dir/screenshots" || return 1
  atl_mkdir "$run_dir/test-suggestions" || return 1
  printf '%s' "$run_dir"
}

# Create and return a per-application run directory with the full two-axis tree.
ws_app_run() {
  local app_slug="$1" stamp="$2"
  local run_dir="$ATL_OUT_DIR/apps/$app_slug/runs/$stamp"
  atl_mkdir "$run_dir" || return 1
  local conf sev
  for conf in confirmed suspected; do
    for sev in critical high medium low info; do
      atl_mkdir "$run_dir/findings/$conf/$sev"
    done
  done
  atl_mkdir "$run_dir/test-suggestions"
  atl_mkdir "$run_dir/evidence"
  atl_mkdir "$run_dir/screenshots"
  printf '%s' "$run_dir"
}

# Point apps/<slug>/latest -> runs/<stamp>
ws_mark_latest() {
  local app_slug="$1" stamp="$2"
  local app_dir="$ATL_OUT_DIR/apps/$app_slug"
  [[ -d "$app_dir/runs/$stamp" ]] || return 0
  ( cd "$app_dir" && ln -sfn "runs/$stamp" latest )
}
