#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/inputs.sh
# Consume artifacts produced by ATL4SDNS and ATL4SAPP.
# Everything is workspace-relative; no fixed paths.
#
# Logical inputs (merged & de-duplicated from every matching file found under
# the upstream project, including per-app apps/<host>/latest/ directories):
#   alive urls paths params api graphql swagger js files technologies
#   discovered-subs all-assets all-urls all-api all-files
# =============================================================================

ATL_INPUT_OVERRIDE=""     # set by --input-dir
declare -a ATL_LOGICAL_INPUTS=(
  alive urls paths params api graphql swagger js files technologies
  discovered-subs all-assets all-urls all-api all-files
)

# Roots to search for upstream artifacts, in priority order.
# ATL_ONLY_INPUT=1 restricts collection to the explicit override (-u/-t seed),
# ignoring upstream ATL4SDNS/ATL4SAPP artifacts.
_inputs_roots() {
  [[ -n "$ATL_INPUT_OVERRIDE" ]] && printf '%s\n' "$ATL_INPUT_OVERRIDE"
  [[ "${ATL_ONLY_INPUT:-0}" == "1" ]] && return 0
  printf '%s\n' "$ATL_UPSTREAM_DIR"
}

# Merge+dedup every file named "<logical>.txt" under the upstream roots.
# Caches results per run into <run>/raw/in-<logical>.txt.
inputs_collect() {
  local logical="$1" run_dir="$2"
  local cache="$run_dir/raw/in-$logical.txt"
  [[ -f "$cache" ]] && { cat "$cache"; return 0; }

  local root
  {
    while IFS= read -r root; do
      [[ -d "$root" ]] || continue
      # Match both "<logical>.txt" and the ATL4SAPP "all-*.txt" style.
      find "$root" -type f \( -name "$logical.txt" \) 2>/dev/null \
        | while IFS= read -r f; do atl_read_list "$f"; done
    done < <(_inputs_roots)
  } | awk '!seen[$0]++' >"$cache" 2>/dev/null

  cat "$cache"
}

# Determine the set of live applications to scan.
# Priority: explicit -u/-t override handled by caller; otherwise derive from
# alive.txt / all-assets.txt / all-urls.txt (host granularity).
inputs_targets() {
  local run_dir="$1"
  {
    inputs_collect alive       "$run_dir"
    inputs_collect all-assets  "$run_dir"
    inputs_collect all-urls    "$run_dir"
    inputs_collect urls        "$run_dir"
  } | while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        # Normalise to scheme+host (strip path) so each host is one app.
        local u="$line"
        [[ "$u" != http*://* ]] && u="https://$u"
        local scheme="${u%%://*}" rest="${u#*://}" host="${rest%%/*}"
        printf '%s://%s\n' "$scheme" "$host"
      done | awk '!seen[$0]++'
}

# A short report of what upstream data was found (for logs / dashboard).
inputs_report() {
  local run_dir="$1" logical count
  for logical in "${ATL_LOGICAL_INPUTS[@]}"; do
    # Populate the per-logical cache, then count the cache file once.
    inputs_collect "$logical" "$run_dir" >/dev/null
    count="$(atl_count "$run_dir/raw/in-$logical.txt")"
    printf '%-16s %s\n' "$logical" "${count:-0}"
  done
}

# Build a consolidated httpx-style target file for nuclei (-l).
inputs_build_target_file() {
  local run_dir="$1"
  local dest="$run_dir/raw/scan-targets.txt"
  {
    inputs_collect alive      "$run_dir"
    inputs_collect all-assets "$run_dir"
    inputs_collect all-urls   "$run_dir"
    inputs_collect urls       "$run_dir"
  } | awk 'NF' | awk '!seen[$0]++' >"$dest"
  printf '%s' "$dest"
}
