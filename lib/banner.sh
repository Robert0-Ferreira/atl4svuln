#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/banner.sh
# Atlas Security Suite boot banner: globe + ATL4S wordmark + shield node line
# + module tag. Reveals top-down, then stays STATIC during execution.
# Module color is red (ATL4S_COLOR default 196); override with ATL4S_COLOR.
# Animation auto-disables when not a TTY, under --quiet, or ATL4S_NO_ANIM=1.
# =============================================================================

# Lines of the static banner (planet + block + shield + module tag).
_atl4svuln_lines() {
cat <<'ART'
                 .-"""""-.
               .'    :    '.
              /   .--+--.   \
             |   /   :   \   |
             |--+----O----+--|
             |   \   :   /   |
              \   '--+--'   /
               '.    :    .'
                 '-.....-'

   █████╗ ████████╗██╗      ██╗  ██╗███████╗
  ██╔══██╗╚══██╔══╝██║      ██║  ██║██╔════╝
  ███████║   ██║   ██║      ███████║███████╗
  ██╔══██║   ██║   ██║      ╚════██║╚════██║
  ██║  ██║   ██║   ███████╗      ██║███████║
  ╚═╝  ╚═╝   ╚═╝   ╚══════╝      ╚═╝╚══════╝

               SECURITY SUITE

           ◉──────🛡──────◉

            A T L 4 S V U L N
            Vulnerability Intelligence
ART
}

banner_show() {
  local subtitle="${1:-}"
  local color="${ATL4S_COLOR:-196}"      # VULN = red
  local animate=1 c="" r=""
  [[ -t 1 ]] || animate=0
  [[ "${ATL_QUIET:-0}" == "1" ]] && animate=0
  [[ "${ATL4S_NO_ANIM:-0}" == "1" ]] && animate=0
  # Color only when colors are enabled by utils.sh.
  [[ -n "${C_RESET:-}" ]] && { c=$'\033[38;5;'"$color"'m'; r=$'\033[0m'; }

  local -a L=()
  local line
  while IFS= read -r line; do L+=("$line"); done < <(_atl4svuln_lines)

  printf '%s' "$c"
  if [[ "$animate" == "1" ]]; then
    for line in "${L[@]}"; do printf '%s\n' "$line"; sleep 0.04; done
  else
    printf '%s\n' "${L[@]}"
  fi
  printf '%s' "$r"

  # Suite / version line + optional context subtitle.
  printf '%s  Atlas Security Suite · ATL4SVULN%s  %sv%s%s\n' \
    "${C_DIM:-}" "${C_RESET:-}" "${C_GREY:-}" "${ATL_VERSION:-0.0.0}" "${C_RESET:-}"
  [[ -n "$subtitle" ]] && printf '%s  %s%s\n' "${C_GREY:-}" "$subtitle" "${C_RESET:-}"
  printf '\n'
}
