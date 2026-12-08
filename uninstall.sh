#!/usr/bin/env bash
# =============================================================================
#  ATL4SVULN uninstaller — Atlas Security Suite
#    sudo ./uninstall.sh            # remove program + symlink
#    sudo ./uninstall.sh --purge    # also remove ~/.atl4svuln (logs/intel)
#  Never touches your project workspaces or findings.
# =============================================================================
set -euo pipefail

PREFIX="${PREFIX:-/opt}"
BIN="${BIN:-/usr/local/bin}"
APP="atl4svuln"
DEST="$PREFIX/$APP"
PURGE=0
[[ "${1:-}" == "--purge" ]] && PURGE=1

c_g=$'\033[32m'; c_y=$'\033[33m'; c_r=$'\033[0m'
ok(){  printf '%s[+]%s %s\n' "$c_g" "$c_r" "$*"; }
warn(){ printf '%s[!]%s %s\n' "$c_y" "$c_r" "$*" >&2; }

if [[ "$(id -u)" -ne 0 && ( ! -w "$PREFIX" || ! -w "$BIN" ) ]]; then
  warn "removing from $PREFIX and $BIN usually needs root: sudo ./uninstall.sh"
  exit 1
fi

# Remove symlink only if it points at our install.
if [[ -L "$BIN/$APP" ]]; then
  target="$(readlink "$BIN/$APP" || true)"
  case "$target" in
    "$DEST"/*) rm -f "$BIN/$APP"; ok "removed symlink $BIN/$APP" ;;
    *) warn "$BIN/$APP points elsewhere ($target) — left untouched" ;;
  esac
fi

# Guarded removal of the install dir.
case "$DEST" in
  /|/opt|/usr|/usr/local|/home|"") warn "refusing unsafe DEST=$DEST"; exit 1 ;;
  *) [[ -d "$DEST" ]] && { rm -rf "$DEST"; ok "removed $DEST"; } ;;
esac

if [[ "$PURGE" == "1" ]]; then
  REAL_HOME="$HOME"
  [[ -n "${SUDO_USER:-}" ]] && REAL_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
  if [[ -d "$REAL_HOME/.atl4svuln" ]]; then
    rm -rf "$REAL_HOME/.atl4svuln"
    ok "purged $REAL_HOME/.atl4svuln (logs + intel)"
  fi
  warn "project workspaces/findings are NOT removed — delete them manually if desired."
fi

ok "ATL4SVULN uninstalled."
