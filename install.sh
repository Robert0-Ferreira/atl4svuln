#!/usr/bin/env bash
# =============================================================================
#  ATL4SVULN installer — Atlas Security Suite
#  Installs to /opt/atl4svuln with a symlink at /usr/local/bin/atl4svuln,
#  matching ATL4SDNS v1.1 and ATL4SAPP v1.1.
#
#  Usage:
#    sudo ./install.sh                 # install
#    sudo ./install.sh --with-deps     # install + attempt tool install
#    PREFIX=/opt BIN=/usr/local/bin sudo ./install.sh
# =============================================================================
set -euo pipefail

PREFIX="${PREFIX:-/opt}"
BIN="${BIN:-/usr/local/bin}"
APP="atl4svuln"
DEST="$PREFIX/$APP"
WITH_DEPS=0
[[ "${1:-}" == "--with-deps" ]] && WITH_DEPS=1

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

c_g=$'\033[32m'; c_y=$'\033[33m'; c_b=$'\033[34m'; c_r=$'\033[0m'
say(){ printf '%s[*]%s %s\n' "$c_b" "$c_r" "$*"; }
ok(){  printf '%s[+]%s %s\n' "$c_g" "$c_r" "$*"; }
warn(){ printf '%s[!]%s %s\n' "$c_y" "$c_r" "$*" >&2; }

# --- Privilege check ---------------------------------------------------------
if [[ ! -w "$PREFIX" || ! -w "$BIN" ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    warn "writing to $PREFIX and $BIN usually needs root."
    warn "re-run: sudo ./install.sh"
    exit 1
  fi
fi

say "Installing ATL4SVULN to $DEST"

# --- Copy payload ------------------------------------------------------------
mkdir -p "$DEST"
# Copy only the tool's own files (never the user's project data).
for item in atl4svuln.sh lib templates README.md CHANGELOG.md ROADMAP.md install.sh uninstall.sh; do
  [[ -e "$SRC_DIR/$item" ]] && cp -R "$SRC_DIR/$item" "$DEST/"
done
chmod +x "$DEST/atl4svuln.sh"
find "$DEST/lib" -name '*.sh' -exec chmod +x {} + 2>/dev/null || true

# --- Symlink -----------------------------------------------------------------
ln -sfn "$DEST/atl4svuln.sh" "$BIN/$APP"
ok "linked $BIN/$APP -> $DEST/atl4svuln.sh"

# --- Per-user state ----------------------------------------------------------
# Create for the invoking user, not root, when run via sudo.
REAL_HOME="$HOME"
if [[ -n "${SUDO_USER:-}" ]]; then
  REAL_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
fi
mkdir -p "$REAL_HOME/.atl4svuln/logs" "$REAL_HOME/.atl4svuln/intel"
if [[ -n "${SUDO_USER:-}" ]]; then
  chown -R "$SUDO_USER" "$REAL_HOME/.atl4svuln" 2>/dev/null || true
fi
ok "state dir: $REAL_HOME/.atl4svuln"

# --- Dependencies ------------------------------------------------------------
if [[ "$WITH_DEPS" == "1" ]]; then
  say "Attempting dependency install (best-effort)"
  if [[ -n "${SUDO_USER:-}" ]]; then
    sudo -u "$SUDO_USER" "$DEST/atl4svuln.sh" --install-deps || warn "deps step returned non-zero"
  else
    "$DEST/atl4svuln.sh" --install-deps || warn "deps step returned non-zero"
  fi
else
  say "Run 'atl4svuln --check' to verify tools, or re-run with --with-deps"
fi

ok "ATL4SVULN installed. Try: atl4svuln --help"
