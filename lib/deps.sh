#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/deps.sh
# Dependency management:  --check  (report)   --install-deps  (best-effort)
# We never auto-install silently and never pipe-to-shell. Go tools are
# installed via `go install` when Go is present; package-manager tools are
# reported with copy-pasteable install hints.
# =============================================================================

# tool -> "kind|hint"
declare -A ATL_DEPS=(
  [jq]="required|apt/brew install jq"
  [nuclei]="core|go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  [httpx]="recommended|go install github.com/projectdiscovery/httpx/cmd/httpx@latest"
  [gowitness]="optional|go install github.com/sensepost/gowitness@latest"
  [gitleaks]="optional|go install github.com/gitleaks/gitleaks/v8@latest"
  [trufflehog]="optional|brew install trufflehog / see trufflesecurity/trufflehog"
  [dalfox]="optional|go install github.com/hahwul/dalfox/v2@latest"
  [curl]="required|apt/brew install curl"
)

deps_check() {
  log_step "Dependency check"
  local tool kind hint missing_required=0
  printf '  %-12s %-11s %s\n' TOOL STATUS HINT
  printf '  %-12s %-11s %s\n' "----" "------" "----"
  for tool in jq curl nuclei httpx gowitness gitleaks trufflehog dalfox; do
    IFS='|' read -r kind hint <<<"${ATL_DEPS[$tool]}"
    if have "$tool"; then
      printf '  %-12s %s%-11s%s %s\n' "$tool" "$C_GREEN" "present" "$C_RESET" "$kind"
    else
      printf '  %-12s %s%-11s%s %s\n' "$tool" "$C_YELLOW" "missing" "$C_RESET" "$hint"
      [[ "$kind" == "required" ]] && missing_required=1
    fi
  done
  if [[ "$missing_required" == "1" ]]; then
    log_err "required tools missing — run: atl4svuln --install-deps"
    return 1
  fi
  log_ok "all required tools present"
}

deps_install() {
  log_step "Installing dependencies (best-effort)"
  local tool kind hint
  local have_go=0; have go && have_go=1

  for tool in nuclei httpx gowitness gitleaks dalfox; do
    have "$tool" && { log_debug "$tool already present"; continue; }
    IFS='|' read -r kind hint <<<"${ATL_DEPS[$tool]}"
    if [[ "$have_go" == "1" && "$hint" == "go install "* ]]; then
      # Extract ONLY the package spec; never exec the hint string directly.
      local pkg="${hint#go install }"; pkg="${pkg%% *}"
      log_info "go install $pkg ..."
      if go install "$pkg" >/dev/null 2>&1; then
        log_ok "installed $tool"
      else
        log_warn "failed to install $tool (try: go install $pkg)"
      fi
    else
      log_warn "$tool not installed automatically — $hint"
    fi
  done

  # jq / curl via system package managers (reported, not forced).
  for tool in jq curl; do
    have "$tool" && continue
    if have apt-get;  then log_info "sudo apt-get install -y $tool";
    elif have brew;   then log_info "brew install $tool";
    elif have dnf;    then log_info "sudo dnf install -y $tool";
    else log_warn "install $tool via your package manager"; fi
  done

  log_info "ensure \$(go env GOPATH)/bin is on your PATH for go-installed tools"
}
