#!/usr/bin/env bash
# =============================================================================
# ATL4SVULN :: lib/tech.sh
# Technology-aware scanning. Reads technologies.txt (ATL4SAPP) and maps each
# detected stack to a focused set of nuclei tags / template groups, so we run
# *relevant* checks instead of the whole template tree.
#
# The mapping is data-driven and easy to extend. Keys are matched
# case-insensitively as substrings of each technology line.
# =============================================================================

# tech substring  ->  comma-separated nuclei tags (used with `nuclei -tags`)
declare -A ATL_TECH_MAP=(
  [grafana]="grafana,cve,exposure,misconfig"
  [spring]="springboot,actuator,spring,cve,exposure"
  [spring-boot]="springboot,actuator,spring,cve,exposure"
  [keycloak]="keycloak,oauth,cve,exposure,auth"
  [jenkins]="jenkins,cve,exposure,misconfig"
  [wordpress]="wordpress,wp-plugin,cve,exposure"
  [jira]="jira,atlassian,cve,exposure"
  [confluence]="confluence,atlassian,cve,exposure"
  [gitlab]="gitlab,cve,exposure"
  [tomcat]="tomcat,apache,cve,exposure"
  [nginx]="nginx,cve,exposure"
  [apache]="apache,cve,exposure"
  [kibana]="kibana,elastic,cve,exposure"
  [elasticsearch]="elastic,exposure,misconfig"
  [prometheus]="prometheus,exposure,misconfig"
  [kubernetes]="kubernetes,k8s,exposure,misconfig"
  [docker]="docker,exposure,misconfig"
  [php]="php,cve,exposure"
  [laravel]="laravel,php,cve,exposure,debug"
  [drupal]="drupal,cve,exposure"
  [joomla]="joomla,cve,exposure"
  [weblogic]="weblogic,oracle,cve,exposure"
  [websphere]="websphere,ibm,cve,exposure"
  [coldfusion]="coldfusion,adobe,cve,exposure"
  [sharepoint]="sharepoint,microsoft,cve,exposure"
  [exchange]="exchange,microsoft,cve,exposure"
  [fortinet]="fortinet,fortios,cve,exposure"
  [citrix]="citrix,cve,exposure"
  [vmware]="vmware,cve,exposure"
  [nextjs]="nextjs,javascript,exposure"
  [react]="javascript,exposure"
  [angular]="javascript,exposure"
  [graphql]="graphql,exposure,misconfig"
  [swagger]="swagger,openapi,api,exposure"
  [openapi]="openapi,swagger,api,exposure"
)

# Human-readable focused-check notes per tech (shown to the analyst / dashboard).
declare -A ATL_TECH_NOTES=(
  [grafana]="Grafana CVEs · exposure · misconfigurations"
  [spring]="Actuator · heapdump · mappings · env · prometheus exposure"
  [spring-boot]="Actuator · heapdump · mappings · env · prometheus exposure"
  [keycloak]="Keycloak CVEs · authentication issues · admin exposure"
  [jenkins]="Jenkins CVEs · exposure · misconfiguration"
  [wordpress]="WordPress exposure · version detection · known CVEs"
)

# Given the collected technologies text, emit the union of nuclei tags.
tech_tags_for() {
  local run_dir="$1"
  local -A seen_tag=()
  local line key tags t
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    local low; low="$(printf '%s' "$line" | tr '[:upper:]' '[:lower:]')"
    for key in "${!ATL_TECH_MAP[@]}"; do
      if [[ "$low" == *"$key"* ]]; then
        IFS=',' read -r -a tags <<<"${ATL_TECH_MAP[$key]}"
        for t in "${tags[@]}"; do seen_tag["$t"]=1; done
      fi
    done
  done < <(inputs_collect technologies "$run_dir")

  # Join unique tags with commas.
  local out="" k
  for k in "${!seen_tag[@]}"; do out+="${out:+,}$k"; done
  printf '%s' "$out"
}

# List the detected technologies that we have focused guidance for (for report).
tech_detected() {
  local run_dir="$1" line low key
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    low="$(printf '%s' "$line" | tr '[:upper:]' '[:lower:]')"
    for key in "${!ATL_TECH_MAP[@]}"; do
      [[ "$low" == *"$key"* ]] && printf '%s\n' "$key"
    done
  done < <(inputs_collect technologies "$run_dir") | awk '!seen[$0]++'
}
