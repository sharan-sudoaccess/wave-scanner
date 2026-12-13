#!/usr/bin/env bash
#
# start.sh — OPTIONAL interactive helper for WAVE (wave-scanner).
#
# A guided prompt that builds and runs a real `wave-scanner` command from your
# input, and prints that command first so you learn the actual CLI. It is NOT a
# replacement for the documented `wave-scanner` interface, and it never installs
# anything, never uses sudo, and never runs a system package manager.
# Authorized security testing only.
#
# Uses `set -euo pipefail`; the scanner's own non-zero exit codes
# (2 = refused / bad usage, 3 = runtime error) are captured and shown rather
# than aborting the menu.
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR" || exit 1

# ---- colors (respect NO_COLOR / non-tty) -----------------------------------
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  BOLD=$'\033[1m'; DIM=$'\033[2m'; RESET=$'\033[0m'
  RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; CYAN=$'\033[36m'
else
  BOLD=""; DIM=""; RESET=""; RED=""; GREEN=""; YELLOW=""; CYAN=""
fi

# ---- resolve the wave-scanner command (never installs it) ------------------
WAVE=()
if [[ -x "$SCRIPT_DIR/.venv/bin/wave-scanner" ]]; then
  WAVE=("$SCRIPT_DIR/.venv/bin/wave-scanner")
elif command -v wave-scanner >/dev/null 2>&1; then
  WAVE=(wave-scanner)
elif [[ -x "$SCRIPT_DIR/.venv/bin/python" ]]; then
  WAVE=("$SCRIPT_DIR/.venv/bin/python" -m wavescan)
elif command -v python3 >/dev/null 2>&1 && python3 -c 'import wavescan' >/dev/null 2>&1; then
  WAVE=(python3 -m wavescan)
fi

OUTDIR="$SCRIPT_DIR/wave-output"

# ---- helpers ---------------------------------------------------------------
banner() {
  clear 2>/dev/null || true
  printf '%s\n' "${CYAN}${BOLD}"
  cat <<'ART'
   __        ___     __     __  _____
   \ \      / / \   \ \   / / | ____|
    \ \ /\ / / _ \   \ \ / /  |  _|
     \ V  V / ___ \   \ V /   | |___
      \_/\_/_/   \_\   \_/    |_____|
ART
  printf '%s\n' "${RESET}"
  printf '   %sWeb Automation Vulnerability Explorer%s\n' "${BOLD}" "${RESET}"
  printf '   %sEvidence-based scanning — authorized testing only%s\n' "${DIM}" "${RESET}"
  printf '   %sby Sharan Kumar VR%s   %shttps://vulnhub.xyz%s\n' "${BOLD}" "${RESET}" "${CYAN}" "${RESET}"
  printf '   %sgithub.com/sharan-sudoaccess%s\n' "${DIM}" "${RESET}"
  printf '   %s(optional helper — the documented `wave-scanner` CLI is the primary way)%s\n\n' "${DIM}" "${RESET}"
}

pause() { printf '\n%sPress Enter to return to the menu...%s' "${DIM}" "${RESET}"; read -r _ || true; }

have_wave() {
  if [[ ${#WAVE[@]} -eq 0 ]]; then
    printf '%s[!] wave-scanner is not installed — this helper will not install it for you.%s\n' "${RED}" "${RESET}"
    printf '    Install it first (see README), e.g.:\n'
    printf '      %s./install.sh%s                 # optional convenience installer\n' "${BOLD}" "${RESET}"
    printf '      %spython -m venv .venv && . .venv/bin/activate && pip install -e .%s\n' "${BOLD}" "${RESET}"
    return 1
  fi
  return 0
}

confirm_authorization() {
  printf '\n%s======================== AUTHORIZED USE ONLY ========================%s\n' "${RED}${BOLD}" "${RESET}"
  printf '%sScanning without the owner'\''s written permission is illegal.%s\n' "${YELLOW}" "${RESET}"
  printf 'Only continue if you have WRITTEN authorization for every target in scope.\n\n'
  local ans=""
  read -r -p "Type ${BOLD}YES${RESET} to confirm authorization (anything else cancels): " ans || true
  [[ "$ans" == "YES" ]]
}

# Print the exact wave-scanner command (so users learn the real CLI), then run it.
echo_and_run() {
  printf '\n%sEquivalent command:%s\n  %s %s\n' "${DIM}" "${RESET}" "${WAVE[*]}" "$*"
}

# ---- actions ---------------------------------------------------------------
list_modules() {
  banner; have_wave || { pause; return; }
  printf '%s== Available modules ==%s\n\n' "${BOLD}" "${RESET}"
  local rc=0
  "${WAVE[@]}" modules || rc=$?
  [[ $rc -ne 0 ]] && printf '\n%s[exit %s]%s\n' "${DIM}" "$rc" "${RESET}"
  pause
}

run_scan() {
  banner; have_wave || { pause; return; }
  printf '%s== Guided scan ==%s\n\n' "${BOLD}" "${RESET}"

  local target scope_raw modules cookie allow_private
  read -r -p "Target URL (e.g. https://app.example.com/search?q=test): " target || return
  if [[ -z "${target// }" ]]; then printf '%s[!] no target given.%s\n' "${RED}" "${RESET}"; pause; return; fi
  if [[ "$target" != http://* && "$target" != https://* ]]; then
    printf '%s[!] target must start with http:// or https://%s\n' "${RED}" "${RESET}"; pause; return
  fi

  read -r -p "Scope allowlist (space-separated hosts/CIDRs, e.g. app.example.com *.example.com): " scope_raw || return
  if [[ -z "${scope_raw// }" ]]; then printf '%s[!] scope is required.%s\n' "${RED}" "${RESET}"; pause; return; fi

  read -r -p "Modules (comma-separated, blank = all; e.g. xss,sqli,paramfinder): " modules || return
  read -r -p "Private/loopback target? allow it? (y/N): " allow_private || return
  read -r -p "Auth cookie for the primary session (blank = none, e.g. session=abc): " cookie || return

  local args=(scan -t "$target")
  local s
  for s in $scope_raw; do args+=(--scope "$s"); done
  [[ -n "${modules// }" ]] && args+=(-m "$modules")
  [[ "$allow_private" == [yY]* ]] && args+=(--allow-private)
  [[ -n "${cookie// }" ]] && args+=(--cookie "$cookie")
  args+=(-o "$OUTDIR")

  echo_and_run "${args[*]} --i-have-authorization"
  if ! confirm_authorization; then printf '\n%sCancelled.%s\n' "${YELLOW}" "${RESET}"; pause; return; fi
  args+=(--i-have-authorization)

  printf '\n%s>> running...%s\n\n' "${CYAN}" "${RESET}"
  local rc=0
  "${WAVE[@]}" "${args[@]}" || rc=$?
  printf '\n%s[exit %s]%s  (0=done, 2=refused/bad usage, 3=runtime error)\n' "${DIM}" "$rc" "${RESET}"
  pause
}

quick_scan() {
  banner; have_wave || { pause; return; }
  printf '%s== Quick scan (all modules) ==%s\n\n' "${BOLD}" "${RESET}"
  local target scope_raw
  read -r -p "Target URL: " target || return
  [[ -z "${target// }" ]] && { printf '%s[!] no target.%s\n' "${RED}" "${RESET}"; pause; return; }
  if [[ "$target" != http://* && "$target" != https://* ]]; then
    printf '%s[!] target must start with http:// or https://%s\n' "${RED}" "${RESET}"; pause; return
  fi
  read -r -p "Scope allowlist (space-separated): " scope_raw || return
  [[ -z "${scope_raw// }" ]] && { printf '%s[!] scope required.%s\n' "${RED}" "${RESET}"; pause; return; }
  local args=(scan -t "$target" -o "$OUTDIR"); local s
  for s in $scope_raw; do args+=(--scope "$s"); done

  echo_and_run "${args[*]} --i-have-authorization"
  if ! confirm_authorization; then printf '\n%sCancelled.%s\n' "${YELLOW}" "${RESET}"; pause; return; fi
  args+=(--i-have-authorization)
  printf '\n%s>> running all modules...%s\n\n' "${CYAN}" "${RESET}"
  local rc=0
  "${WAVE[@]}" "${args[@]}" || rc=$?
  printf '\n%s[exit %s]%s\n' "${DIM}" "$rc" "${RESET}"
  pause
}

view_reports() {
  banner
  printf '%s== Reports in %s ==%s\n\n' "${BOLD}" "$OUTDIR" "${RESET}"
  if [[ ! -d "$OUTDIR" ]]; then printf '%sNo reports yet — run a scan first.%s\n' "${DIM}" "${RESET}"; pause; return; fi
  ls -1t "$OUTDIR"/*.json "$OUTDIR"/*.html 2>/dev/null | head -20 || printf '%s(empty)%s\n' "${DIM}" "${RESET}"
  local latest_html
  latest_html="$(ls -1t "$OUTDIR"/*.html 2>/dev/null | head -1 || true)"
  if [[ -n "$latest_html" ]]; then
    printf '\nLatest HTML report:\n  %s%s%s\n' "${GREEN}" "$latest_html" "${RESET}"
    local ans=""
    read -r -p "Open it in your browser? (y/N): " ans || true
    if [[ "$ans" == [yY]* ]]; then
      if command -v xdg-open >/dev/null 2>&1; then xdg-open "$latest_html" >/dev/null 2>&1 &
      else printf '%s(xdg-open not available — open the path above manually)%s\n' "${DIM}" "${RESET}"; fi
    fi
  fi
  pause
}

about() {
  banner
  printf '%s== About, author & safety ==%s\n\n' "${BOLD}" "${RESET}"
  cat <<EOF
WAVE reports a vulnerability only when it observes proof — a signature-matching
difference from the target's baseline — never from a status code alone.

Modules: xss, sqli, bac (IDOR), cmdi, finder, paramfinder, misconfig.
Stubs (hidden, never faked): ssrf, nosqli.

Every scan REQUIRES:
  * --scope                an allowlist of hosts/CIDRs you may touch
  * --i-have-authorization written permission to test them

This launcher only builds and runs a real wave-scanner command from your input;
it is optional. For the full, documented interface:
  ${WAVE[*]:-wave-scanner} scan --help

Author:  Sharan Kumar VR — offensive security researcher & bug hunter
  Portfolio  https://vulnhub.xyz
  GitHub     https://github.com/sharan-sudoaccess
  Medium     https://medium.com/@sudoaccess
  LinkedIn   https://www.linkedin.com/in/sharan-kvr

Docs:  README.md  ·  docs/RESULTS.md  ·  docs/REVIEW.md
EOF
  pause
}

# ---- menu loop -------------------------------------------------------------
main_menu() {
  while true; do
    banner
    if [[ ${#WAVE[@]} -eq 0 ]]; then
      printf '   %s[!] wave-scanner not found — install it first (see README / ./install.sh).%s\n\n' "${RED}" "${RESET}"
    else
      printf '   %susing:%s %s\n\n' "${DIM}" "${RESET}" "${WAVE[*]}"
    fi
    printf '   %s1%s) List modules\n' "${GREEN}" "${RESET}"
    printf '   %s2%s) Guided scan  (choose target, scope, modules)\n' "${GREEN}" "${RESET}"
    printf '   %s3%s) Quick scan   (all modules)\n' "${GREEN}" "${RESET}"
    printf '   %s4%s) View / open reports\n' "${GREEN}" "${RESET}"
    printf '   %s5%s) About, author & safety\n' "${GREEN}" "${RESET}"
    printf '   %s0%s) Quit\n\n' "${RED}" "${RESET}"
    local choice=""
    read -r -p "   Select: " choice || { printf '\n'; break; }
    case "$choice" in
      1) list_modules ;;
      2) run_scan ;;
      3) quick_scan ;;
      4) view_reports ;;
      5) about ;;
      0|q|Q) printf '\n%sStay in scope. Bye.%s\n' "${CYAN}" "${RESET}"; exit 0 ;;
      *) printf '%s   invalid choice%s\n' "${YELLOW}" "${RESET}"; sleep 1 ;;
    esac
  done
}

main_menu
