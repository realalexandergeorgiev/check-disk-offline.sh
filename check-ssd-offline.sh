#!/usr/bin/env bash
# =============================================================================
#  hdd_sensitive_check.sh
#  Checks a mounted Windows HDD image for sensitive files.
#  Usage: ./hdd_sensitive_check.sh <mount_point> [--json]
# =============================================================================

set -euo pipefail

# ── Colour codes ──────────────────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

# ── Args ──────────────────────────────────────────────────────────────────────
if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <mount_point> [--json]"
    echo "  mount_point  Path where the Windows HDD image is mounted"
    echo "  --json       Optional: output results as JSON"
    exit 1
fi

MOUNT="$1"
JSON_MODE=false
[[ "${2:-}" == "--json" ]] && JSON_MODE=true

if [[ ! -d "$MOUNT" ]]; then
    echo -e "${RED}[ERROR]${RESET} Mount point '$MOUNT' does not exist or is not a directory."
    exit 1
fi

# ── Counters ──────────────────────────────────────────────────────────────────
FOUND=0
NOT_FOUND=0
declare -a JSON_RESULTS=()

# ── Helpers ───────────────────────────────────────────────────────────────────

# resolve_path: converts a Windows-style path template to real filesystem paths
# Supports glob patterns and <USER> wildcard expansion
resolve_paths() {
    local template="$1"
    # Normalise backslashes → forward slashes
    template="${template//\\//}"
    # Root the path under the mount point
    local rooted="${MOUNT}/${template}"
    # Expand <USER> to any profile directory found under Users/
    rooted="${rooted//<USER>/*}"
    # Return glob-expanded results (may be empty)
    echo "$rooted"
}

# check_file: checks one target entry and records the result
check_file() {
    local label="$1"
    local path_template="$2"
    local mitre="$3"
    local notes="$4"

    local expanded
    expanded=$(resolve_paths "$path_template")

    # Use find-style glob matching
    local matches=()
    while IFS= read -r -d '' f; do
        matches+=("$f")
    done < <(find $expanded -maxdepth 0 -print0 2>/dev/null || true)

    if [[ ${#matches[@]} -gt 0 ]]; then
        FOUND=$(( FOUND + 1 ))
        if $JSON_MODE; then
            local paths_json
            paths_json=$(printf '"%s",' "${matches[@]}")
            paths_json="[${paths_json%,}]"
            JSON_RESULTS+=("{\"label\":\"${label}\",\"status\":\"FOUND\",\"mitre\":\"${mitre}\",\"notes\":\"${notes}\",\"paths\":${paths_json}}")
        else
            echo -e "${RED}[FOUND]${RESET} ${BOLD}${label}${RESET}"
            echo -e "        MITRE : ${CYAN}${mitre}${RESET}"
            echo -e "        Notes : ${notes}"
            for m in "${matches[@]}"; do
                local sz
                sz=$(du -sh "$m" 2>/dev/null | cut -f1 || echo "?")
                echo -e "        Path  : ${YELLOW}${m}${RESET}  (${sz})"
            done
            echo
        fi
    else
        NOT_FOUND=$(( NOT_FOUND + 1 ))
        if $JSON_MODE; then
            JSON_RESULTS+=("{\"label\":\"${label}\",\"status\":\"NOT_FOUND\",\"mitre\":\"${mitre}\",\"notes\":\"${notes}\",\"paths\":[]}")
        else
            echo -e "${GREEN}[    - ]${RESET} ${label}"
        fi
    fi
}

# ── Header ────────────────────────────────────────────────────────────────────
if ! $JSON_MODE; then
    echo -e "${BOLD}${CYAN}"
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║         Windows HDD Sensitive File Checker                  ║"
    echo "╚══════════════════════════════════════════════════════════════╝"
    echo -e "${RESET}"
    echo -e "  Mount point : ${YELLOW}${MOUNT}${RESET}"
    echo -e "  Timestamp   : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo -e "  User        : $(whoami)"
    echo
fi

# =============================================================================
#  TARGET DEFINITIONS
#  Format: check_file "<Label>" "<path_template>" "<MITRE ID>" "<notes>"
#  Use <USER> as a wildcard for any user profile under Users/
# =============================================================================

# ── Credential & Authentication Stores ───────────────────────────────────────
! $JSON_MODE && echo -e "${BOLD}── Credential & Auth Stores ──────────────────────────────────────${RESET}"

check_file "SAM hive" \
    "Windows/System32/config/SAM" \
    "T1003.002" \
    "Local user NTLM password hashes"

check_file "SYSTEM hive" \
    "Windows/System32/config/SYSTEM" \
    "T1003.002" \
    "Boot key — required to decrypt SAM"

check_file "SECURITY hive" \
    "Windows/System32/config/SECURITY" \
    "T1003.004" \
    "LSA secrets, cached domain creds (DCC2), service account creds"

check_file "SOFTWARE hive" \
    "Windows/System32/config/SOFTWARE" \
    "T1552.002" \
    "Autologon creds, VPN/app credentials stored in registry"

check_file "SAM RegBack (backup)" \
    "Windows/System32/config/RegBack/SAM" \
    "T1003.002" \
    "VSS-independent backup copy of SAM — often overlooked"

check_file "SYSTEM RegBack (backup)" \
    "Windows/System32/config/RegBack/SYSTEM" \
    "T1003.002" \
    "VSS-independent backup of SYSTEM hive"

check_file "SECURITY RegBack (backup)" \
    "Windows/System32/config/RegBack/SECURITY" \
    "T1003.004" \
    "VSS-independent backup of SECURITY hive"

check_file "NTDS.dit (AD database)" \
    "Windows/NTDS/ntds.dit" \
    "T1003.003" \
    "Active Directory DB — all domain hashes (DC only)"

check_file "DPAPI Credential blobs" \
    "Users/<USER>/AppData/Local/Microsoft/Credentials/*" \
    "T1555" \
    "DPAPI-encrypted credential blobs (Wi-Fi, RDP, generic)"

check_file "DPAPI Master Keys" \
    "Users/<USER>/AppData/Roaming/Microsoft/Protect/*" \
    "T1555" \
    "DPAPI master keys — unlocks credential blobs above"

# ── Browser Credential Stores ─────────────────────────────────────────────────
! $JSON_MODE && echo -e "\n${BOLD}── Browser Credential Stores ─────────────────────────────────────${RESET}"

check_file "Chrome Login Data" \
    "Users/<USER>/AppData/Local/Google/Chrome/User Data/Default/Login Data" \
    "T1555.003" \
    "Saved passwords — DPAPI-encrypted SQLite DB"

check_file "Chrome Cookies" \
    "Users/<USER>/AppData/Local/Google/Chrome/User Data/Default/Cookies" \
    "T1539" \
    "Session cookies — may allow session hijacking"

check_file "Edge Login Data" \
    "Users/<USER>/AppData/Local/Microsoft/Edge/User Data/Default/Login Data" \
    "T1555.003" \
    "Saved passwords in Edge"

check_file "Firefox logins.json" \
    "Users/<USER>/AppData/Roaming/Mozilla/Firefox/Profiles/*/logins.json" \
    "T1555.003" \
    "Firefox encrypted credentials"

check_file "Firefox key4.db" \
    "Users/<USER>/AppData/Roaming/Mozilla/Firefox/Profiles/*/key4.db" \
    "T1555.003" \
    "Firefox master key database — needed to decrypt logins.json"

check_file "Windows Vault" \
    "Users/<USER>/AppData/Local/Microsoft/Vault/*" \
    "T1555" \
    "Windows Credential Vault (IE/Edge legacy, RDP creds)"

# ── Memory / Hibernation Artifacts ────────────────────────────────────────────
! $JSON_MODE && echo -e "\n${BOLD}── Memory & Hibernation Artifacts ────────────────────────────────${RESET}"

check_file "Hibernation file (hiberfil.sys)" \
    "hiberfil.sys" \
    "T1003.001" \
    "RAM snapshot on hibernate — may contain LSASS, cleartext creds, keys"

check_file "Page file (pagefile.sys)" \
    "pagefile.sys" \
    "T1003" \
    "Virtual memory — may leak creds, encryption keys, documents"

check_file "Swap file (swapfile.sys)" \
    "swapfile.sys" \
    "T1003" \
    "UWP app swap space"

check_file "Minidumps" \
    "Windows/Minidump/*.dmp" \
    "T1003.001" \
    "Crash dumps — may contain LSASS process memory"

check_file "Full memory dump (memory.dmp)" \
    "Windows/memory.dmp" \
    "T1003.001" \
    "Full kernel dump — all process memory"

# ── Certificates & Private Keys ───────────────────────────────────────────────
! $JSON_MODE && echo -e "\n${BOLD}── Certificates & Private Keys ────────────────────────────────────${RESET}"

check_file "Machine private keys (RSA)" \
    "ProgramData/Microsoft/Crypto/RSA/MachineKeys/*" \
    "T1552.004" \
    "Machine private keys for TLS, code signing, BitLocker"

check_file "User certificate store" \
    "Users/<USER>/AppData/Roaming/Microsoft/SystemCertificates/My/Certificates/*" \
    "T1552.004" \
    "User personal certificates"

check_file "SSH private keys (id_rsa)" \
    "Users/<USER>/.ssh/id_rsa" \
    "T1552.004" \
    "RSA SSH private keys"

check_file "SSH private keys (id_ed25519)" \
    "Users/<USER>/.ssh/id_ed25519" \
    "T1552.004" \
    "Ed25519 SSH private keys"

check_file "PFX/P12 files" \
    "Users/<USER>/*.pfx" \
    "T1552.004" \
    "Exported certificate + private key bundles"

# ── PowerShell & Command History ──────────────────────────────────────────────
! $JSON_MODE && echo -e "\n${BOLD}── Shell History & Execution Artefacts ────────────────────────────${RESET}"

check_file "PowerShell history (PSReadLine)" \
    "Users/<USER>/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt" \
    "T1552.002" \
    "PS command history — frequently contains inline credentials"

check_file "Prefetch files" \
    "Windows/Prefetch/*.pf" \
    "T1083" \
    "Execution history — reveals tools/malware run on the system"

check_file "Recent files (LNK)" \
    "Users/<USER>/AppData/Roaming/Microsoft/Windows/Recent/*.lnk" \
    "T1083" \
    "Recently accessed files — maps sensitive document locations"

# ── VPN & Remote Access ───────────────────────────────────────────────────────
! $JSON_MODE && echo -e "\n${BOLD}── VPN & Remote Access Config ─────────────────────────────────────${RESET}"

check_file "Cisco AnyConnect profiles" \
    "ProgramData/Cisco/Cisco AnyConnect Secure Mobility Client/Profile/*.xml" \
    "T1552" \
    "VPN server addresses and connection profiles"

check_file "OpenVPN configs" \
    "Users/<USER>/OpenVPN/config/*.ovpn" \
    "T1552.004" \
    "May contain embedded certs/keys or credentials"

check_file "mRemoteNG connections" \
    "Users/<USER>/AppData/Roaming/mRemoteNG/confCons.xml" \
    "T1555" \
    "Saved RDP/SSH sessions — weakly encrypted (DES in older versions)"

check_file "Saved RDP files" \
    "Users/<USER>/Documents/*.rdp" \
    "T1021.001" \
    "Saved RDP connection files — contain hostnames and usernames"

# ── Group Policy & Network Config ─────────────────────────────────────────────
! $JSON_MODE && echo -e "\n${BOLD}── Policy, Network & Recon Intel ──────────────────────────────────${RESET}"

check_file "Hosts file" \
    "Windows/System32/drivers/etc/hosts" \
    "T1016" \
    "Internal DNS overrides — may reveal internal hostnames/IPs"

check_file "Group Policy cache" \
    "ProgramData/Microsoft/Group Policy/History/*" \
    "T1615" \
    "Cached GPOs — reveals domain security policies"

check_file "Windows Event Logs" \
    "Windows/System32/winevt/Logs/*.evtx" \
    "T1654" \
    "Auth events, logon history, lateral movement traces"

check_file "Unattend.xml (sysprep)" \
    "Windows/Panther/unattend.xml" \
    "T1552.001" \
    "Sysprep answer file — may contain cleartext admin credentials"

check_file "Unattend.xml (system32)" \
    "Windows/System32/sysprep/unattend.xml" \
    "T1552.001" \
    "Sysprep answer file — alternate location"

# ── Developer / Secrets on Disk ───────────────────────────────────────────────
! $JSON_MODE && echo -e "\n${BOLD}── Developer Secrets & Config Files ───────────────────────────────${RESET}"

check_file ".aws credentials" \
    "Users/<USER>/.aws/credentials" \
    "T1552.001" \
    "AWS access keys stored on disk"

check_file ".git-credentials" \
    "Users/<USER>/.git-credentials" \
    "T1552.001" \
    "Git credential helper — stored plaintext tokens/passwords"

check_file ".npmrc (auth tokens)" \
    "Users/<USER>/.npmrc" \
    "T1552.001" \
    "NPM registry auth tokens"

check_file "KeePass databases (*.kdbx)" \
    "Users/<USER>/*.kdbx" \
    "T1555" \
    "KeePass password database files"

check_file "KeePass databases (Documents)" \
    "Users/<USER>/Documents/*.kdbx" \
    "T1555" \
    "KeePass password database files in Documents"

# =============================================================================
#  Summary
# =============================================================================
if $JSON_MODE; then
    echo "{"
    echo "  \"mount_point\": \"${MOUNT}\","
    echo "  \"timestamp\": \"$(date -u '+%Y-%m-%dT%H:%M:%SZ')\","
    echo "  \"found\": ${FOUND},"
    echo "  \"not_found\": ${NOT_FOUND},"
    echo "  \"results\": ["
    local_sep=""
    for r in "${JSON_RESULTS[@]}"; do
        echo "    ${local_sep}${r}"
        local_sep=","
    done
    echo "  ]"
    echo "}"
else
    echo
    echo -e "${BOLD}${CYAN}── Summary ────────────────────────────────────────────────────────${RESET}"
    echo -e "  Mount point  : ${YELLOW}${MOUNT}${RESET}"
    echo -e "  Files found  : ${RED}${BOLD}${FOUND}${RESET}"
    echo -e "  Not present  : ${GREEN}${NOT_FOUND}${RESET}"
    echo -e "  Total checks : $(( FOUND + NOT_FOUND ))"
    echo
    if [[ $FOUND -gt 0 ]]; then
        echo -e "  ${RED}${BOLD}⚠  Sensitive material detected. Review findings above.${RESET}"
    else
        echo -e "  ${GREEN}✓  No sensitive files found at standard paths.${RESET}"
    fi
    echo
fi
