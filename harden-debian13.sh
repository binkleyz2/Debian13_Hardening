#!/usr/bin/env bash
#
# harden-debian13.sh — interactive baseline hardening for a fresh Debian 13 box.
#
# Applies the SSH / fail2ban / ufw / unattended-upgrades / sysctl hardening
# baseline. Public-key setup is intentionally NOT handled here — do that
# yourself before (or alongside) running this, because the script disables
# password authentication.
#
# Everything is written as drop-in files and is idempotent: re-running it
# overwrites only this script's own drop-ins and backs up anything it touches.
#
# USAGE:  sudo ./harden-debian13.sh            # apply hardening (interactive)
#         sudo ./harden-debian13.sh --plan     # gather inputs, print what WOULD change, exit
#         sudo ./harden-debian13.sh --check    # read-only audit, report pass/fail
#         sudo ./harden-debian13.sh --revert   # undo hardening; restore pre-hardening ufw rules
#         sudo ./harden-debian13.sh --help
#
#         --revert restores ufw from a snapshot taken at apply time, or (for boxes
#         hardened by an older version) from ufw's own reset-time backups. Set
#         REVERT_YES=yes to skip its confirmation prompt.
#
#         Pre-seed any answer via environment variable for unattended rollout:
#           sudo SSH_PORT=60104 ADMIN_CIDRS="192.168.0.0/24 10.0.0.0/16" \
#                WG_PORT=51820 ADMIN_USER=zelwyn OPEN_WEB=yes \
#                INSTALL_WGDASH=yes WGDASH_PORT=10086 ASSUME_YES=1 \
#                ./harden-debian13.sh
#
#         Optional container stack (conveniences, NOT hardening): add Docker +
#         Portainer / Uptime Kuma / ntfy with INSTALL_DOCKER / INSTALL_PORTAINER /
#         INSTALL_KUMA / INSTALL_NTFY. STACK_BIND sets the bind address: 127.0.0.1
#         (default; SSH-tunnel to reach) or 0.0.0.0 (publishes PAST ufw — filter at
#         an edge/cloud firewall such as Hostinger). See README for details.
#
#         --check changes nothing; it exits 0 if no FAIL items, 1 otherwise,
#         so it can gate a provisioning run.
#
set -euo pipefail

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
c_bold=$'\e[1m'; c_red=$'\e[31m'; c_grn=$'\e[32m'; c_yel=$'\e[33m'; c_rst=$'\e[0m'
info() { printf '%s[*]%s %s\n' "$c_grn" "$c_rst" "$*"; }
warn() { printf '%s[!]%s %s\n' "$c_yel" "$c_rst" "$*" >&2; }
err()  { printf '%s[x]%s %s\n' "$c_red" "$c_rst" "$*" >&2; }
die()  { err "$*"; exit 1; }

ASSUME_YES="${ASSUME_YES:-0}"

ask() {  # ask "prompt" "default" -> echoes answer (env override wins)
    local prompt="$1" def="${2:-}" var="${3:-}" cur=""
    if [[ -n "$var" ]]; then cur="${!var:-}"; fi
    if [[ -n "$cur" ]]; then echo "$cur"; return; fi
    if [[ "$ASSUME_YES" == "1" ]]; then echo "$def"; return; fi
    local reply=""
    read -r -p "$prompt [${def}]: " reply || true
    echo "${reply:-$def}"
}

ask_yn() {  # ask_yn "prompt" "Y|N" "ENVVAR" -> returns 0 for yes
    local prompt="$1" def="${2:-Y}" var="${3:-}" cur=""
    if [[ -n "$var" ]]; then cur="${!var:-}"; fi
    if [[ -n "$cur" ]]; then
        case "$cur" in [Yy]*|1|true) return 0;; *) return 1;; esac
    fi
    if [[ "$ASSUME_YES" == "1" ]]; then
        case "$def" in [Yy]*) return 0;; *) return 1;; esac
    fi
    local reply=""
    read -r -p "$prompt [$def/$( [[ $def == Y ]] && echo n || echo y )]: " reply || true
    reply="${reply:-$def}"
    case "$reply" in [Yy]*) return 0;; *) return 1;; esac
}

backup() {  # backup a file before edit
    local f="$1"
    [[ -e "$f" ]] || return 0
    local b
    b="${f}.bak.$(date +%Y%m%d-%H%M%S)"
    cp -a "$f" "$b"
    info "backed up $f -> $b"
}

usage() {
    sed -n '3,36p' "$0" | sed 's/^# \{0,1\}//'
}

# ---------------------------------------------------------------------------
# --check : read-only verification, reports PASS/WARN/FAIL per item
# ---------------------------------------------------------------------------
run_checks() {
    local P=0 W=0 F=0
    local cg="$c_grn" cy="$c_yel" cr="$c_red" c0="$c_rst"
    pass() { printf '  %s[PASS]%s %s\n' "$cg" "$c0" "$*"; P=$((P+1)); }
    warnc(){ printf '  %s[WARN]%s %s\n' "$cy" "$c0" "$*"; W=$((W+1)); }
    failc(){ printf '  %s[FAIL]%s %s\n' "$cr" "$c0" "$*"; F=$((F+1)); }

    local SSHDT; SSHDT="$(sshd -T 2>/dev/null || true)"
    sv() { awk -v k="$1" 'tolower($1)==k{print $2; f=1} END{if(!f) print ""}' <<<"$SSHDT"; }
    eq() { local g; g="$(sv "$1")"; [[ "$g" == "$2" ]] && pass "$1 = $g" || failc "$1 = ${g:-<unset>} (want $2)"; }
    le() { local g; g="$(sv "$1")"; [[ "$g" =~ ^[0-9]+$ ]] && (( g<=$2 )) && pass "$1 = $g (<=$2)" || failc "$1 = ${g:-<unset>} (want <=$2)"; }
    ge() { local g; g="$(sv "$1")"; [[ "$g" =~ ^[0-9]+$ ]] && (( g>=$2 )) && pass "$1 = $g (>=$2)" || failc "$1 = ${g:-<unset>} (want >=$2)"; }
    sy() { local g; g="$(sysctl -n "$1" 2>/dev/null || echo '')"; [[ "$g" == "$2" ]] && pass "$1 = $g" || failc "$1 = ${g:-<unset>} (want $2)"; }
    syge() { local g; g="$(sysctl -n "$1" 2>/dev/null || echo '')"; [[ "$g" =~ ^[0-9]+$ ]] && (( g>=$2 )) && pass "$1 = $g (>=$2)" || failc "$1 = ${g:-<unset>} (want >=$2)"; }

    echo "${c_bold}SSH${c_rst}"
    eq passwordauthentication no
    eq permitrootlogin no
    eq kbdinteractiveauthentication no
    eq pubkeyauthentication yes
    eq authenticationmethods publickey
    eq permitemptypasswords no
    le maxauthtries 3
    le logingracetime 30
    ge requiredrsasize 3072
    eq x11forwarding no
    eq compression no
    eq debianbanner no
    eq loglevel VERBOSE
    local port macs
    port="$(sv port)"
    [[ "$port" == 22 || -z "$port" ]] && warnc "SSH on default/unknown port (${port:-?})" || pass "SSH port $port"
    macs="$(sv macs)"
    if [[ "$macs" == *hmac-sha1* || "$macs" == *umac-64* ]]; then warnc "weak MAC present"; else pass "MACs strong-only"; fi
    if [[ "$(sv disableforwarding)" == yes ]]; then pass "all forwarding disabled"
    elif [[ "$(sv allowagentforwarding)" == no ]]; then pass "agent forwarding disabled"
    else warnc "agent forwarding enabled"; fi

    echo "${c_bold}fail2ban${c_rst}"
    systemctl is-active --quiet fail2ban 2>/dev/null && pass "service active" || failc "service not active"
    local f2b; f2b="$(fail2ban-client status 2>/dev/null || true)"
    grep -q sshd <<<"$f2b" && pass "jail sshd" || failc "jail sshd missing"
    grep -q recidive <<<"$f2b" && pass "jail recidive" || warnc "jail recidive missing"
    dpkg -s python3-systemd >/dev/null 2>&1 && pass "python3-systemd installed" || warnc "python3-systemd missing"

    echo "${c_bold}ufw${c_rst}"
    local ufws; ufws="$(ufw status verbose 2>/dev/null || true)"
    grep -q "Status: active" <<<"$ufws" && pass "active" || failc "inactive"
    grep -q "deny (incoming)" <<<"$ufws" && pass "default deny incoming" || warnc "default-in not deny"
    if [[ -n "$port" && "$port" != 22 ]]; then
        grep -qE "(^|[[:space:]])${port}(/tcp)?([[:space:]]|$)" <<<"$ufws" \
            && pass "ufw allows SSH $port" || failc "no ufw rule for SSH $port"
    fi
    grep -qE "^22/tcp[[:space:]]+ALLOW" <<<"$ufws" && warnc "port 22 allowed in ufw"

    echo "${c_bold}auto-updates${c_rst}"
    grep -q 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null \
        && pass "unattended-upgrade enabled" || failc "unattended-upgrade not enabled"
    systemctl is-enabled --quiet apt-daily-upgrade.timer 2>/dev/null \
        && pass "apt-daily-upgrade.timer enabled" || warnc "upgrade timer not enabled"
    dpkg -s needrestart >/dev/null 2>&1 && pass "needrestart installed" || warnc "needrestart missing"

    echo "${c_bold}sysctl${c_rst}"
    sy net.ipv4.tcp_syncookies 1
    sy net.ipv4.conf.all.rp_filter 1
    sy kernel.randomize_va_space 2
    sy kernel.dmesg_restrict 1
    sy fs.suid_dumpable 0
    syge kernel.kptr_restrict 1
    sy kernel.sysrq 0

    echo "${c_bold}misc${c_rst}"
    systemctl is-active --quiet cups 2>/dev/null && warnc "CUPS running" || pass "CUPS not running"
    if command -v aa-status >/dev/null 2>&1; then
        aa-status --enabled 2>/dev/null && pass "AppArmor enabled" || warnc "AppArmor not enabled"
    fi
    [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" == yes ]] \
        && pass "time synchronized" || warnc "time not synchronized"
    if systemctl list-unit-files 2>/dev/null | grep -q '^wg-dashboard'; then
        systemctl is-active --quiet wg-dashboard 2>/dev/null \
            && pass "WGDashboard service active" || warnc "WGDashboard service not active"
    fi
    if dpkg -s auditd >/dev/null 2>&1; then
        systemctl is-active --quiet auditd 2>/dev/null \
            && pass "auditd active" || warnc "auditd not active"
    fi

    if command -v docker >/dev/null 2>&1; then
        echo "${c_bold}container stack${c_rst}"
        systemctl is-active --quiet docker 2>/dev/null && pass "docker active" || warnc "docker not active"
        local running; running="$(docker ps --format '{{.Names}}' 2>/dev/null || true)"
        for c in portainer uptime-kuma ntfy; do
            if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx "$c"; then
                grep -qx "$c" <<<"$running" && pass "$c running" || warnc "$c present but not running"
            fi
        done
        # warn if any stack port is exposed on all interfaces (relies on an edge firewall)
        if docker ps --format '{{.Ports}}' 2>/dev/null | grep -qE '0\.0\.0\.0:'; then
            warnc "stack port(s) bound to 0.0.0.0 — ensure an edge/cloud firewall filters them (ufw does not)"
        fi
    fi

    echo
    printf '%sChecks:%s %sPASS %d%s  %sWARN %d%s  %sFAIL %d%s\n' \
        "$c_bold" "$c_rst" "$cg" "$P" "$c0" "$cy" "$W" "$c0" "$cr" "$F" "$c0"
    [[ "$F" -eq 0 ]]
}

# ---------------------------------------------------------------------------
# --plan : print the resolved actions that WOULD be taken, change nothing
# ---------------------------------------------------------------------------
print_plan() {
    local b="$c_bold" r="$c_rst" y="$c_yel" cidr
    echo "${b}PLAN — these changes WOULD be made. Nothing has been applied.${r}"
    echo

    echo "${b}1. SSH${r}"
    echo "   write /etc/ssh/sshd_config.d/50-hardening.conf (existing backed up first):"
    echo "     Port $SSH_PORT; PasswordAuthentication no; PermitRootLogin no;"
    echo "     AuthenticationMethods publickey; MaxAuthTries 3; LoginGraceTime 30;"
    echo "     RequiredRSASize 3072; strong MACs; X11/Compression/DebianBanner off;"
    echo "     LogLevel VERBOSE; MaxSessions 4;"
    [[ "$DISABLE_FWD" == "Y" ]] && echo "     DisableForwarding yes" \
        || echo "     AllowAgentForwarding no (TCP forwarding left ON for tunnels)"
    echo "   validate with 'sshd -t', then reload ssh (rolls back on failure)"
    echo

    echo "${b}2. ufw${r}  ${y}(ufw --force reset wipes ALL existing rules first)${r}"
    echo "   default deny incoming / allow outgoing"
    if [[ -n "$ADMIN_CIDRS" ]]; then
        for cidr in $ADMIN_CIDRS; do
            echo "   ufw allow from $cidr to any port $SSH_PORT proto tcp"
        done
    else
        echo "   ufw allow $SSH_PORT/tcp   ${y}(ANYWHERE — no admin CIDRs given)${r}"
    fi
    [[ "$OPEN_WEB" == "Y" ]] && echo "   ufw allow 80/tcp ; ufw allow 443/tcp"
    if [[ "$OPEN_DNS" == "Y" ]]; then
        [[ -n "$ADMIN_CIDRS" ]] && echo "   ufw allow 53 from admin networks" \
            || echo "   ufw allow 53   ${y}(ANYWHERE)${r}"
    fi
    [[ -n "$WG_PORT" ]] && echo "   ufw allow $WG_PORT/udp   (WireGuard tunnel)"
    [[ "$INSTALL_WGDASH" == "Y" ]] && echo "   ufw allow $WGDASH_PORT/tcp from admin networks (WGDashboard UI)"
    echo "   ufw --force enable   (established connections preserved)"
    echo

    echo "${b}3. fail2ban${r}"
    echo "   apt install fail2ban python3-systemd"
    echo "   write /etc/fail2ban/jail.local: sshd (port $SSH_PORT) + recidive, banaction ufw,"
    echo "     ignoreip = 127.0.0.1/8 ::1 ${ADMIN_CIDRS}"
    echo

    echo "${b}4. auto-updates${r}"
    echo "   apt install unattended-upgrades apt-listchanges; enable 20auto-upgrades"
    [[ "$REBOOT_TIME" == "none" ]] && echo "   automatic reboot: disabled" \
        || echo "   ${y}automatic reboot ENABLED at $REBOOT_TIME${r}"
    [[ -n "$UU_MAIL" ]] && echo "   failure email to $UU_MAIL"
    [[ "$SEC_ONLY" == "Y" ]] && echo "   limit to security origins (comment main-archive line)"
    echo "   apt install needrestart; set automatic service restart"
    echo

    echo "${b}5. sysctl${r}"
    echo "   write /etc/sysctl.d/60-hardening.conf (incl. kernel.sysrq=0); sysctl --system"
    [[ "$ROUTES" == "Y" ]] && echo "   net.ipv4.ip_forward = 1 (routing / VPN gateway)" \
        || echo "   net.ipv4.ip_forward = 0 (no forwarding)"
    echo

    echo "${b}6. misc${r}"
    [[ "$DO_AUDITD" == "Y" ]] && echo "   install auditd + baseline audit rules"
    echo "   disable core dumps; restrict cron dirs to root; lock /etc/ssh/sshd_config.d to root"
    [[ "$DO_CUPS" == "Y" ]] && echo "   disable CUPS if present"
    [[ -n "$ADMIN_USER" ]] && echo "   write /etc/sudoers.d/$ADMIN_USER (NOPASSWD ALL; visudo-validated)"
    [[ "$INSTALL_WGDASH" == "Y" ]] && echo "   ${y}install WGDashboard to /opt (external fetch: GitHub/PyPI); web UI port $WGDASH_PORT${r}"
    [[ "$DO_LYNIS" == "Y" ]] && echo "   install + run Lynis audit"
    echo

    if [[ "$DO_DOCKER" == "Y" ]]; then
        echo "${b}7. container stack${r}  ${y}(optional conveniences, not hardening)${r}"
        echo "   install Docker CE (official repo) + compose plugin; enable IPv4 forwarding"
        [[ -n "$DOCKER_GROUP_USER" ]] && echo "   ${y}add $DOCKER_GROUP_USER to docker group (root-equivalent)${r}"
        echo "   write /opt/server-stack/docker-compose.yml and 'docker compose up -d':"
        [[ "$DO_PORTAINER" == "Y" ]] && echo "     portainer   -> ${STACK_BIND}:${PORTAINER_PORT} (HTTPS; mounts docker.sock)"
        [[ "$DO_KUMA" == "Y" ]]      && echo "     uptime-kuma -> ${STACK_BIND}:${KUMA_PORT}"
        [[ "$DO_NTFY" == "Y" ]]      && echo "     ntfy        -> ${STACK_BIND}:${NTFY_PORT} (base URL ${NTFY_BASEURL}; auth deny-all + 'alerts' user)"
        if [[ "$STACK_BIND" == "0.0.0.0" ]]; then
            echo "   ${y}bind 0.0.0.0: Docker publishes these PAST ufw — control access at your"
            echo "   edge/cloud firewall (e.g. Hostinger). ufw rules do NOT filter them.${r}"
        else
            echo "   bind ${STACK_BIND}: reachable only via SSH tunnel (ufw/edge firewall not needed)"
        fi
        echo
    fi

    echo "${b}Not touched:${r} your SSH public keys (set those up yourself), and the WireGuard"
    echo "tunnel itself (wg0 + peers). On apply, every changed file is backed up as *.bak.<ts>."
    echo "Re-run without --plan to apply."
}

# ---------------------------------------------------------------------------
# --revert : undo this script's changes; restore pre-hardening ufw rules
# ---------------------------------------------------------------------------
run_revert() {
    echo "${c_bold}Debian 13 hardening — REVERT${c_rst}"
    warn "This removes the hardening drop-ins and restores pre-hardening ufw rules."
    warn "SSH reverts toward its stock config (likely port 22). Keep THIS session OPEN"
    warn "and make sure you can reach the box on port 22 before closing it."
    ask_yn 'Proceed with revert?' N REVERT_YES || { info "revert aborted."; return 0; }

    # 0) optional container stack — stop containers (data volumes kept)
    if command -v docker >/dev/null 2>&1 && [[ -f /opt/server-stack/docker-compose.yml ]]; then
        info "stopping server-stack containers..."
        ( cd /opt/server-stack && docker compose down >/dev/null 2>&1 ) || true
        info "  containers stopped; images, named volumes and /opt/server-stack kept"
    fi

    # 1) ufw FIRST, so a reverted SSH port isn't blocked by the firewall
    info "restoring ufw rules..."
    local PREHARDEN=/etc/ufw/pre-harden.bak newest newest6
    if [[ -f "$PREHARDEN/user.rules" ]]; then
        cp -a "$PREHARDEN/user.rules" /etc/ufw/user.rules
        [[ -f "$PREHARDEN/user6.rules" ]] && cp -a "$PREHARDEN/user6.rules" /etc/ufw/user6.rules
        if [[ "$(cat "$PREHARDEN/state" 2>/dev/null)" == active ]]; then
            ufw --force enable >/dev/null 2>&1 || true
            info "  restored pre-hardening ufw rules; ufw re-enabled"
        else
            ufw disable >/dev/null 2>&1 || true
            info "  restored pre-hardening ufw rules; ufw was inactive before, left disabled"
        fi
    else
        # fallback: ufw's own reset-time backups (user.rules.<timestamp>) — fixes
        # boxes hardened by an older version that didn't take a snapshot.
        newest="$(ls -1t /etc/ufw/user.rules.* 2>/dev/null | head -1 || true)"
        if [[ -n "$newest" ]]; then
            warn "  no pre-harden snapshot; restoring ufw's own reset backup:"
            warn "    $newest"
            cp -a "$newest" /etc/ufw/user.rules
            newest6="$(ls -1t /etc/ufw/user6.rules.* 2>/dev/null | head -1 || true)"
            [[ -n "$newest6" ]] && cp -a "$newest6" /etc/ufw/user6.rules
            ufw --force enable >/dev/null 2>&1 || true
            warn "  restored — VERIFY it is what you expect: ufw status numbered"
        else
            warn "  no ufw backups found; leaving ufw as-is. Review: ufw status numbered"
        fi
    fi

    # 2) fail2ban
    rm -f /etc/fail2ban/jail.local
    systemctl disable --now fail2ban >/dev/null 2>&1 || true
    info "fail2ban disabled; jail.local removed"

    # 3) unattended-upgrades / needrestart
    rm -f /etc/apt/apt.conf.d/52unattended-upgrades-local
    printf 'APT::Periodic::Update-Package-Lists "0";\nAPT::Periodic::Unattended-Upgrade "0";\n' \
        > /etc/apt/apt.conf.d/20auto-upgrades
    local uubak
    uubak="$(ls -1t /etc/apt/apt.conf.d/50unattended-upgrades.bak.* 2>/dev/null | head -1 || true)"
    [[ -n "$uubak" ]] && cp -a "$uubak" /etc/apt/apt.conf.d/50unattended-upgrades \
        && info "  restored 50unattended-upgrades from backup"
    rm -f /etc/needrestart/conf.d/50-autorestart.conf
    info "automatic updates disabled"

    # 4) sysctl
    rm -f /etc/sysctl.d/60-hardening.conf
    sysctl --system >/dev/null 2>&1 || true
    info "sysctl drop-in removed (reboot to fully clear already-applied values)"

    # 5) auditd baseline rules
    rm -f /etc/audit/rules.d/99-hardening.rules
    command -v augenrules >/dev/null 2>&1 && augenrules --load >/dev/null 2>&1 || true
    info "auditd baseline rules removed"

    # 6) misc perms/files
    rm -f /etc/security/limits.d/99-no-coredumps.conf
    chmod 644 /etc/crontab 2>/dev/null || true
    chmod 755 /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d 2>/dev/null || true
    chmod 755 /etc/ssh/sshd_config.d 2>/dev/null || true
    info "core-dump / cron / sshd-dir changes reverted"

    # 7) SSH LAST — reverts toward stock (likely port 22)
    if [[ -f /etc/ssh/sshd_config.d/50-hardening.conf ]]; then
        rm -f /etc/ssh/sshd_config.d/50-hardening.conf
        if sshd -t 2>/dev/null; then
            systemctl reload ssh
            warn "SSH reverted to stock — new logins use the DEFAULT port (likely 22)."
        else
            warn "sshd -t failed after removing the drop-in; NOT reloaded — inspect /etc/ssh."
        fi
    fi

    echo
    info "Revert done. Left in place (remove by hand if you want them gone):"
    echo "  - installed packages (fail2ban auditd needrestart unattended-upgrades ufw):"
    echo "      apt-get purge -y <pkg> ; apt-get autoremove -y"
    echo "  - passwordless sudo: /etc/sudoers.d/<user>, if you added one"
    echo "  - WGDashboard: /opt/WGDashboard and its systemd unit, if installed"
    echo "  - container stack: Docker, images, named volumes and /opt/server-stack kept."
    echo "      purge data:  cd /opt/server-stack && docker compose down -v"
    echo "      remove Docker: apt-get purge -y docker-ce docker-ce-cli containerd.io"
    echo "  - CUPS stays disabled; re-enable with: systemctl enable --now cups"
    warn "VERIFY before closing this session:  ufw status numbered  &&  ss -tlnp | grep -i ssh"
}

# ---------------------------------------------------------------------------
# argument dispatch
# ---------------------------------------------------------------------------
MODE=apply
case "${1:-}" in
    --check|-c)  MODE=check ;;
    --plan|-p)   MODE=plan ;;
    --revert|-r) MODE=revert ;;
    --help|-h)   usage; exit 0 ;;
    "")          : ;;
    *)           die "unknown option: $1 (use --plan, --check, --revert or --help)" ;;
esac

# ---------------------------------------------------------------------------
# preflight
# ---------------------------------------------------------------------------
[[ $EUID -eq 0 ]] || die "run as root (sudo $0)"

if [[ "$MODE" == check ]]; then
    echo "${c_bold}Debian 13 hardening — verification (read-only)${c_rst}"
    if run_checks; then exit 0; else exit 1; fi
fi
if [[ "$MODE" == revert ]]; then
    run_revert
    exit 0
fi
if [[ -r /etc/os-release ]]; then
    . /etc/os-release
    [[ "${ID:-}" == "debian" ]] || warn "this is tuned for Debian; detected ID=${ID:-unknown}"
    case "${VERSION_ID:-}" in
        13*) : ;;
        *) warn "tuned for Debian 13 (trixie); detected VERSION_ID=${VERSION_ID:-unknown}" ;;
    esac
fi

echo "${c_bold}Debian 13 hardening — interactive setup${c_rst}"
echo "Public-key auth is NOT configured here; the script disables passwords."
echo

# ---------------------------------------------------------------------------
# gather inputs
# ---------------------------------------------------------------------------
# primary IPv4 + derived default SSH port (60000 + last octet, e.g. .104 -> 60104)
PRIMARY_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)"
[[ -n "$PRIMARY_IP" ]] || PRIMARY_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
LAST_OCTET="$(awk -F. '{print $4}' <<<"${PRIMARY_IP:-0.0.0.0}")"
DEFAULT_PORT=$(( 60000 + ${LAST_OCTET:-0} ))
(( DEFAULT_PORT >= 1 && DEFAULT_PORT <= 65535 )) || DEFAULT_PORT=60022

info "primary IP detected: ${PRIMARY_IP:-unknown}  ->  suggested SSH port: $DEFAULT_PORT"
SSH_PORT="$(ask 'SSH port to use' "$DEFAULT_PORT" SSH_PORT)"
[[ "$SSH_PORT" =~ ^[0-9]+$ ]] && (( SSH_PORT >= 1 && SSH_PORT <= 65535 )) \
    || die "invalid SSH port: $SSH_PORT"

ADMIN_CIDRS="$(ask 'Admin source networks allowed to reach SSH (space-separated CIDRs)' \
    '192.168.0.0/24 10.0.0.0/16' ADMIN_CIDRS)"

DISABLE_FWD=Y; ask_yn 'Disable ALL SSH forwarding (tcp/agent/x11/tunnel)?' Y DISABLE_FORWARDING || DISABLE_FWD=N

ROUTES=N; ask_yn 'Will this box route packets or run containers (Docker/LXC)?' N BOX_ROUTES && ROUTES=Y

if ask_yn 'Open firewall for web (80/443)?' N OPEN_WEB; then OPEN_WEB=Y; else OPEN_WEB=N; fi
if ask_yn 'Open firewall for DNS (53)? (scoped to admin networks)' N OPEN_DNS; then OPEN_DNS=Y; else OPEN_DNS=N; fi

WG_PORT="$(ask 'WireGuard UDP port to open (blank = none; set per box)' '' WG_PORT)"
if [[ -n "$WG_PORT" ]]; then
    [[ "$WG_PORT" =~ ^[0-9]+$ ]] && (( WG_PORT >= 1 && WG_PORT <= 65535 )) \
        || die "invalid WireGuard port: $WG_PORT"
fi

ADMIN_USER="$(ask 'Grant a user passwordless sudo (NOPASSWD ALL)? username (blank = skip)' '' ADMIN_USER)"
if [[ -n "$ADMIN_USER" ]]; then
    [[ "$ADMIN_USER" =~ ^[a-z_][a-z0-9_-]*$ ]] || die "invalid username: $ADMIN_USER"
fi

if ask_yn 'Install WGDashboard (WireGuard web UI)? [opt-in: pulls from GitHub/PyPI]' N INSTALL_WGDASH; then INSTALL_WGDASH=Y; else INSTALL_WGDASH=N; fi
WGDASH_PORT=""
if [[ "$INSTALL_WGDASH" == "Y" ]]; then
    WGDASH_PORT="$(ask '  WGDashboard web UI port (TCP; not the VPN port)' '10086' WGDASH_PORT)"
    [[ "$WGDASH_PORT" =~ ^[0-9]+$ ]] && (( WGDASH_PORT >= 1 && WGDASH_PORT <= 65535 )) \
        || die "invalid WGDashboard port: $WGDASH_PORT"
fi

REBOOT_TIME="$(ask 'Unattended-upgrades auto-reboot time (HH:MM, or "none")' '04:00' REBOOT_TIME)"
UU_MAIL="$(ask 'Email address for upgrade failure alerts (blank = none; needs an MTA)' '' UU_MAIL)"
SEC_ONLY=N; ask_yn 'Limit auto-updates to SECURITY only (vs all stable updates)?' N SEC_ONLY && SEC_ONLY=Y

DO_CUPS=Y; ask_yn 'Disable CUPS printing service if present?' Y DISABLE_CUPS || DO_CUPS=N
DO_AUDITD=Y; ask_yn 'Install auditd with a baseline audit ruleset?' Y INSTALL_AUDITD || DO_AUDITD=N
DO_LYNIS=N; ask_yn 'Install and run Lynis audit at the end?' N RUN_LYNIS && DO_LYNIS=Y

# ---- optional container stack: Docker + Portainer + Uptime Kuma + ntfy ----
# These are conveniences, NOT hardening. Each tool below runs as a container
# and needs Docker. Access is controlled by where you BIND the published ports:
#   127.0.0.1  -> localhost only; reach via SSH tunnel (safe default)
#   0.0.0.0    -> all interfaces; Docker PUBLISHES PAST ufw, so you MUST filter
#                 at an upstream/edge firewall (e.g. a Hostinger cloud firewall)
DO_DOCKER=N
# allow env-driven rollout: selecting any tool implies Docker
for _v in INSTALL_PORTAINER INSTALL_KUMA INSTALL_NTFY; do
    case "${!_v:-}" in [Yy]*|1|true) DO_DOCKER=Y ;; esac
done
ask_yn 'Install Docker CE (optional; enables the container tools below)?' N INSTALL_DOCKER && DO_DOCKER=Y

DO_PORTAINER=N; DO_KUMA=N; DO_NTFY=N
# keep any env-provided values (ask() reads the same-named var); default to empty
STACK_BIND="${STACK_BIND:-}"; PORTAINER_PORT="${PORTAINER_PORT:-}"
KUMA_PORT="${KUMA_PORT:-}"; NTFY_PORT="${NTFY_PORT:-}"; NTFY_BASEURL="${NTFY_BASEURL:-}"
DOCKER_GROUP_USER=""
if [[ "$DO_DOCKER" == "Y" ]]; then
    ask_yn '  Portainer CE (Docker management web UI)?' Y INSTALL_PORTAINER && DO_PORTAINER=Y
    ask_yn '  Uptime Kuma (uptime/endpoint monitoring)?' Y INSTALL_KUMA && DO_KUMA=Y
    ask_yn '  ntfy (push-notification server for Uptime Kuma alerts)?' Y INSTALL_NTFY && DO_NTFY=Y
    STACK_BIND="$(ask '  Bind address for the web UIs (127.0.0.1 = localhost + SSH tunnel; 0.0.0.0 = all interfaces, filter at edge/cloud firewall)' '127.0.0.1' STACK_BIND)"
    [[ "$STACK_BIND" =~ ^[0-9.]+$ ]] || die "invalid bind address: $STACK_BIND"
    [[ "$DO_PORTAINER" == "Y" ]] && PORTAINER_PORT="$(ask '    Portainer HTTPS port' '9443' PORTAINER_PORT)"
    [[ "$DO_KUMA" == "Y" ]]      && KUMA_PORT="$(ask '    Uptime Kuma port' '3001' KUMA_PORT)"
    if [[ "$DO_NTFY" == "Y" ]]; then
        NTFY_PORT="$(ask '    ntfy port' '8080' NTFY_PORT)"
        NTFY_BASEURL="$(ask '    ntfy base URL (how clients reach it)' "http://${PRIMARY_IP:-localhost}:${NTFY_PORT}" NTFY_BASEURL)"
    fi
    for _p in "$PORTAINER_PORT" "$KUMA_PORT" "$NTFY_PORT"; do
        [[ -z "$_p" ]] && continue
        [[ "$_p" =~ ^[0-9]+$ ]] && (( _p >= 1 && _p <= 65535 )) || die "invalid stack port: $_p"
    done
    if [[ -n "$ADMIN_USER" ]]; then
        ask_yn "  Add $ADMIN_USER to the docker group (root-equivalent; run docker without sudo)?" N DOCKER_GROUP \
            && DOCKER_GROUP_USER="$ADMIN_USER"
    fi
    # Docker requires IPv4 forwarding; align the sysctl drop-in so it isn't flipped off
    if [[ "$ROUTES" != "Y" ]]; then ROUTES=Y; info "  (enabling IPv4 forwarding: Docker requires it)"; fi
fi

echo
info "Summary:"
cat <<SUM
    SSH port............ $SSH_PORT
    Admin CIDRs......... ${ADMIN_CIDRS:-<ANY — not recommended>}
    Disable forwarding.. $DISABLE_FWD
    Box routes/containers $ROUTES
    Open web 80/443..... $OPEN_WEB
    Open DNS 53......... $OPEN_DNS
    WireGuard UDP port.. ${WG_PORT:-<none>}
    Passwordless sudo... ${ADMIN_USER:-<none>}
    WGDashboard........ $( [[ "$INSTALL_WGDASH" == "Y" ]] && echo "yes (web port $WGDASH_PORT)" || echo "<none>" )
    Reboot time......... $REBOOT_TIME
    Upgrade alerts to... ${UU_MAIL:-<none>}
    Security-only updates $SEC_ONLY
    Disable CUPS........ $DO_CUPS
    Install auditd...... $DO_AUDITD
    Run Lynis........... $DO_LYNIS
    Docker CE........... $DO_DOCKER$( [[ "$DO_DOCKER" == "Y" ]] && echo " (bind ${STACK_BIND})" )
    Portainer.......... $( [[ "$DO_PORTAINER" == "Y" ]] && echo "yes (:$PORTAINER_PORT)" || echo "no" )
    Uptime Kuma........ $( [[ "$DO_KUMA" == "Y" ]] && echo "yes (:$KUMA_PORT)" || echo "no" )
    ntfy............... $( [[ "$DO_NTFY" == "Y" ]] && echo "yes (:$NTFY_PORT)" || echo "no" )
SUM
echo
if [[ "$MODE" == plan ]]; then
    print_plan
    exit 0
fi
ask_yn 'Proceed with these settings?' Y PROCEED || die "aborted by user"

# ---------------------------------------------------------------------------
# lockout guard: require an authorized_keys before killing passwords
# ---------------------------------------------------------------------------
key_found=0
login_user="${SUDO_USER:-}"
for home in ${login_user:+/home/$login_user} /root /home/*; do
    [[ -s "$home/.ssh/authorized_keys" || -s "$home/.ssh/authorized_keys2" ]] && key_found=1 && break
done
if [[ "$key_found" -eq 0 ]]; then
    warn "No ~/.ssh/authorized_keys found for any user."
    warn "This script disables password auth — without a key you could be LOCKED OUT."
    ask_yn 'Do you have a working key (or console access) and want to continue?' N FORCE_NOKEY \
        || die "aborting — install your public key first, then re-run"
fi

# ===========================================================================
# 1) SSH hardening (drop-in)
# ===========================================================================
info "configuring SSH (port $SSH_PORT)..."
install -d -m 0755 /etc/ssh/sshd_config.d
SSHD_DROPIN=/etc/ssh/sshd_config.d/50-hardening.conf
backup "$SSHD_DROPIN"
{
    echo "# managed by harden-debian13.sh — $(date -Is)"
    echo "Port $SSH_PORT"
    echo "PermitRootLogin no"
    echo "PasswordAuthentication no"
    echo "KbdInteractiveAuthentication no"
    echo "PubkeyAuthentication yes"
    echo "AuthenticationMethods publickey"
    echo "PermitEmptyPasswords no"
    echo "MaxAuthTries 3"
    echo "MaxSessions 4"
    echo "LoginGraceTime 30"
    echo "LogLevel VERBOSE"
    echo "RequiredRSASize 3072"
    echo "X11Forwarding no"
    echo "Compression no"
    echo "DebianBanner no"
    echo "ClientAliveInterval 300"
    echo "ClientAliveCountMax 2"
    echo "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com"
    if [[ "$DISABLE_FWD" == "Y" ]]; then
        echo "DisableForwarding yes"
    else
        echo "AllowAgentForwarding no"
    fi
} > "$SSHD_DROPIN"
chmod 0644 "$SSHD_DROPIN"

if sshd -t; then
    systemctl reload ssh
    info "sshd reloaded; now listening on port $SSH_PORT"
else
    err "sshd config test FAILED — restoring and aborting SSH changes"
    rm -f "$SSHD_DROPIN"
    latest_bak="$(ls -1t ${SSHD_DROPIN}.bak.* 2>/dev/null | head -1 || true)"
    [[ -n "$latest_bak" ]] && cp -a "$latest_bak" "$SSHD_DROPIN" && sshd -t && systemctl reload ssh
    die "fix sshd config and re-run"
fi

# ===========================================================================
# 2) ufw
# ===========================================================================
info "configuring ufw..."
DEBIAN_FRONTEND=noninteractive apt-get install -y ufw >/dev/null
# snapshot existing ufw rules BEFORE reset so --revert can restore them.
# Keep the FIRST (truly pre-hardening) snapshot; don't clobber it on re-runs.
PREHARDEN=/etc/ufw/pre-harden.bak
if [[ -d /etc/ufw && ! -e "$PREHARDEN/user.rules" ]]; then
    install -d -m 0750 "$PREHARDEN"
    cp -a /etc/ufw/user.rules  "$PREHARDEN/" 2>/dev/null || true
    cp -a /etc/ufw/user6.rules "$PREHARDEN/" 2>/dev/null || true
    ufw status 2>/dev/null | grep -q "Status: active" \
        && echo active > "$PREHARDEN/state" || echo inactive > "$PREHARDEN/state"
    info "  pre-hardening ufw rules snapshotted to $PREHARDEN (restorable via --revert)"
fi
ufw --force reset >/dev/null
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null

if [[ -n "$ADMIN_CIDRS" ]]; then
    for cidr in $ADMIN_CIDRS; do
        ufw allow from "$cidr" to any port "$SSH_PORT" proto tcp >/dev/null
        info "  SSH $SSH_PORT allowed from $cidr"
    done
else
    warn "no admin CIDRs given — SSH open to ANYWHERE, rate-limited"
    ufw limit "$SSH_PORT"/tcp >/dev/null
fi

if [[ "$OPEN_WEB" == "Y" ]]; then
    ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null
    info "  web 80/443 opened"
fi
if [[ "$OPEN_DNS" == "Y" ]]; then
    if [[ -n "$ADMIN_CIDRS" ]]; then
        for cidr in $ADMIN_CIDRS; do
            ufw allow from "$cidr" to any port 53 >/dev/null
        done
        info "  DNS 53 opened to admin networks only"
    else
        ufw allow 53 >/dev/null; warn "  DNS 53 opened to ANYWHERE (open-resolver risk)"
    fi
fi

if [[ -n "$WG_PORT" ]]; then
    ufw allow "$WG_PORT"/udp >/dev/null
    info "  WireGuard UDP $WG_PORT opened"
fi

ufw --force enable >/dev/null
info "ufw enabled (established connections preserved)"

# ===========================================================================
# 3) fail2ban + recidive
# ===========================================================================
info "configuring fail2ban..."
DEBIAN_FRONTEND=noninteractive apt-get install -y fail2ban python3-systemd >/dev/null
IGNORE_IP="127.0.0.1/8 ::1 ${ADMIN_CIDRS}"
backup /etc/fail2ban/jail.local
cat > /etc/fail2ban/jail.local <<EOF
# managed by harden-debian13.sh — $(date -Is)
[DEFAULT]
banaction = ufw
banaction_allports = ufw
ignoreip = ${IGNORE_IP}
backend = systemd
bantime  = 1h
findtime = 10m
maxretry = 3
bantime.increment = true
bantime.factor    = 2
bantime.maxtime   = 4w

[sshd]
enabled = true
port    = ${SSH_PORT}
backend = systemd
journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd

[recidive]
enabled   = true
logpath   = /var/log/fail2ban.log
banaction = ufw
bantime   = 4w
findtime  = 1d
maxretry  = 3
EOF
systemctl enable --now fail2ban >/dev/null 2>&1 || true
systemctl restart fail2ban
info "fail2ban active (sshd + recidive)"

# ===========================================================================
# 4) unattended-upgrades
# ===========================================================================
info "configuring unattended-upgrades..."
DEBIAN_FRONTEND=noninteractive apt-get install -y unattended-upgrades apt-listchanges >/dev/null
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF

UU_LOCAL=/etc/apt/apt.conf.d/52unattended-upgrades-local
{
    echo "// managed by harden-debian13.sh"
    if [[ "$REBOOT_TIME" == "none" ]]; then
        echo 'Unattended-Upgrade::Automatic-Reboot "false";'
    else
        echo 'Unattended-Upgrade::Automatic-Reboot "true";'
        echo 'Unattended-Upgrade::Automatic-Reboot-WithUsers "true";'
        echo "Unattended-Upgrade::Automatic-Reboot-Time \"${REBOOT_TIME}\";"
    fi
    echo 'Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";'
    if [[ -n "$UU_MAIL" ]]; then
        echo "Unattended-Upgrade::Mail \"${UU_MAIL}\";"
        echo 'Unattended-Upgrade::MailReport "only-on-error";'
    fi
} > "$UU_LOCAL"

if [[ "$SEC_ONLY" == "Y" ]]; then
    # comment the main (non-security) stable archive line in the stock file
    MAIN=/etc/apt/apt.conf.d/50unattended-upgrades
    if grep -qE '^\s*"origin=Debian,codename=\$\{distro_codename\},label=Debian";' "$MAIN"; then
        backup "$MAIN"
        sed -i -E 's|^(\s*)("origin=Debian,codename=\$\{distro_codename\},label=Debian";)|\1// \2|' "$MAIN"
        info "  limited auto-updates to security origins"
    else
        warn "  could not find main-archive line to disable; leaving origins as-is"
    fi
fi
info "unattended-upgrades enabled (reboot: ${REBOOT_TIME})"

# needrestart: auto-restart services running stale libraries after upgrades
DEBIAN_FRONTEND=noninteractive apt-get install -y needrestart >/dev/null
install -d -m 0755 /etc/needrestart/conf.d
cat > /etc/needrestart/conf.d/50-autorestart.conf <<'EOF'
# managed by harden-debian13.sh — restart services automatically, no prompt
$nrconf{restart} = 'a';
EOF
info "needrestart installed (automatic service restart)"

# ===========================================================================
# 5) sysctl kernel/network hardening
# ===========================================================================
info "applying sysctl hardening..."
SYSCTL=/etc/sysctl.d/60-hardening.conf
backup "$SYSCTL"
cat > "$SYSCTL" <<'EOF'
# managed by harden-debian13.sh
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
kernel.sysrq = 0
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
fs.suid_dumpable = 0
EOF
if [[ "$ROUTES" != "Y" ]]; then
    {
        echo "net.ipv4.ip_forward = 0"
        echo "net.ipv6.conf.all.forwarding = 0"
    } >> "$SYSCTL"
else
    # routing / containers / VPN gateway: actively enable IPv4 forwarding
    echo "net.ipv4.ip_forward = 1" >> "$SYSCTL"
    info "  enabled IPv4 forwarding (routing / containers / VPN gateway)"
    # Note: IPv6 forwarding left untouched; add net.ipv6.conf.all.forwarding=1 if you route v6.
fi
sysctl --system >/dev/null
info "sysctl applied"

# ===========================================================================
# 5b) auditd (baseline audit rules)
# ===========================================================================
if [[ "$DO_AUDITD" == "Y" ]]; then
    info "installing auditd with baseline rules..."
    DEBIAN_FRONTEND=noninteractive apt-get install -y auditd audispd-plugins >/dev/null
    install -d -m 0755 /etc/audit/rules.d
    backup /etc/audit/rules.d/99-hardening.rules
    cat > /etc/audit/rules.d/99-hardening.rules <<'EOF'
# managed by harden-debian13.sh — baseline audit rules
# identity & privilege files
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope
# ssh configuration
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d/ -p wa -k sshd
# time changes & kernel module loads
-w /etc/localtime -p wa -k time-change
-w /sbin/insmod -p x -k modules
-w /sbin/modprobe -p x -k modules
EOF
    systemctl enable --now auditd >/dev/null 2>&1 || true
    augenrules --load >/dev/null 2>&1 || true
    info "auditd active (baseline ruleset loaded)"
fi

# ===========================================================================
# 6) misc
# ===========================================================================
if [[ "$DO_CUPS" == "Y" ]] && systemctl list-unit-files 2>/dev/null | grep -q '^cups'; then
    systemctl disable --now cups cups-browsed 2>/dev/null || true
    info "CUPS disabled"
fi
if command -v aa-status >/dev/null 2>&1; then
    aa-status --enabled 2>/dev/null && info "AppArmor is enabled" || warn "AppArmor not enabled"
fi
if command -v timedatectl >/dev/null 2>&1; then
    timedatectl show -p NTPSynchronized --value 2>/dev/null | grep -q yes \
        && info "time sync OK" || warn "time not synchronized — check chrony/systemd-timesyncd"
fi

# disable core dumps (complements fs.suid_dumpable), restrict cron dirs to root,
# and lock the sshd drop-in dir to root-only
install -d -m 0755 /etc/security/limits.d
cat > /etc/security/limits.d/99-no-coredumps.conf <<'EOF'
# managed by harden-debian13.sh
* hard core 0
EOF
for d in /etc/crontab /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d; do
    [[ -e "$d" ]] && chmod og-rwx "$d"
done
[[ -d /etc/ssh/sshd_config.d ]] && chmod 700 /etc/ssh/sshd_config.d
info "core dumps disabled; cron dirs restricted to root; sshd_config.d locked down"

if [[ -n "$ADMIN_USER" ]]; then
    info "configuring passwordless sudo for $ADMIN_USER..."
    id "$ADMIN_USER" >/dev/null 2>&1 \
        || warn "  user '$ADMIN_USER' does not exist yet — entry applies once created"
    tmp_sudo="$(mktemp)"
    printf '%s ALL=(ALL:ALL) NOPASSWD: ALL\n' "$ADMIN_USER" > "$tmp_sudo"
    if visudo -cf "$tmp_sudo" >/dev/null 2>&1; then
        install -m 0440 -o root -g root "$tmp_sudo" "/etc/sudoers.d/$ADMIN_USER"
        info "  /etc/sudoers.d/$ADMIN_USER installed (validated)"
    else
        warn "  sudoers entry failed validation — NOT installed"
    fi
    rm -f "$tmp_sudo"
fi

if [[ "$INSTALL_WGDASH" == "Y" ]]; then
    info "installing WireGuard + WGDashboard (output shown; external fetch)..."
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
        wireguard wireguard-tools git python3 python3-venv python3-pip >/dev/null
    WGD_DIR=/opt/WGDashboard
    if [[ ! -d "$WGD_DIR/src" ]]; then
        git clone --quiet https://github.com/donaldzou/WGDashboard.git "$WGD_DIR"
        ( cd "$WGD_DIR" && git checkout --quiet "$(git describe --tags --abbrev=0 2>/dev/null || echo main)" ) || true
    else
        info "  $WGD_DIR already present — skipping clone"
    fi
    ( cd "$WGD_DIR/src" && ./wgd.sh install ) || warn "  wgd.sh install reported an error — check output above"
    # generate the default ini, then patch bind address + port
    ( cd "$WGD_DIR/src" && ./wgd.sh start >/dev/null 2>&1 || true; sleep 2; ./wgd.sh stop >/dev/null 2>&1 || true )
    WGD_INI="$WGD_DIR/src/wg-dashboard.ini"
    if [[ -f "$WGD_INI" ]]; then
        sed -i 's/^app_ip *=.*/app_ip = 0.0.0.0/' "$WGD_INI"
        sed -i "s/^app_port *=.*/app_port = ${WGDASH_PORT}/" "$WGD_INI"
    else
        warn "  wg-dashboard.ini not found — set app_ip/app_port manually after first start"
    fi
    # boot-persistent service (only if the project didn't install its own)
    if ! systemctl list-unit-files 2>/dev/null | grep -q '^wg-dashboard'; then
        cat > /etc/systemd/system/wg-dashboard.service <<EOF
[Unit]
Description=WGDashboard (WireGuard web UI)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=${WGD_DIR}/src
ExecStart=${WGD_DIR}/src/wgd.sh start
ExecStop=${WGD_DIR}/src/wgd.sh stop

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
    fi
    systemctl enable --now wg-dashboard >/dev/null 2>&1 \
        || ( cd "$WGD_DIR/src" && ./wgd.sh start >/dev/null 2>&1 || true )
    # ufw: scope the dashboard web port to admin networks (same as SSH)
    if [[ -n "$ADMIN_CIDRS" ]]; then
        for cidr in $ADMIN_CIDRS; do
            ufw allow from "$cidr" to any port "$WGDASH_PORT" proto tcp >/dev/null
        done
        info "  WGDashboard port $WGDASH_PORT allowed from admin networks"
    else
        ufw allow "$WGDASH_PORT"/tcp >/dev/null
        warn "  WGDashboard port $WGDASH_PORT opened to ANYWHERE (no admin CIDRs set)"
    fi
    info "WGDashboard installed at $WGD_DIR (web UI on port $WGDASH_PORT)"
fi

if [[ "$DO_LYNIS" == "Y" ]]; then
    info "installing and running Lynis..."
    DEBIAN_FRONTEND=noninteractive apt-get install -y lynis >/dev/null
    lynis audit system --quick 2>/dev/null | tail -30 || true
    info "full Lynis report at /var/log/lynis.log (hardening index near the end)"
fi

# ===========================================================================
# 7) optional container stack: Docker CE + Portainer + Uptime Kuma + ntfy
# ===========================================================================
if [[ "$DO_DOCKER" == "Y" ]]; then
    info "installing Docker CE (official repo; external fetch)..."
    DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl >/dev/null
    install -m 0755 -d /etc/apt/keyrings
    if [[ ! -s /etc/apt/keyrings/docker.asc ]]; then
        curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
        chmod a+r /etc/apt/keyrings/docker.asc
    fi
    codename="$(. /etc/os-release && echo "${VERSION_CODENAME:-trixie}")"
    # Docker may lag a new Debian release; fall back to bookworm packages if the suite is missing
    if ! curl -fsSL -o /dev/null "https://download.docker.com/linux/debian/dists/${codename}/Release"; then
        warn "  Docker repo has no '${codename}' suite yet — falling back to 'bookworm'"
        codename=bookworm
    fi
    arch="$(dpkg --print-architecture)"
    echo "deb [arch=${arch} signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian ${codename} stable" \
        > /etc/apt/sources.list.d/docker.list
    apt-get update >/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
        docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
    systemctl enable --now docker >/dev/null 2>&1 || true
    info "Docker installed: $(docker --version 2>/dev/null || echo '?')"

    if [[ -n "$DOCKER_GROUP_USER" ]]; then
        usermod -aG docker "$DOCKER_GROUP_USER" 2>/dev/null \
            && warn "  added $DOCKER_GROUP_USER to docker group (root-equivalent); they must re-login"
    fi

    STACK_DIR=/opt/server-stack
    install -d -m 0750 "$STACK_DIR"
    COMPOSE="$STACK_DIR/docker-compose.yml"
    backup "$COMPOSE"
    {
        echo "# managed by harden-debian13.sh — $(date -Is)"
        echo "name: server-stack"
        echo "services:"
        if [[ "$DO_PORTAINER" == "Y" ]]; then
cat <<YAML
  portainer:
    image: portainer/portainer-ce:latest
    container_name: portainer
    restart: unless-stopped
    security_opt: [no-new-privileges:true]
    ports:
      - "${STACK_BIND}:${PORTAINER_PORT}:9443"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - portainer_data:/data
YAML
        fi
        if [[ "$DO_KUMA" == "Y" ]]; then
cat <<YAML
  uptime-kuma:
    image: louislam/uptime-kuma:1
    container_name: uptime-kuma
    restart: unless-stopped
    ports:
      - "${STACK_BIND}:${KUMA_PORT}:3001"
    volumes:
      - uptime_kuma:/app/data
YAML
        fi
        if [[ "$DO_NTFY" == "Y" ]]; then
cat <<YAML
  ntfy:
    image: binwiederhier/ntfy:latest
    container_name: ntfy
    command: serve
    restart: unless-stopped
    environment:
      - NTFY_BASE_URL=${NTFY_BASEURL}
      - NTFY_AUTH_FILE=/var/lib/ntfy/user.db
      - NTFY_AUTH_DEFAULT_ACCESS=deny-all
      - NTFY_CACHE_FILE=/var/lib/ntfy/cache.db
    ports:
      - "${STACK_BIND}:${NTFY_PORT}:80"
    volumes:
      - ntfy_data:/var/lib/ntfy
      - ntfy_etc:/etc/ntfy
YAML
        fi
        echo "volumes:"
        [[ "$DO_PORTAINER" == "Y" ]] && echo "  portainer_data:"
        [[ "$DO_KUMA" == "Y" ]]      && echo "  uptime_kuma:"
        if [[ "$DO_NTFY" == "Y" ]]; then echo "  ntfy_data:"; echo "  ntfy_etc:"; fi
    } > "$COMPOSE"
    chmod 0640 "$COMPOSE"
    info "wrote $COMPOSE"

    ( cd "$STACK_DIR" && docker compose pull -q >/dev/null 2>&1 || true; docker compose up -d ) \
        && info "container stack started" \
        || warn "docker compose up reported an error — check: cd $STACK_DIR && docker compose ps"

    # ntfy: create an 'alerts' user + token so Uptime Kuma can publish (auth is deny-all)
    NTFY_PW=""; NTFY_TOKEN=""
    if [[ "$DO_NTFY" == "Y" ]]; then
        sleep 3
        NTFY_PW="$(openssl rand -base64 18 2>/dev/null | tr -dc 'A-Za-z0-9' | cut -c1-20)"
        if [[ -n "$NTFY_PW" ]] && docker exec -e NTFY_PASSWORD="$NTFY_PW" ntfy ntfy user add --role=user alerts >/dev/null 2>&1; then
            docker exec ntfy ntfy access alerts 'monitoring' rw >/dev/null 2>&1 || true
            NTFY_TOKEN="$(docker exec ntfy ntfy token add alerts 2>/dev/null | grep -oE 'tk_[A-Za-z0-9]+' | head -1 || true)"
            info "  ntfy user 'alerts' created with rw on topic 'monitoring'"
        else
            NTFY_PW=""
            warn "  could not auto-create the ntfy user — create one by hand (see notes below)"
        fi
    fi
fi

# ===========================================================================
# done
# ===========================================================================
echo
echo "${c_bold}${c_grn}Hardening complete.${c_rst}"
cat <<DONE

${c_bold}IMPORTANT — before you close this session:${c_rst}
  1. Open a NEW terminal and connect on the new port from an admin network:
         ssh -p ${SSH_PORT} <user>@${PRIMARY_IP:-<this-host>}
  2. Confirm it works. Keep THIS session open until it does — it is your
     way back in if anything is wrong.

Verify the pieces:
  sshd -T | grep -Ei 'port|passwordauth|permitroot|forwarding|maxauth'
  ufw status numbered
  fail2ban-client status && fail2ban-client status sshd
  sudo unattended-upgrades --dry-run -d 2>&1 | tail -5

Backups of anything changed are saved alongside the originals as *.bak.<timestamp>.
DONE

if [[ "$INSTALL_WGDASH" == "Y" ]]; then
cat <<WGD

${c_bold}WGDashboard:${c_rst} web UI at http://${PRIMARY_IP:-<this-host>}:${WGDASH_PORT} (reachable only from your admin networks).
  - Log in and CHANGE the default admin/admin credentials immediately.
  - It is served over plain HTTP — log in only over your LAN/VPN, or put TLS in front of it.
  - Do NOT set app_ip to a CIDR; it is a bind address (0.0.0.0), access is controlled by ufw.
  - This installed WireGuard too, but not a tunnel — create wg0 and peers from the dashboard.
WGD
fi

if [[ "$DO_DOCKER" == "Y" ]]; then
echo
echo "${c_bold}Container stack (/opt/server-stack):${c_rst}"
echo "  Manage with:  cd /opt/server-stack && docker compose ps|logs|up -d|down"
if [[ "$STACK_BIND" == "0.0.0.0" ]]; then
    echo
    echo "  ${c_yel}These ports are published on ALL interfaces and bypass ufw.${c_rst}"
    echo "  Allow ONLY your home network to them in the Hostinger cloud firewall:"
    [[ "$DO_PORTAINER" == "Y" ]] && echo "      TCP ${PORTAINER_PORT}   (Portainer)"
    [[ "$DO_KUMA" == "Y" ]]      && echo "      TCP ${KUMA_PORT}   (Uptime Kuma)"
    [[ "$DO_NTFY" == "Y" ]]      && echo "      TCP ${NTFY_PORT}   (ntfy)"
    echo "  Everything else should stay blocked at the edge. ufw still guards SSH etc."
else
    echo "  Bound to ${STACK_BIND} — reach them with an SSH tunnel, e.g.:"
    [[ "$DO_PORTAINER" == "Y" ]] && echo "      ssh -p ${SSH_PORT} -L ${PORTAINER_PORT}:127.0.0.1:${PORTAINER_PORT} <user>@${PRIMARY_IP:-host}"
fi
echo
[[ "$DO_PORTAINER" == "Y" ]] && echo "  Portainer:   https://<reachable-host>:${PORTAINER_PORT} — set the admin password within 5 min of first start, or the container locks."
[[ "$DO_KUMA" == "Y" ]]      && echo "  Uptime Kuma: http://<reachable-host>:${KUMA_PORT} — create your admin account on first load."
if [[ "$DO_NTFY" == "Y" ]]; then
    echo "  ntfy:        base URL ${NTFY_BASEURL} (auth is deny-all)."
    if [[ -n "$NTFY_PW" ]]; then
        echo "     user 'alerts' password: ${c_bold}${NTFY_PW}${c_rst}  ${c_yel}(shown ONCE — save it now)${c_rst}"
        [[ -n "$NTFY_TOKEN" ]] && echo "     access token:           ${c_bold}${NTFY_TOKEN}${c_rst}"
    else
        echo "     create a publisher by hand:"
        echo "        docker exec -it ntfy ntfy user add --role=user alerts"
        echo "        docker exec ntfy ntfy access alerts 'monitoring' rw"
    fi
    [[ "$DO_KUMA" == "Y" ]] && echo "     In Uptime Kuma, add an 'ntfy' notification: server URL http://ntfy/ (container net), topic 'monitoring', with the username/password or token above."
fi
fi
