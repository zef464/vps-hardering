#!/usr/bin/env bash
# shellcheck disable=SC2015  # pass/warn/fail always return 0, so `test && pass || fail` is safe
# vps-hardening audit: read-only checks of what is exposed and how the host
# is configured. Exit code: 0 = no FAIL, 1 = at least one FAIL.
#
# Usage: sudo ./audit.sh [--lynis] [--ssh-audit] [--quiet]
#   --lynis      also run `lynis audit system` (if installed) and show the score
#   --ssh-audit  also run ssh-audit against the local sshd (if installed)
#   --quiet      print only WARN and FAIL lines
set -uo pipefail

RUN_LYNIS=0 RUN_SSHAUDIT=0 QUIET=0
for a in "$@"; do
  case $a in
    --lynis) RUN_LYNIS=1 ;;
    --ssh-audit) RUN_SSHAUDIT=1 ;;
    --quiet) QUIET=1 ;;
    -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done

if [[ -t 1 ]]; then G=$'\e[32m' Y=$'\e[33m' R=$'\e[31m' B=$'\e[1m' N=$'\e[0m'; else G="" Y="" R="" B="" N=""; fi
PASS=0 WARN=0 FAIL=0
pass() { PASS=$((PASS + 1)); [[ $QUIET == 1 ]] || printf '  %sPASS%s %s\n' "$G" "$N" "$*"; }
warn() { WARN=$((WARN + 1)); printf '  %sWARN%s %s\n' "$Y" "$N" "$*"; }
fail() { FAIL=$((FAIL + 1)); printf '  %sFAIL%s %s\n' "$R" "$N" "$*"; }
section() { [[ $QUIET == 1 ]] || printf '\n%s== %s ==%s\n' "$B" "$*" "$N"; }

[[ $EUID -eq 0 ]] || echo "note: not root, some checks are skipped or incomplete" >&2

# --- SSH -------------------------------------------------------------------------
section "sshd (effective config)"
SSHD_T=$(sshd -T 2>/dev/null)
if [[ -z $SSHD_T ]]; then
  warn "cannot read effective sshd config (sshd -T); run as root"
else
  sshd_val() { awk -v k="$1" '$1 == k { $1 = ""; sub(/^ /, ""); print; exit }' <<<"$SSHD_T"; }
  [[ $(sshd_val permitrootlogin) == no ]] && pass "PermitRootLogin no" || fail "PermitRootLogin is '$(sshd_val permitrootlogin)'"
  [[ $(sshd_val passwordauthentication) == no ]] && pass "PasswordAuthentication no" || fail "password login is enabled"
  [[ $(sshd_val kbdinteractiveauthentication) == no ]] && pass "KbdInteractiveAuthentication no" || warn "keyboard-interactive auth is enabled"
  [[ $(sshd_val x11forwarding) == no ]] && pass "X11Forwarding no" || warn "X11Forwarding is enabled"
  tries=$(sshd_val maxauthtries)
  [[ ${tries:-6} -le 3 ]] && pass "MaxAuthTries $tries" || warn "MaxAuthTries is ${tries:-default 6}, recommend 3"
  ports=$(awk '$1 == "port" { print $2 }' <<<"$SSHD_T" | xargs)
  [[ " $ports " != *" 22 "* ]] && pass "SSH port: $ports" || warn "SSH on port 22 (more bot noise in logs)"
  [[ -n $(sshd_val allowusers) ]] && pass "AllowUsers $(sshd_val allowusers)" || warn "no AllowUsers restriction"
  weak=$(sshd_val kexalgorithms | tr , '\n' | grep -E 'sha1|nistp|group14' | xargs)
  [[ -z $weak ]] && pass "no weak KEX algorithms" || warn "weak KEX offered: $weak"
  weak=$(sshd_val ciphers | tr , '\n' | grep -E 'cbc|3des' | xargs)
  [[ -z $weak ]] && pass "no CBC ciphers" || warn "weak ciphers offered: $weak"
  weak=$(sshd_val macs | tr , '\n' | grep -vE 'etm@openssh.com$' | xargs)
  [[ -z $weak ]] && pass "only encrypt-then-MAC MACs" || warn "non-ETM MACs offered: $weak"
fi

# --- firewall -----------------------------------------------------------------------
section "firewall"
UFW=$(ufw status verbose 2>/dev/null || true)
if grep -q "^Status: active" <<<"$UFW"; then
  pass "ufw active"
  grep -q "deny (incoming)" <<<"$UFW" && pass "default deny incoming" || fail "ufw default incoming policy is not deny"
  if grep -E '^[0-9]+(/tcp)? .*(LIMIT|ALLOW) IN +Anywhere' <<<"$UFW" | grep -qE "^(${ports// /|})(/tcp)? "; then
    warn "SSH is open to Anywhere; restrict it to the VPN subnet (SSH_ALLOW_FROM)"
  fi
elif systemctl is-active --quiet firewalld 2>/dev/null; then
  zone=$(firewall-cmd --get-default-zone 2>/dev/null || true)
  if [[ $zone == drop ]]; then pass "firewalld default zone drop"
  else fail "firewalld default zone is '${zone:-unknown}', want drop"; fi
  routes=$(ip -o route show default 2>/dev/null || true)
  uplink=""
  while read -r dev; do
    if [[ -e /sys/class/net/$dev/device ]]; then uplink=$dev; break; fi
  done < <(awk '{ for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1) }' <<<"$routes")
  if [[ -n $uplink ]]; then
    uz=$(firewall-cmd --get-zone-of-interface="$uplink" 2>/dev/null || true)
    uz=${uz:-$zone}
    if [[ $uz == drop ]]; then pass "uplink $uplink is in zone drop"
    else fail "uplink $uplink is in zone '${uz:-unknown}', firewall rules do not apply to it"; fi
  fi
elif command -v nft >/dev/null && [[ -n $(nft list ruleset 2>/dev/null) ]]; then
  warn "no ufw/firewalld, but an nftables ruleset exists (check it manually)"
else
  fail "no active firewall"
fi

# --- brute force -----------------------------------------------------------------------
section "brute-force protection"
if fail2ban-client status sshd &>/dev/null; then
  pass "fail2ban sshd jail running ($(fail2ban-client status sshd | awk -F: '/Currently banned/ {gsub(/ /,"",$2); print $2}') banned now)"
elif systemctl is-active --quiet crowdsec 2>/dev/null; then
  pass "crowdsec running"
  systemctl list-units --type=service --state=running 2>/dev/null | grep -q crowdsec-firewall-bouncer \
    && pass "crowdsec firewall bouncer running" || warn "crowdsec detects but no firewall bouncer blocks"
else
  warn "neither fail2ban sshd jail nor crowdsec is running"
fi

# --- exposed services -----------------------------------------------------------------------
section "listening sockets (non-loopback)"
# Ports that should never face the internet directly.
declare -A RISKY=([2375]="Docker API" [2376]="Docker API (TLS)" [3306]="MySQL" [5432]="PostgreSQL"
  [6379]="Redis" [27017]="MongoDB" [9200]="Elasticsearch" [8545]="Ethereum JSON-RPC"
  [8546]="Ethereum WS-RPC" [8551]="Ethereum Engine API" [9090]="Prometheus" [3000]="Grafana/dev server"
  [9100]="node_exporter" [11211]="memcached" [5601]="Kibana" [9000]="Portainer/MinIO")
while read -r proto _ _ _ local _ rest; do
  [[ -z ${local:-} ]] && continue
  addr=${local%:*} port=${local##*:}
  [[ $addr =~ ^(127\.|\[::1\]|::1) ]] && continue
  proc=$(grep -o 'users:(("[^"]*"' <<<"$rest" | cut -d'"' -f2)
  if [[ -n ${RISKY[$port]:-} ]]; then
    if [[ $addr =~ ^(0\.0\.0\.0|\*|\[::\])$ ]]; then
      fail "$proto $local ${RISKY[$port]} listens on ALL interfaces (${proc:-?})"
    else
      warn "$proto $local ${RISKY[$port]} on $addr (ok if this is a VPN/private IP)"
    fi
  else
    [[ $QUIET == 1 ]] || printf '  info %s %s %s\n' "$proto" "$local" "${proc:-}"
  fi
done < <(ss -tulpnH 2>/dev/null)

# --- docker -----------------------------------------------------------------------
section "docker"
if [[ -S /var/run/docker.sock ]]; then
  perms=$(stat -c '%a %U:%G' /var/run/docker.sock)
  [[ ${perms%% *} =~ ^6[0-6]0$ ]] && pass "docker.sock $perms" || fail "docker.sock permissions too open: $perms"
  if command -v docker >/dev/null && docker info &>/dev/null; then
    pub=$(docker ps --format '{{.Names}} {{.Ports}}' | grep -E '0\.0\.0\.0:|\[::\]:' || true)
    if [[ -n $pub ]]; then
      warn "containers published on all interfaces (Docker bypasses ufw):"
      awk '{ print "        " $0 }' <<<"$pub"
    else
      pass "no container ports published on 0.0.0.0"
    fi
    if [[ $EUID -eq 0 ]] && command -v iptables >/dev/null && iptables -S DOCKER-USER &>/dev/null; then
      iptables -S DOCKER-USER 2>/dev/null | grep -q vps-hardening-docker \
        && pass "DOCKER-USER filters published ports (vps-hardening rules)" \
        || fail "DOCKER-USER has no vps-hardening rules: published container ports are reachable from the internet"
    fi
    mounts=$(docker ps -q | xargs -r docker inspect --format '{{.Name}} {{range .Mounts}}{{.Source}} {{end}}' | grep docker.sock || true)
    [[ -z $mounts ]] && pass "no container mounts docker.sock" || warn "docker.sock mounted into: $(awk '{print $1}' <<<"$mounts" | xargs) (root-equivalent; consider a socket proxy)"
  fi
  pgrep -af dockerd | grep -qE -- '-H *tcp://|--host[= ]tcp://' && fail "dockerd listens on TCP (-H tcp://)"
else
  [[ $QUIET == 1 ]] || echo "  info docker not installed"
fi

# --- accounts -----------------------------------------------------------------------
section "accounts"
uid0=$(awk -F: '$3 == 0 && $1 != "root" { print $1 }' /etc/passwd | xargs)
[[ -z $uid0 ]] && pass "only root has UID 0" || fail "extra UID 0 accounts: $uid0"
if [[ -r /etc/shadow ]]; then
  empty=$(awk -F: '$2 == "" { print $1 }' /etc/shadow | xargs)
  [[ -z $empty ]] && pass "no accounts with empty password" || fail "accounts with empty password: $empty"
fi
nopw=$(grep -rhs 'NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | grep -v '^#' | awk '{print $1}' | xargs)
[[ -z $nopw ]] || warn "passwordless sudo for: $nopw (fine for key-only admin, but know it)"

# --- updates -----------------------------------------------------------------------
section "updates"
if [[ -f /etc/apt/apt.conf.d/20auto-upgrades ]] && grep -q 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades; then
  pass "unattended-upgrades enabled"
elif systemctl is-enabled --quiet dnf-automatic.timer 2>/dev/null; then
  pass "dnf-automatic timer enabled"
else
  fail "unattended security upgrades are not enabled"
fi
if command -v apt-get >/dev/null; then
  sec=$(apt list --upgradable 2>/dev/null | grep -c -- '-security' || true)
elif command -v dnf >/dev/null; then
  sec=$(dnf -q updateinfo list security 2>/dev/null | grep -c 'Sec\.' || true)
else
  sec=0
fi
[[ $sec -eq 0 ]] && pass "no pending security updates" || warn "$sec pending security update(s)"
[[ -f /var/run/reboot-required ]] && warn "reboot required (kernel/libc update installed)" || pass "no reboot pending"

# --- optional external tools ---------------------------------------------------------------
if [[ $RUN_SSHAUDIT == 1 ]]; then
  section "ssh-audit"
  if command -v ssh-audit >/dev/null; then
    p=${ports%% *}
    ssh-audit -l warn -p "${p:-22}" 127.0.0.1 || warn "ssh-audit reported warnings/failures (see above)"
  else
    warn "ssh-audit not installed (apt install ssh-audit, or INSTALL_AUDIT_TOOLS=1 in harden.sh)"
  fi
fi
if [[ $RUN_LYNIS == 1 ]]; then
  section "lynis"
  if command -v lynis >/dev/null; then
    lynis_log=$(mktemp /tmp/lynis-audit.XXXXXX.log)
    lynis audit system --quick --no-colors >"$lynis_log" 2>&1 || true
    score=$(grep -o 'Hardening index : [0-9]*' "$lynis_log" | grep -o '[0-9]*$')
    echo "  lynis hardening index: ${score:-?}/100 (full log: $lynis_log, suggestions: /var/log/lynis-report.dat)"
  else
    warn "lynis not installed (apt install lynis, or INSTALL_AUDIT_TOOLS=1 in harden.sh)"
  fi
fi

printf '\n%sSummary:%s %s%d pass%s, %s%d warn%s, %s%d fail%s\n' "$B" "$N" "$G" "$PASS" "$N" "$Y" "$WARN" "$N" "$R" "$FAIL" "$N"
[[ $FAIL -eq 0 ]]
