#!/usr/bin/env bash
# vps-hardening: baseline hardening for a fresh VPS.
# Debian/Ubuntu and the Fedora family (Fedora, RHEL, CentOS, Rocky, Alma).
# The OS is read from /etc/os-release once; later steps use that profile.
#
# Idempotent: a second run with the same settings changes nothing.
# Safe by default: refuses to run without an SSH key, validates sshd config
# before restart, backs up every file it touches and arms an automatic
# rollback timer that you cancel with --confirm after a successful login.
#
# Usage (as root):
#   PUBKEY="ssh-ed25519 AAAA... you@host" ./harden.sh
#   ./harden.sh --config harden.conf --dry-run
#   ./harden.sh --confirm     # cancel the rollback timer
#   ./harden.sh --rollback    # undo every run that was not confirmed
set -euo pipefail

VERSION="0.4.0"
BACKUP_ROOT="${BACKUP_ROOT:-/var/backups/vps-hardening}"
# Holds the backup the armed timer will restore: the state before the earliest
# run that is still waiting for --confirm.
PENDING_FILE="$BACKUP_ROOT/pending"
INSTALL_PATH="/usr/local/sbin/vps-hardening"
ROLLBACK_UNIT="vps-hardening-rollback"
SSHD_DROPIN="/etc/ssh/sshd_config.d/10-hardening.conf"
# packagecloud signing key of the CrowdSec apt repository (checked on install)
CROWDSEC_KEY_FPR="6A89E3C2303A901A889971D3376ED5326E93CD0C"

# Settings that may come from the environment or a config file.
CONFIG_KEYS=(ADMIN_USER PUBKEY PUBKEY_FILE SSH_PORT SSH_ALLOW_FROM ALLOW_PORTS
  WG_PORT SUDO_NOPASSWD BRUTEFORCE SSH_STRICT_CRYPTO INSTALL_AUDIT_TOOLS
  UFW_RESET SAFETY_TIMEOUT SSH_TCP_FORWARDING)

DRY_RUN=0
CHANGED=0
LAST_CHANGED=0
BACKUP_DIR=""

# Filled by apply_os_profile before any step runs.
OS_ID=""
OS_VERSION=""
OS_FAMILY=""
SUDO_GROUP=""
SSH_SERVICE=""

if [[ -t 2 ]]; then C_G=$'\e[1;32m' C_D=$'\e[0;37m' C_Y=$'\e[1;33m' C_R=$'\e[1;31m' C_0=$'\e[0m'
else C_G="" C_D="" C_Y="" C_R="" C_0=""; fi
log()  { printf '%s[harden]%s %s\n' "$C_G" "$C_0" "$*"; }
info() { printf '%s[harden]%s %s\n' "$C_D" "$C_0" "$*"; }
warn() { printf '%s[harden] WARN:%s %s\n' "$C_Y" "$C_0" "$*" >&2; }
die()  { printf '%s[harden] ERROR:%s %s\n' "$C_R" "$C_0" "$*" >&2; exit 1; }

usage() {
  cat <<USAGE
vps-hardening $VERSION

Usage: harden.sh [options]
  -c, --config FILE   read KEY=VALUE settings (environment wins over the file)
  -n, --dry-run       show what would change, touch nothing (no root needed)
      --confirm       cancel the automatic rollback timer
      --rollback      restore the backup of the earliest unconfirmed run (or
                      the latest one) and restart ssh: files, firewall rules,
                      sudo group membership
      --apply-docker-user  re-apply the DOCKER-USER rules (the boot unit runs it)
  -h, --help          this help
  -V, --version       print version

Settings (env or config file), see harden.conf.example:
  ADMIN_USER=deploy  PUBKEY / PUBKEY_FILE (required)  SSH_PORT=2222
  SSH_ALLOW_FROM=""  ALLOW_PORTS="80/tcp 443/tcp"     WG_PORT=""
  SUDO_NOPASSWD=1    BRUTEFORCE=fail2ban|crowdsec|none SSH_STRICT_CRYPTO=1
  INSTALL_AUDIT_TOOLS=0  UFW_RESET=0  SAFETY_TIMEOUT=10 (minutes, 0 = off)
  SSH_TCP_FORWARDING=no|local|yes (local = allow ssh -L tunnels)
  UFW_RESET=1 clears ufw rules, or the firewalld drop zone on Fedora/RHEL.
USAGE
}

dry() { [[ $DRY_RUN -eq 1 ]]; }

# run CMD...: execute, or only print in dry-run mode.
run() {
  if dry; then info "[dry-run] $(printf '%q ' "$@")"; else "$@"; fi
}

# load_config FILE: parse KEY=VALUE lines without executing the file.
# Only known keys are accepted; values already set in the environment win.
load_config() {
  local file=$1 line key val
  [[ -r $file ]] || die "config file not readable: $file"
  while IFS= read -r line || [[ -n $line ]]; do
    line="${line#"${line%%[![:space:]]*}"}"
    [[ -z $line || $line == \#* ]] && continue
    [[ $line =~ ^([A-Z_]+)=(.*)$ ]] || die "bad line in $file: $line"
    key=${BASH_REMATCH[1]} val=${BASH_REMATCH[2]}
    [[ " ${CONFIG_KEYS[*]} " == *" $key "* ]] || die "unknown setting in $file: $key"
    val="${val%\"}"; val="${val#\"}"; val="${val%\'}"; val="${val#\'}"
    [[ -n ${!key+x} ]] && continue
    printf -v "$key" '%s' "$val"
  done <"$file"
}

set_defaults() {
  ADMIN_USER="${ADMIN_USER:-deploy}"
  PUBKEY="${PUBKEY:-}"
  PUBKEY_FILE="${PUBKEY_FILE:-}"
  SSH_PORT="${SSH_PORT:-2222}"
  SSH_ALLOW_FROM="${SSH_ALLOW_FROM:-}"
  ALLOW_PORTS="${ALLOW_PORTS-80/tcp 443/tcp}"
  WG_PORT="${WG_PORT:-}"
  SUDO_NOPASSWD="${SUDO_NOPASSWD:-0}"
  BRUTEFORCE="${BRUTEFORCE:-fail2ban}"
  SSH_STRICT_CRYPTO="${SSH_STRICT_CRYPTO:-1}"
  INSTALL_AUDIT_TOOLS="${INSTALL_AUDIT_TOOLS:-0}"
  UFW_RESET="${UFW_RESET:-0}"
  SAFETY_TIMEOUT="${SAFETY_TIMEOUT:-10}"
  SSH_TCP_FORWARDING="${SSH_TCP_FORWARDING:-no}"
  if [[ -z $PUBKEY && -n $PUBKEY_FILE ]]; then
    [[ -r $PUBKEY_FILE ]] || die "PUBKEY_FILE not readable: $PUBKEY_FILE"
    PUBKEY=$(head -n1 "$PUBKEY_FILE")
  fi
}

is_port() { [[ $1 =~ ^[0-9]+$ ]] && (( $1 >= 1 && $1 <= 65535 )); }
is_cidr() { [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ || $1 =~ ^[0-9a-fA-F:]+(/[0-9]{1,3})?$ ]]; }

validate() {
  [[ $ADMIN_USER =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "invalid ADMIN_USER: $ADMIN_USER"
  [[ $ADMIN_USER != root ]] || die "ADMIN_USER must not be root"
  is_port "$SSH_PORT" || die "invalid SSH_PORT: $SSH_PORT"
  [[ -z $WG_PORT ]] || is_port "$WG_PORT" || die "invalid WG_PORT: $WG_PORT"
  local p c
  for p in $ALLOW_PORTS; do
    [[ $p =~ ^[0-9]+(:[0-9]+)?/(tcp|udp)$ ]] || die "invalid ALLOW_PORTS entry: $p (use 443/tcp)"
  done
  for c in $SSH_ALLOW_FROM; do is_cidr "$c" || die "invalid SSH_ALLOW_FROM entry: $c"; done
  [[ $BRUTEFORCE =~ ^(fail2ban|crowdsec|none)$ ]] || die "BRUTEFORCE must be fail2ban, crowdsec or none"
  [[ $SSH_TCP_FORWARDING =~ ^(no|local|yes)$ ]] || die "SSH_TCP_FORWARDING must be no, local or yes"
  [[ $SAFETY_TIMEOUT =~ ^[0-9]+$ ]] || die "SAFETY_TIMEOUT must be minutes (0 = off)"

  [[ -n $PUBKEY ]] || die "PUBKEY or PUBKEY_FILE is required (refusing to lock you out)"
  [[ $PUBKEY =~ ^(ssh-ed25519|sk-ssh-ed25519@openssh.com|ssh-rsa|ecdsa-sha2-nistp[0-9]+|sk-ecdsa-sha2-nistp256@openssh.com)\ [A-Za-z0-9+/=]+ ]] \
    || die "PUBKEY does not look like an OpenSSH public key"
  if command -v ssh-keygen >/dev/null; then
    local fp bits
    fp=$(ssh-keygen -l -f /dev/stdin <<<"$PUBKEY" 2>/dev/null) || die "ssh-keygen rejected PUBKEY"
    bits=${fp%% *}
    if [[ $PUBKEY == ssh-rsa* && $SSH_STRICT_CRYPTO == 1 && $bits -lt 3072 ]]; then
      die "RSA key is $bits bits; strict crypto requires >= 3072 (use ed25519 or SSH_STRICT_CRYPTO=0)"
    fi
    info "admin key: $fp"
  fi
  if [[ -z $SSH_ALLOW_FROM ]]; then
    warn "SSH_ALLOW_FROM is empty: SSH port $SSH_PORT will be reachable from any address (rate-limited)."
    warn "Once WireGuard is up, set SSH_ALLOW_FROM to the VPN subnet, e.g. 10.8.0.0/24."
  fi
}

# --- file helpers ------------------------------------------------------------

backup() {
  local path=$1
  [[ -n $BACKUP_DIR ]] || return 0
  if [[ -e $path ]]; then
    # cp -a keeps owner and mode, so a restore is byte-for-byte
    if [[ ! -e $BACKUP_DIR$path ]]; then
      mkdir -p "$(dirname "$BACKUP_DIR$path")"
      cp -a "$path" "$BACKUP_DIR$path"
    fi
  else
    grep -qxF "$path" "$BACKUP_DIR/created.list" 2>/dev/null || echo "$path" >>"$BACKUP_DIR/created.list"
  fi
}

# put_file PATH [MODE] < content. Writes only if content differs.
# Sets LAST_CHANGED=1 when the file was (or would be) changed.
put_file() {
  local path=$1 mode=${2:-644} tmp
  tmp=$(mktemp)
  cat >"$tmp"
  LAST_CHANGED=0
  if [[ -f $path ]] && cmp -s "$tmp" "$path"; then
    rm -f "$tmp"; info "unchanged $path"; return 0
  fi
  LAST_CHANGED=1
  if dry; then
    info "[dry-run] would write $path"
    if [[ -f $path ]]; then diff -u "$path" "$tmp" | sed 's/^/    /' || true
    else sed 's/^/    + /' "$tmp"; fi
    rm -f "$tmp"; return 0
  fi
  backup "$path"
  install -D -m "$mode" "$tmp" "$path"
  rm -f "$tmp"
  CHANGED=$((CHANGED + 1))
  log "wrote $path"
}

# --- sshd crypto -------------------------------------------------------------
# Based on the ssh-audit.com Ubuntu 24.04 server guide (GSSAPI entries dropped),
# plus mlkem768x25519 (post-quantum, OpenSSH 9.9+). Unsupported entries are
# filtered out for the local OpenSSH version, so one list works on
# Debian 12/13 and Ubuntu 22.04/24.04.
KEX_PREF="mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512"
CIPHER_PREF="chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-gcm@openssh.com,aes128-ctr"
MAC_PREF="hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com"
KEYALG_PREF="sk-ssh-ed25519-cert-v01@openssh.com,ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256"
CASIG_PREF="sk-ssh-ed25519@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256"

# filter_algos QUERY LIST: keep only entries listed by `ssh -Q QUERY`.
filter_algos() {
  local query=$1 list=$2 supported a out=()
  supported=$(ssh -Q "$query" 2>/dev/null) || return 1
  IFS=, read -ra items <<<"$list"
  for a in "${items[@]}"; do
    grep -qxF -- "$a" <<<"$supported" && out+=("$a")
  done
  ((${#out[@]})) || return 1
  (IFS=,; printf '%s\n' "${out[*]}")
}

openssh_version() { # prints e.g. 9.6
  ssh -V 2>&1 | sed -nE 's/^OpenSSH_([0-9]+\.[0-9]+).*/\1/p'
}

version_ge() { [[ $(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1) == "$2" ]]; }

render_sshd_config() {
  cat <<CONF
# Managed by vps-hardening $VERSION. Edit harden.conf and re-run instead.
# sshd uses the first value it finds, and this file sorts before
# cloud-init's 50-cloud-init.conf, so these settings win.
Port $SSH_PORT
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
AuthenticationMethods publickey
AllowUsers $ADMIN_USER
MaxAuthTries 3
MaxSessions 4
LoginGraceTime 20
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding $SSH_TCP_FORWARDING
PermitTunnel no
PermitUserEnvironment no
ClientAliveInterval 300
ClientAliveCountMax 2
LogLevel VERBOSE
CONF
  [[ $SSH_STRICT_CRYPTO == 1 ]] || return 0
  local kex ciphers macs keyalg casig ver
  if ! kex=$(filter_algos kex "$KEX_PREF") \
    || ! ciphers=$(filter_algos cipher "$CIPHER_PREF") \
    || ! macs=$(filter_algos mac "$MAC_PREF") \
    || ! keyalg=$(filter_algos key-sig "$KEYALG_PREF") \
    || ! casig=$(filter_algos key-sig "$CASIG_PREF"); then
    warn "cannot query supported algorithms (ssh -Q); skipping strict crypto"
    return 0
  fi
  cat <<CONF

# Crypto: ssh-audit.com hardening guide, filtered for OpenSSH $(openssh_version)
HostKey /etc/ssh/ssh_host_ed25519_key
CONF
  if rsa_hostkey_ok; then echo "HostKey /etc/ssh/ssh_host_rsa_key"; fi
  cat <<CONF
KexAlgorithms $kex
Ciphers $ciphers
MACs $macs
HostKeyAlgorithms $keyalg
PubkeyAcceptedAlgorithms $keyalg
CASignatureAlgorithms $casig
CONF
  ver=$(openssh_version)
  if [[ -n $ver ]] && version_ge "$ver" 9.1; then echo "RequiredRSASize 3072"; fi
}

rsa_hostkey_ok() {
  local f=/etc/ssh/ssh_host_rsa_key.pub bits
  [[ -r $f ]] || return 1
  bits=$(ssh-keygen -l -f "$f" 2>/dev/null | awk '{print $1}')
  [[ -n $bits && $bits -ge 3072 ]]
}

# apply_os_profile ID [VERSION_ID]
# One place that decides how this OS differs. Call it before the steps.
apply_os_profile() {
  local id=${1:?}
  OS_ID=$id
  OS_VERSION=${2:-}
  case "$OS_ID" in
    ubuntu|debian)
      OS_FAMILY=debian
      SUDO_GROUP=sudo
      SSH_SERVICE=ssh
      ;;
    fedora|rhel|centos|rocky|almalinux)
      OS_FAMILY=fedora
      SUDO_GROUP=wheel
      SSH_SERVICE=sshd
      ;;
    *)
      die "Unsupported OS: $OS_ID"
      ;;
  esac
}

detect_os() {
  local id version
  [[ -r /etc/os-release ]] || die "cannot read /etc/os-release"
  # shellcheck disable=SC1091
  id=$(. /etc/os-release && printf '%s\n' "$ID")
  version=$(. /etc/os-release && printf '%s\n' "${VERSION_ID:-}")
  [[ -n $id ]] || die "cannot read /etc/os-release"
  apply_os_profile "$id" "$version"
  info "OS: $OS_ID $OS_VERSION ($OS_FAMILY), admin group $SUDO_GROUP, ssh service $SSH_SERVICE"
}

pkg_installed() {
  case $OS_FAMILY in
    debian) dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed" ;;
    fedora) rpm -q "$1" >/dev/null 2>&1 ;;
    *) die "Unsupported OS: ${OS_ID:-unknown}" ;;
  esac
}

pkg_install() {
  (( $# )) || return 0
  case $OS_FAMILY in
    debian)
      export DEBIAN_FRONTEND=noninteractive
      run apt-get update -qq
      run apt-get install -y -qq "$@"
      ;;
    fedora)
      run dnf install -y "$@"
      ;;
    *) die "Unsupported OS: ${OS_ID:-unknown}" ;;
  esac
}

# firewall-cmd exits 11 and prints ALREADY_ENABLED when the rule is present.
fw_cmd() {
  if dry; then info "[dry-run] $(printf '%q ' firewall-cmd "$@")"; return 0; fi
  local out rc=0
  out=$(firewall-cmd "$@" 2>&1) || rc=$?
  if [[ $rc -eq 0 || $rc -eq 11 ]]; then return 0; fi
  if grep -q 'ALREADY_ENABLED\|ZONE_ALREADY_SET' <<<"$out"; then return 0; fi
  printf '%s\n' "$out" >&2
  return "$rc"
}

# sudoers_rule USER 0|1
# ALL=(ALL:ALL) is the form both the original sudo and sudo-rs accept.
# sudo-rs (Ubuntu 25.10+, the default on 26.04) parses a subset of sudoers.
sudoers_rule() {
  local user=$1 nopasswd=$2
  if [[ $nopasswd == 1 ]]; then
    printf '%s ALL=(ALL:ALL) NOPASSWD:ALL\n' "$user"
  else
    printf '%s ALL=(ALL:ALL) ALL\n' "$user"
  fi
}

# visudo that parses one drop-in. On Ubuntu 25.10+ /usr/bin/visudo is sudo-rs:
# `visudo -c` checks only /etc/sudoers and ignores /etc/sudoers.d, and -q is a
# no-op. The original binary is visudo.ws and still checks the file given
# with -f. On 22.04/24.04 there is no visudo.ws; `visudo -c` without -f also
# checks every other drop-in and exits 1 when one of them is not mode 0440
# owned by root:root (common on cloud and CI images). -f limits the check
# to the file this script just wrote.
visudo_for_dropin() {
  local bin
  # visudo.ws is the original sudo once Ubuntu points `visudo` at sudo-rs.
  if bin=$(command -v visudo.ws 2>/dev/null); then
    printf '%s\n' "$bin"
  elif bin=$(command -v visudo 2>/dev/null); then
    printf '%s\n' "$bin"
  else
    return 1
  fi
}

# check_sudoers PATH: root:root and mode 0440, then syntax-check that file.
check_sudoers() {
  local file=$1 bin out
  chown root:root "$file"
  chmod 0440 "$file"
  bin=$(visudo_for_dropin) || die "visudo not found; cannot check $file"
  if ! out=$("$bin" -cf "$file" 2>&1); then
    [[ -n $out ]] && printf '%s\n' "$out" >&2
    die "sudoers check failed for $file"
  fi
}

# --- steps -------------------------------------------------------------------

step_packages() {
  log "1/7 packages ($OS_FAMILY)"
  local pkgs=() missing=() p installed=0
  case $OS_FAMILY in
    debian) pkgs=(ufw unattended-upgrades sudo curl openssh-server) ;;
    fedora) pkgs=(firewalld dnf-automatic sudo curl openssh-server) ;;
  esac
  [[ $BRUTEFORCE == fail2ban ]] && pkgs+=(fail2ban python3-systemd)
  [[ $INSTALL_AUDIT_TOOLS == 1 ]] && pkgs+=(lynis ssh-audit)
  # fail2ban on RHEL clones lives in EPEL, not in the base repos.
  if [[ $OS_FAMILY == fedora && $OS_ID != fedora && $BRUTEFORCE == fail2ban ]]; then
    if ! pkg_installed epel-release; then
      pkg_install epel-release
      installed=1
    fi
  fi
  for p in "${pkgs[@]}"; do
    pkg_installed "$p" || missing+=("$p")
  done
  if ((${#missing[@]})); then
    pkg_install "${missing[@]}"
    installed=1
  fi
  if ((installed == 0)); then info "all packages present"; return 0; fi
  dry || CHANGED=$((CHANGED + 1))
}

step_user() {
  log "2/7 admin user '$ADMIN_USER' with key-only access"
  if ! id "$ADMIN_USER" &>/dev/null; then
    case $OS_FAMILY in
      debian) run adduser --disabled-password --gecos "" "$ADMIN_USER" ;;
      fedora) run useradd --create-home --user-group --shell /bin/bash --comment "" "$ADMIN_USER"
              dry || passwd -l "$ADMIN_USER" >/dev/null ;;
    esac
    dry || CHANGED=$((CHANGED + 1))
  fi
  if ! id -nG "$ADMIN_USER" 2>/dev/null | tr ' ' '\n' | grep -qx "$SUDO_GROUP"; then
    run usermod -aG "$SUDO_GROUP" "$ADMIN_USER"
    if ! dry; then
      # remembered, so that --rollback takes the user out of the group again
      echo "$ADMIN_USER $SUDO_GROUP" >>"$BACKUP_DIR/groups.added"
      CHANGED=$((CHANGED + 1)); log "added $ADMIN_USER to $SUDO_GROUP"
    fi
  fi
  local home ak sudoers rule
  home=$(getent passwd "$ADMIN_USER" | cut -d: -f6 || true); home=${home:-/home/$ADMIN_USER}
  ak="$home/.ssh/authorized_keys"
  run install -d -m 700 -o "$ADMIN_USER" -g "$ADMIN_USER" "$home/.ssh"
  if ! grep -qxF "$PUBKEY" "$ak" 2>/dev/null; then
    if dry; then info "[dry-run] would add key to $ak"
    else
      backup "$ak"
      printf '%s\n' "$PUBKEY" >>"$ak"
      CHANGED=$((CHANGED + 1)); log "added key to $ak"
    fi
  fi
  run chown "$ADMIN_USER:$ADMIN_USER" "$ak"
  run chmod 600 "$ak"

  sudoers="/etc/sudoers.d/90-$ADMIN_USER"
  if [[ $SUDO_NOPASSWD == 1 ]]; then
    rule=$(sudoers_rule "$ADMIN_USER" 1)
  else
    rule=$(sudoers_rule "$ADMIN_USER" 0)
    warn "SUDO_NOPASSWD=0: set a password for $ADMIN_USER (passwd $ADMIN_USER), SSH stays key-only"
  fi
  put_file "$sudoers" 440 <<<"$rule"
  dry || check_sudoers "$sudoers"
}

SSH_CHANGED=0
step_sshd() {
  log "3/7 sshd: port $SSH_PORT, key-only, no root, strict crypto=$SSH_STRICT_CRYPTO"
  if [[ $SSH_STRICT_CRYPTO == 1 && ! -e /etc/ssh/ssh_host_ed25519_key ]]; then
    run ssh-keygen -q -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key
  fi
  put_file "$SSHD_DROPIN" 644 < <(render_sshd_config)
  SSH_CHANGED=$((SSH_CHANGED | LAST_CHANGED))

  if [[ $SSH_STRICT_CRYPTO == 1 && -r /etc/ssh/moduli ]]; then
    # drop Diffie-Hellman moduli smaller than 3072 bits (ssh-audit guide)
    put_file /etc/ssh/moduli 644 < <(awk '$5 >= 3071' /etc/ssh/moduli)
    SSH_CHANGED=$((SSH_CHANGED | LAST_CHANGED))
  fi

  dry && return 0
  install -d -m 755 /run/sshd   # missing when only ssh.socket was used
  if ! sshd -t; then
    fail_sshd "sshd config invalid"
  fi
  # Make sure the effective config is what we intended (other drop-ins
  # or Match blocks could override it).
  local eff
  eff=$(sshd -T -C user="$ADMIN_USER",host=localhost,addr=127.0.0.1 2>/dev/null || sshd -T)
  grep -qx "passwordauthentication no" <<<"$eff" || fail_sshd "effective PasswordAuthentication is not 'no', check /etc/ssh/sshd_config.d/"
  grep -qx "permitrootlogin no" <<<"$eff" || fail_sshd "effective PermitRootLogin is not 'no'"
  grep -qx "port $SSH_PORT" <<<"$eff" || fail_sshd "effective Port is not $SSH_PORT"
}

fail_sshd() {
  warn "$1, restoring previous config"
  restore_backup "$BACKUP_DIR"
  die "$1, nothing restarted"
}

UFW_CHANGED=0
step_firewall() {
  log "4/7 firewall ($OS_FAMILY): deny incoming, SSH $SSH_PORT${SSH_ALLOW_FROM:+ from $SSH_ALLOW_FROM}, ${ALLOW_PORTS:-no public ports}${WG_PORT:+, wg $WG_PORT/udp}"
  case $OS_FAMILY in
    debian) step_firewall_debian ;;
    fedora) step_firewall_fedora ;;
  esac
  step_docker
}

# snapshot_ufw: copy the files ufw keeps its rules, defaults and on/off state
# in. Not backup(): a file that does not exist (ufw just installed) must not
# land in created.list, or a rollback would delete the package defaults.
snapshot_ufw() {
  local f
  [[ -n $BACKUP_DIR ]] || return 0
  for f in /etc/ufw/*.rules /etc/ufw/ufw.conf /etc/default/ufw; do
    [[ -f $f ]] || continue
    mkdir -p "$BACKUP_DIR$(dirname "$f")"
    cp -a "$f" "$BACKUP_DIR$f"
  done
}

step_firewall_debian() {
  local before
  before=$(ufw status verbose 2>/dev/null || true)
  if [[ -n $BACKUP_DIR ]]; then
    grep -q "^Status: active" <<<"$before" && echo active >"$BACKUP_DIR/ufw.state" || echo inactive >"$BACKUP_DIR/ufw.state"
    snapshot_ufw
  fi
  if [[ $UFW_RESET == 1 ]]; then run ufw --force reset; fi
  run ufw default deny incoming
  run ufw default allow outgoing
  run ufw logging low
  local c p
  if [[ -n $SSH_ALLOW_FROM ]]; then
    for c in $SSH_ALLOW_FROM; do run ufw limit proto tcp from "$c" to any port "$SSH_PORT" comment ssh; done
  else
    run ufw limit "$SSH_PORT/tcp" comment ssh
  fi
  for p in $ALLOW_PORTS; do run ufw allow "$p"; done
  if [[ -n $WG_PORT ]]; then run ufw allow "$WG_PORT/udp" comment wireguard; fi
  run ufw --force enable
  if ! dry && [[ $before != "$(ufw status verbose)" ]]; then
    UFW_CHANGED=1; CHANGED=$((CHANGED + 1))
  fi
}

# uplink_iface: the first physical interface of a default route (IPv4, then
# IPv6). Only real NICs have a device link in sysfs; tunnels, bridges and
# container links do not, and they are not the way in from the internet.
uplink_iface() {
  local routes dev
  routes=$({ ip -o route show default; ip -6 -o route show default; } 2>/dev/null || true)
  while read -r dev; do
    if [[ -e /sys/class/net/$dev/device ]]; then
      printf '%s\n' "$dev"
      return 0
    fi
  done < <(awk '{ for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1) }' <<<"$routes")
  return 0
}

# uplink_zone: prints "IFACE ZONE". ZONE is empty when the interface is not
# bound to a zone, so it falls back to the default zone.
uplink_zone() {
  local iface
  iface=$(uplink_iface)
  if [[ -n $iface ]]; then
    printf '%s %s\n' "$iface" "$(firewall-cmd --get-zone-of-interface="$iface" 2>/dev/null || true)"
  fi
  return 0
}

# uplink_nm_connection: the NetworkManager profile of the uplink, if there is one.
uplink_nm_connection() {
  local iface con
  if command -v nmcli >/dev/null; then
    iface=$(uplink_iface)
    if [[ -n $iface ]]; then
      con=$(nmcli -g GENERAL.CONNECTION device show "$iface" 2>/dev/null || true)
      if [[ -n $con && $con != "--" ]]; then printf '%s\n' "$con"; fi
    fi
  fi
  return 0
}

# fw_save_uplink DIR: remember the uplink zone and its NetworkManager zone
# before anything is changed.
fw_save_uplink() {
  local dir=$1 con cz
  uplink_zone >"$dir/fw.iface"
  con=$(uplink_nm_connection)
  if [[ -n $con ]]; then
    cz=$(nmcli -g connection.zone connection show "$con" 2>/dev/null || true)
    printf '%s\t%s\n' "$con" "$cz" >"$dir/fw.nm"
  fi
}

# fw_move_uplink: traffic is only checked against the zone of its interface.
# Changing the default zone is not enough when NetworkManager has bound the
# uplink to another zone (public, FedoraServer), so bind it to drop explicitly.
fw_move_uplink() {
  local iface zone con cz
  iface=$(uplink_iface)
  if [[ -z $iface ]]; then
    warn "no default route found: the drop zone is not bound to any interface"
    return 0
  fi
  zone=$(firewall-cmd --get-zone-of-interface="$iface" 2>/dev/null || true)
  if dry; then
    info "[dry-run] would move $iface from ${zone:-default zone} to drop"
    return 0
  fi
  if [[ $zone != drop ]]; then
    if [[ -n $zone ]]; then
      fw_cmd --permanent --zone=drop --change-interface="$iface"
    else
      fw_cmd --permanent --zone=drop --add-interface="$iface"
    fi
  fi
  con=$(uplink_nm_connection)
  if [[ -n $con ]]; then
    cz=$(nmcli -g connection.zone connection show "$con" 2>/dev/null || true)
    if [[ $cz != drop ]]; then
      nmcli connection modify "$con" connection.zone drop
    fi
  fi
}

# fw_check_uplink: true when the running firewall sees the uplink in drop.
fw_check_uplink() {
  local iface zone
  iface=$(uplink_iface)
  [[ -n $iface ]] || return 0
  zone=$(firewall-cmd --get-zone-of-interface="$iface" 2>/dev/null || true)
  zone=${zone:-$(firewall-cmd --get-default-zone 2>/dev/null || true)}
  [[ $zone == drop ]]
}

# firewalld has no "limit" like ufw. A rich rule with limit value=6/m is the
# same idea: the drop zone rejects everything that was not explicitly allowed.
step_firewall_fedora() {
  local before="" c p family rule
  if ! dry && systemctl is-active --quiet firewalld; then
    before=$(firewall-cmd --permanent --zone=drop --list-all 2>/dev/null || true)
    before+=$'\n'"zone=$(firewall-cmd --get-default-zone 2>/dev/null || true)"
    before+=$'\n'"uplink=$(uplink_zone)"
  fi
  if [[ -n $BACKUP_DIR ]]; then
    fw_save_uplink "$BACKUP_DIR"
    if systemctl is-active --quiet firewalld 2>/dev/null; then
      echo active >"$BACKUP_DIR/fw.state"
      firewall-cmd --get-default-zone >"$BACKUP_DIR/fw.zone" 2>/dev/null || true
      # the drop zone is the only one this script edits
      firewall-cmd --permanent --zone=drop --list-ports 2>/dev/null | tr ' ' '\n' >"$BACKUP_DIR/fw.drop.ports"
      firewall-cmd --permanent --zone=drop --list-rich-rules 2>/dev/null >"$BACKUP_DIR/fw.drop.rich"
    else
      echo inactive >"$BACKUP_DIR/fw.state"
    fi
  fi
  run systemctl enable --now firewalld
  if [[ $UFW_RESET == 1 ]]; then reset_firewalld_drop; fi
  fw_cmd --permanent --set-default-zone=drop
  fw_move_uplink
  if [[ -n $SSH_ALLOW_FROM ]]; then
    for c in $SSH_ALLOW_FROM; do
      family=ipv4
      if [[ $c == *:* ]]; then family=ipv6; fi
      rule="rule family=\"${family}\" source address=\"${c}\" port port=\"${SSH_PORT}\" protocol=\"tcp\" accept limit value=\"6/m\""
      fw_cmd --permanent --zone=drop --add-rich-rule="$rule"
    done
  else
    rule="rule port port=\"${SSH_PORT}\" protocol=\"tcp\" accept limit value=\"6/m\""
    fw_cmd --permanent --zone=drop --add-rich-rule="$rule"
  fi
  for p in $ALLOW_PORTS; do fw_cmd --permanent --zone=drop --add-port="$p"; done
  if [[ -n $WG_PORT ]]; then fw_cmd --permanent --zone=drop --add-port="${WG_PORT}/udp"; fi
  if dry; then return 0; fi
  firewall-cmd --reload >/dev/null
  if ! fw_check_uplink; then
    warn "uplink interface is not in zone drop after reload, restoring previous config"
    restore_backup "$BACKUP_DIR"
    die "firewalld: uplink interface is not in zone drop"
  fi
  local after
  after=$(firewall-cmd --permanent --zone=drop --list-all 2>/dev/null || true)
  after+=$'\n'"zone=$(firewall-cmd --get-default-zone 2>/dev/null || true)"
  after+=$'\n'"uplink=$(uplink_zone)"
  if [[ $before != "$after" ]]; then
    UFW_CHANGED=1; CHANGED=$((CHANGED + 1))
  fi
}

reset_firewalld_drop() {
  if dry; then info "[dry-run] would clear firewalld drop zone ports and rich rules"; return 0; fi
  local p r
  while read -r p; do
    [[ -n $p ]] || continue
    firewall-cmd --permanent --zone=drop --remove-port="$p" >/dev/null || true
  done < <(firewall-cmd --permanent --zone=drop --list-ports 2>/dev/null | tr ' ' '\n')
  while read -r r; do
    [[ -n $r ]] || continue
    firewall-cmd --permanent --zone=drop --remove-rich-rule="$r" >/dev/null || true
  done < <(firewall-cmd --permanent --zone=drop --list-rich-rules 2>/dev/null)
}

step_bruteforce() {
  log "5/7 brute-force protection: $BRUTEFORCE"
  case $BRUTEFORCE in
    fail2ban)
      # Fedora: ban through firewalld (drop zone), not a raw iptables default
      local banaction=""
      if [[ $OS_FAMILY == fedora ]]; then banaction="banaction = firewallcmd-rich-rules"; fi
      put_file /etc/fail2ban/jail.d/sshd.local 644 <<CONF
[sshd]
enabled  = true
port     = $SSH_PORT
backend  = systemd
maxretry = 4
findtime = 10m
bantime  = 1h
bantime.increment = true
bantime.maxtime   = 1w
${banaction}
CONF
      run systemctl enable --now fail2ban
      if [[ $LAST_CHANGED == 1 ]]; then run systemctl restart fail2ban; fi
      ;;
    crowdsec)
      [[ $OS_FAMILY == debian ]] || die "CrowdSec install is implemented for Debian/Ubuntu only; use BRUTEFORCE=fail2ban"
      install_crowdsec
      ;;
    none) warn "no brute-force protection beyond the firewall rate limit" ;;
  esac
}

install_crowdsec() {
  # Official packagecloud repository, as in docs.crowdsec.net (no curl | sh).
  local key=/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg
  local list=/etc/apt/sources.list.d/crowdsec_crowdsec.list
  if [[ ! -s $key ]]; then
    run install -d -m 755 /etc/apt/keyrings
    if dry; then info "[dry-run] would fetch CrowdSec repo key"
    else
      # the key must match the pinned fingerprint before it is trusted by apt
      local tmpkey fpr_list got
      tmpkey=$(mktemp)
      curl -fsSL https://packagecloud.io/crowdsec/crowdsec/gpgkey -o "$tmpkey" || die "cannot download CrowdSec repo key"
      fpr_list=$(gpg --batch --with-colons --show-keys "$tmpkey" 2>/dev/null)
      got=$(awk -F: '$1 == "fpr" { print $10; exit }' <<<"$fpr_list")
      [[ $got == "$CROWDSEC_KEY_FPR" ]] || { rm -f "$tmpkey"; die "CrowdSec repo key fingerprint is '$got', expected $CROWDSEC_KEY_FPR"; }
      gpg --batch --dearmor -o "$key" "$tmpkey"
      rm -f "$tmpkey"
    fi
  fi
  put_file "$list" 644 <<<"deb [signed-by=$key] https://packagecloud.io/crowdsec/crowdsec/any any main"
  local bouncer=crowdsec-firewall-bouncer-iptables
  iptables -V 2>/dev/null | grep -q nf_tables && bouncer=crowdsec-firewall-bouncer-nftables
  if ! dpkg-query -W -f='${Status}' crowdsec 2>/dev/null | grep -q "install ok installed"; then
    run apt-get update -qq
    run env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq crowdsec "$bouncer"
    dry || CHANGED=$((CHANGED + 1))
  fi
  # CrowdSec reads sshd logs, so a custom SSH port needs no extra config.
  run systemctl enable --now crowdsec
}

# --- Docker: published ports bypass INPUT, so they are filtered in DOCKER-USER

DOCKER_USER_CONF="${DOCKER_USER_CONF:-/etc/vps-hardening/docker-user.conf}"
DOCKER_UNIT=vps-hardening-docker.service
DOCKER_TAG=vps-hardening-docker

# docker_user_clear BIN: delete our rules from the DOCKER-USER chain.
docker_user_clear() {
  local bin=$1 line rule
  local -a lines=() spec=()
  "$bin" -S DOCKER-USER >/dev/null 2>&1 || return 0
  while read -r line; do lines+=("$line"); done < <("$bin" -S DOCKER-USER 2>/dev/null | grep -- "$DOCKER_TAG" || true)
  for rule in "${lines[@]}"; do
    read -ra spec <<<"$rule"
    "$bin" -D DOCKER-USER "${spec[@]:2}" || true
  done
  return 0
}

# docker_user_apply BIN IFACE PORT...: accept replies, accept the allowed
# published TCP ports from IFACE, drop every other new connection from IFACE.
docker_user_apply() {
  local bin=$1 up=$2 p i
  shift 2
  local -a specs=() spec=()
  specs+=("-i $up -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment $DOCKER_TAG -j RETURN")
  for p in "$@"; do
    specs+=("-i $up -p tcp -m conntrack --ctorigdstport $p -m comment --comment $DOCKER_TAG -j RETURN")
  done
  specs+=("-i $up -m comment --comment $DOCKER_TAG -j DROP")
  docker_user_clear "$bin"
  # -I inserts at the top, so insert the last rule first to keep the order
  for ((i = ${#specs[@]} - 1; i >= 0; i--)); do
    read -ra spec <<<"${specs[i]}"
    "$bin" -I DOCKER-USER 1 "${spec[@]}" || return 1
  done
}

# apply_docker_user: the rules for IPv4 and IPv6. Used by the install step and
# by the boot unit (vps-hardening --apply-docker-user).
apply_docker_user() {
  local up bin tcp=""
  if [[ ! -r $DOCKER_USER_CONF ]]; then
    warn "missing $DOCKER_USER_CONF"
    return 1
  fi
  tcp=$(sed -n 's/^ALLOW_TCP="\(.*\)"$/\1/p' "$DOCKER_USER_CONF")
  up=$(uplink_iface)
  if [[ -z $up ]]; then
    warn "no physical default-route interface found: cannot filter Docker ports"
    return 1
  fi
  for bin in iptables ip6tables; do
    command -v "$bin" >/dev/null || continue
    if ! "$bin" -S DOCKER-USER >/dev/null 2>&1; then
      if [[ $bin == iptables ]]; then warn "DOCKER-USER chain not found (is docker running?)"; return 1; fi
      continue
    fi
    # shellcheck disable=SC2086
    docker_user_apply "$bin" "$up" $tcp || { warn "$bin: DOCKER-USER rules not applied"; return 1; }
  done
  info "DOCKER-USER: published ports closed except ${tcp:-none} (tcp, from $up)"
}

# docker_user_remove: stop the boot unit and delete our rules (rollback).
docker_user_remove() {
  if command -v systemctl >/dev/null; then
    systemctl disable --now "$DOCKER_UNIT" >/dev/null 2>&1 || true
  fi
  local bin
  for bin in iptables ip6tables; do
    if command -v "$bin" >/dev/null; then docker_user_clear "$bin"; fi
  done
  return 0
}

# step_docker: only when Docker is installed.
step_docker() {
  command -v docker >/dev/null || return 0
  log "docker: published container ports are closed except ALLOW_PORTS"
  local tcp="" p
  for p in $ALLOW_PORTS; do
    if [[ $p =~ ^([0-9]+)/tcp$ ]]; then
      tcp+="${BASH_REMATCH[1]} "
    else
      warn "Docker: $p is not opened for published ports (only single tcp ports are supported)"
    fi
  done
  put_file "$DOCKER_USER_CONF" 600 <<<"ALLOW_TCP=\"${tcp% }\""
  put_file "/etc/systemd/system/$DOCKER_UNIT" 644 <<UNIT
[Unit]
Description=vps-hardening: DOCKER-USER firewall rules
After=docker.service
PartOf=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$INSTALL_PATH --apply-docker-user

[Install]
WantedBy=multi-user.target
UNIT
  run install -m 755 "$(readlink -f "${BASH_SOURCE[0]}")" "$INSTALL_PATH"
  run systemctl daemon-reload
  run systemctl enable "$DOCKER_UNIT"
  if dry; then return 0; fi
  if ! systemctl is-active --quiet docker; then
    warn "docker is not running: rules apply when it starts, or run: $INSTALL_PATH --apply-docker-user"
    return 0
  fi
  if ! apply_docker_user; then
    restore_backup "$BACKUP_DIR"
    die "DOCKER-USER rules failed, previous state restored"
  fi
}

step_updates() {
  log "6/7 unattended security upgrades"
  case $OS_FAMILY in
    debian)
      put_file /etc/apt/apt.conf.d/20auto-upgrades 644 <<'CONF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
CONF
      run systemctl enable --now unattended-upgrades
      ;;
    fedora)
      put_file /etc/dnf/automatic.conf 644 <<'CONF'
[commands]
upgrade_type = security
download_updates = yes
apply_updates = yes
random_sleep = 360

[emitters]
emit_via = stdio
CONF
      run systemctl enable --now dnf-automatic.timer
      ;;
  esac
}

step_sysctl() {
  log "7/7 kernel network hardening (sysctl)"
  # No ip_forward changes here: Docker and WireGuard manage it themselves.
  put_file /etc/sysctl.d/90-hardening.conf 644 <<'CONF'
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.tcp_syncookies = 1
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
kernel.sysrq = 0
kernel.unprivileged_bpf_disabled = 1
fs.suid_dumpable = 0
net.ipv4.tcp_rfc1337 = 1
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
CONF
  if [[ $LAST_CHANGED == 1 ]]; then run sysctl --system -q; fi
}

restart_ssh() {
  # Ubuntu 22.10+ uses socket activation (ssh.socket), which ignores Port
  # from sshd_config unless regenerated. Switch to the classic service.
  if systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
    [[ -n $BACKUP_DIR ]] && echo enabled >"$BACKUP_DIR/ssh.socket.state"
    systemctl disable --now ssh.socket >/dev/null 2>&1 || true
    systemctl enable ssh.service >/dev/null 2>&1 || true
  fi
  systemctl restart "$SSH_SERVICE" 2>/dev/null || systemctl restart ssh 2>/dev/null || systemctl restart sshd
  for _ in 1 2 3 4 5; do
    ss -ltnH "sport = :$SSH_PORT" | grep -q . && return 0
    sleep 1
  done
  warn "sshd is not listening on $SSH_PORT, rolling back"
  restore_backup "$BACKUP_DIR"
  die "rollback done, check: journalctl -u $SSH_SERVICE"
}

# --- safety timer & rollback ----------------------------------------------------

# pending_backup: prints the backup the armed timer will restore, nothing if
# there is none (file missing or its directory was deleted).
pending_backup() {
  local d=""
  [[ -r $PENDING_FILE ]] && d=$(<"$PENDING_FILE")
  [[ -n $d && -d $d ]] && printf '%s\n' "$d"
  return 0
}

clear_pending() { rm -f -- "$PENDING_FILE"; }

# rollback_target [DIR]: the backup --rollback uses without an argument:
# the one given, else the pending one, else the latest.
rollback_target() {
  local d=${1:-$(pending_backup)}
  printf '%s\n' "${d:-$(latest_backup)}"
}

arm_safety_timer() {
  [[ $SAFETY_TIMEOUT -gt 0 ]] || { warn "SAFETY_TIMEOUT=0: no automatic rollback"; return 0; }
  command -v systemd-run >/dev/null || { warn "systemd-run not found, no automatic rollback"; return 0; }
  # An earlier run may still be waiting for --confirm. Keep rolling back to
  # its backup (the state before the first unconfirmed run), with a fresh
  # timeout; a re-run must not make that run permanent.
  local target=$BACKUP_DIR pending
  pending=$(pending_backup)
  [[ -n $pending ]] && target=$pending
  # BASH_SOURCE, not $0: also right when the script was sourced (tests)
  install -m 755 "$(readlink -f "${BASH_SOURCE[0]}")" "$INSTALL_PATH"
  systemctl stop "$ROLLBACK_UNIT.timer" >/dev/null 2>&1 || true
  systemctl reset-failed "$ROLLBACK_UNIT.service" >/dev/null 2>&1 || true
  systemd-run --quiet --unit="$ROLLBACK_UNIT" --on-active="${SAFETY_TIMEOUT}m" \
    "$INSTALL_PATH" --rollback "$target"
  printf '%s\n' "$target" >"$PENDING_FILE"
  if [[ $target == "$BACKUP_DIR" ]]; then
    info "rollback timer armed ($SAFETY_TIMEOUT min)"
  else
    info "rollback timer re-armed ($SAFETY_TIMEOUT min): an earlier run is still unconfirmed"
  fi
}

confirm() {
  [[ $EUID -eq 0 ]] || die "run as root"
  clear_pending
  if systemctl stop "$ROLLBACK_UNIT.timer" 2>/dev/null; then
    log "rollback timer cancelled, changes are permanent"
  else
    info "no active rollback timer"
  fi
}

latest_backup() {
  find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort | tail -n1
}

# restore_groups DIR: take users out of the groups this script put them in.
# The account itself stays.
restore_groups() {
  local dir=$1 user group
  [[ -s $dir/groups.added ]] || return 0
  while read -r user group; do
    [[ -n $user ]] || continue
    if gpasswd -d "$user" "$group" >/dev/null 2>&1; then
      info "removed $user from $group"
    elif id -nG "$user" 2>/dev/null | tr ' ' '\n' | grep -qx "$group"; then
      warn "could not remove $user from $group"
    else
      info "$user is not in $group"
    fi
  done <"$dir/groups.added"
}

# restore_ufw DIR: the rule files are back on disk; make the running firewall
# follow them. Backups from before 0.3.1 only recorded active/inactive, and a
# rollback from before the firewall step (bad sshd config) has nothing: ufw
# was not touched yet and must be left alone.
restore_ufw() {
  local dir=$1 conf=$1/etc/ufw/ufw.conf enabled=0
  command -v ufw >/dev/null || return 0
  if [[ -f $conf ]]; then
    grep -qx 'ENABLED=yes' "$conf" && enabled=1
  elif [[ -r $dir/ufw.state ]]; then
    [[ $(<"$dir/ufw.state") == active ]] && enabled=1
  else
    return 0
  fi
  if [[ $enabled == 1 ]]; then
    if ufw status 2>/dev/null | grep -q "Status: active"; then
      ufw reload >/dev/null 2>&1 || warn "ufw reload failed, run: ufw reload"
    else
      ufw --force enable >/dev/null 2>&1 || warn "ufw enable failed, run: ufw enable"
    fi
    info "ufw: rules and defaults restored"
  else
    ufw --force disable >/dev/null 2>&1 || true; info "ufw disabled (was inactive before)"
  fi
}

# restore_uplink DIR: put the uplink interface and its NetworkManager profile
# back into the zones they had before the run. Needs firewalld still running.
restore_uplink() {
  local dir=$1 iface zone con cz
  [[ -e $dir/fw.iface || -e $dir/fw.nm ]] || return 0
  command -v firewall-cmd >/dev/null || return 0
  if [[ -s $dir/fw.iface ]]; then
    read -r iface zone <"$dir/fw.iface" || true
    if [[ -n ${zone:-} ]]; then
      firewall-cmd --permanent --zone="$zone" --change-interface="$iface" >/dev/null 2>&1 \
        || warn "could not move $iface back to zone $zone"
    else
      firewall-cmd --permanent --zone=drop --remove-interface="$iface" >/dev/null 2>&1 || true
    fi
  fi
  if [[ -s $dir/fw.nm ]] && command -v nmcli >/dev/null; then
    IFS=$'\t' read -r con cz <"$dir/fw.nm" || true
    nmcli connection modify "$con" connection.zone "${cz:-}" 2>/dev/null \
      || warn "could not restore connection.zone of $con"
  fi
  firewall-cmd --reload >/dev/null 2>&1 || true
  info "uplink interface zone restored"
}

# restore_firewalld DIR: put the drop zone back as it was: drop what was
# added since the snapshot, re-add what UFW_RESET=1 removed.
restore_firewalld() {
  local dir=$1
  [[ -s $dir/fw.drop.ports || -s $dir/fw.drop.rich ]] || return 0
  command -v firewall-cmd >/dev/null || return 0
  fw_drop_restore ports "$dir/fw.drop.ports"
  fw_drop_restore rich-rules "$dir/fw.drop.rich"
  firewall-cmd --reload >/dev/null 2>&1 || warn "firewalld reload failed, run: firewall-cmd --reload"
  info "firewalld: drop zone restored"
}

# fw_drop_restore ports|RICH-RULES FILE: make the permanent drop zone list
# match FILE, one entry per line.
fw_drop_restore() {
  local what=$1 file=$2 e current opt=rich-rule
  [[ $what == ports ]] && opt=port
  [[ -f $file ]] || return 0
  while IFS= read -r e; do
    [[ -n $e ]] || continue
    fw_cmd --permanent --zone=drop "--add-$opt=$e"
  done <"$file"
  current=$(firewall-cmd --permanent --zone=drop "--list-$what" 2>/dev/null)
  [[ $what == ports ]] && current=${current// /$'\n'}
  while IFS= read -r e; do
    [[ -n $e ]] || continue
    grep -qxF -- "$e" "$file" || firewall-cmd --permanent --zone=drop "--remove-$opt=$e" >/dev/null 2>&1 || true
  done <<<"$current"
}

restore_backup() {
  local dir=${1:-} f rel zone
  [[ -n $dir && -d $dir ]] || die "no backup directory to restore"
  log "restoring from $dir"
  docker_user_remove
  restore_groups "$dir"
  if [[ -f $dir/created.list ]]; then
    while IFS= read -r f; do [[ -n $f ]] && rm -f -- "$f" && info "removed $f"; done <"$dir/created.list"
  fi
  while IFS= read -r -d '' f; do
    rel=${f#"$dir"}
    # files directly in the backup root are notes for the rollback, not system files
    [[ $rel == */*/* ]] || continue
    cp -a "$f" "$rel"
    info "restored $rel"
  done < <(find "$dir" -type f -print0)
  restore_ufw "$dir"
  restore_uplink "$dir"
  if [[ $(cat "$dir/fw.state" 2>/dev/null) == inactive ]]; then
    systemctl disable --now firewalld >/dev/null 2>&1 || true; info "firewalld stopped (was inactive before)"
  else
    restore_firewalld "$dir"
    if [[ -s $dir/fw.zone ]]; then
      zone=$(cat "$dir/fw.zone")
      firewall-cmd --permanent --set-default-zone="$zone" >/dev/null 2>&1 || true
      firewall-cmd --set-default-zone="$zone" >/dev/null 2>&1 || true
    fi
  fi
  if [[ $(cat "$dir/ssh.socket.state" 2>/dev/null) == enabled ]]; then
    systemctl disable ssh.service >/dev/null 2>&1 || true
    systemctl enable --now ssh.socket >/dev/null 2>&1 || true
  fi
  if sshd -t; then systemctl restart ssh 2>/dev/null || systemctl restart sshd || true; fi
  log "restore complete"
}

# --- main ----------------------------------------------------------------------

main() {
  local config="" action=apply rollback_dir="" prior_pending=""
  while (($#)); do
    case $1 in
      -c|--config) config=${2:?--config needs a file}; shift ;;
      -n|--dry-run) DRY_RUN=1 ;;
      --confirm) action=confirm ;;
      --apply-docker-user) action=docker-user ;;
      --rollback) action=rollback; if [[ ${2:-} == /* ]]; then rollback_dir=$2; shift; fi ;;
      -h|--help) usage; exit 0 ;;
      -V|--version) echo "$VERSION"; exit 0 ;;
      *) usage >&2; die "unknown option: $1" ;;
    esac
    shift
  done

  case $action in
    confirm) confirm; return ;;
    docker-user)
      [[ $EUID -eq 0 ]] || die "run as root"
      apply_docker_user || die "DOCKER-USER rules not applied"
      return ;;
    rollback)
      [[ $EUID -eq 0 ]] || die "run as root"
      rollback_dir=$(rollback_target "${rollback_dir:-}")
      systemctl stop "$ROLLBACK_UNIT.timer" >/dev/null 2>&1 || true
      clear_pending
      restore_backup "$rollback_dir"; return ;;
  esac

  [[ -n $config ]] && load_config "$config"
  set_defaults
  validate
  detect_os
  if dry; then
    warn "dry-run: nothing will be changed"
  else
    [[ $EUID -eq 0 ]] || die "run as root (or use --dry-run)"
    BACKUP_DIR="$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)"
    install -d -m 700 "$BACKUP_DIR"
    info "backups: $BACKUP_DIR"
    # Arm the rollback BEFORE anything that could cut access (ufw, sshd),
    # so even a crash mid-run is undone automatically.
    prior_pending=$(pending_backup)
    arm_safety_timer
  fi

  step_packages
  step_user
  step_sshd
  step_firewall
  step_bruteforce
  step_updates
  step_sysctl

  if dry; then log "dry-run finished"; return 0; fi
  if [[ $SSH_CHANGED == 1 ]]; then restart_ssh; fi
  if [[ $SSH_CHANGED == 0 && $UFW_CHANGED == 0 && -z $prior_pending ]]; then
    # nothing that can lock you out changed: no need to wait for --confirm
    systemctl stop "$ROLLBACK_UNIT.timer" >/dev/null 2>&1 || true
    clear_pending
  elif [[ $SAFETY_TIMEOUT -gt 0 ]]; then
    log "safety timer: in $SAFETY_TIMEOUT min SSH/firewall changes roll back automatically"
    log "unless you log in from a NEW terminal and run:  sudo $INSTALL_PATH --confirm"
    if [[ -n $prior_pending ]]; then
      log "an earlier run is still unconfirmed: the timer restores the state before it"
    fi
  fi
  # nothing changed: drop the backup dir so --rollback picks a meaningful one
  if [[ $CHANGED -eq 0 ]]; then rm -rf -- "$BACKUP_DIR"; fi

  log "done: $CHANGED change(s)."
  if [[ $SSH_CHANGED == 1 ]]; then
    log "KEEP THIS SESSION OPEN and test in a new terminal:"
    log "  ssh -p $SSH_PORT $ADMIN_USER@<server-ip>"
  fi
}

# Allow `source harden.sh` in tests without running anything.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
