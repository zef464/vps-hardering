#!/usr/bin/env bash
# vps-hardening: baseline hardening for a fresh Debian/Ubuntu VPS.
# Idempotent: safe to run more than once.
# Usage (as root):
#   ADMIN_USER=deploy SSH_PORT=2222 PUBKEY="ssh-ed25519 AAAA... you@host" ./harden.sh
set -euo pipefail

ADMIN_USER="${ADMIN_USER:-deploy}"
SSH_PORT="${SSH_PORT:-2222}"
PUBKEY="${PUBKEY:-}"
ALLOW_PORTS="${ALLOW_PORTS:-80/tcp 443/tcp}"   # public ports besides SSH
WG_PORT="${WG_PORT:-}"                          # e.g. 51820 to open WireGuard UDP

log() { printf '\033[1;32m[harden]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[harden]\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root"
[[ -n "$PUBKEY" ]] || die "PUBKEY is required (refusing to lock you out)"
command -v apt-get >/dev/null || die "only Debian/Ubuntu supported"

log "1/6 packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ufw fail2ban unattended-upgrades sudo curl >/dev/null

log "2/6 admin user '$ADMIN_USER' with key-only access"
id "$ADMIN_USER" &>/dev/null || adduser --disabled-password --gecos "" "$ADMIN_USER"
usermod -aG sudo "$ADMIN_USER"
install -d -m 700 -o "$ADMIN_USER" -g "$ADMIN_USER" "/home/$ADMIN_USER/.ssh"
AK="/home/$ADMIN_USER/.ssh/authorized_keys"
touch "$AK"; grep -qxF "$PUBKEY" "$AK" || echo "$PUBKEY" >> "$AK"
chown "$ADMIN_USER:$ADMIN_USER" "$AK"; chmod 600 "$AK"
echo "$ADMIN_USER ALL=(ALL) NOPASSWD:ALL" > "/etc/sudoers.d/90-$ADMIN_USER"
chmod 440 "/etc/sudoers.d/90-$ADMIN_USER"; visudo -cq

log "3/6 sshd: port $SSH_PORT, no root, no passwords"
install -d /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/10-hardening.conf <<CONF
Port $SSH_PORT
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
MaxAuthTries 3
LoginGraceTime 20
X11Forwarding no
AllowAgentForwarding no
AllowUsers $ADMIN_USER
ClientAliveInterval 300
ClientAliveCountMax 2
CONF
sshd -t || die "sshd config invalid, not restarting"

log "4/6 firewall (ufw): deny incoming, allow SSH $SSH_PORT + $ALLOW_PORTS ${WG_PORT:+ + wg $WG_PORT/udp}"
ufw --force reset >/dev/null
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw limit "$SSH_PORT/tcp" >/dev/null
for p in $ALLOW_PORTS; do ufw allow "$p" >/dev/null; done
[[ -n "$WG_PORT" ]] && ufw allow "$WG_PORT/udp" >/dev/null
ufw --force enable >/dev/null

log "5/6 fail2ban for sshd"
cat > /etc/fail2ban/jail.d/sshd.local <<CONF
[sshd]
enabled  = true
port     = $SSH_PORT
backend  = systemd
maxretry = 4
findtime = 10m
bantime  = 1h
bantime.increment = true
CONF
systemctl enable --now fail2ban >/dev/null
systemctl restart fail2ban

log "6/6 unattended security upgrades + sysctl"
cat > /etc/apt/apt.conf.d/20auto-upgrades <<CONF
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
CONF
cat > /etc/sysctl.d/90-hardening.conf <<CONF
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.tcp_syncookies = 1
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
CONF
sysctl --system >/dev/null

# Ubuntu 22.10+ uses ssh.socket, which ignores Port in sshd_config
if systemctl is-active --quiet ssh.socket; then
  systemctl disable --now ssh.socket >/dev/null 2>&1 || true
  systemctl enable ssh.service >/dev/null 2>&1 || true
fi
systemctl restart ssh 2>/dev/null || systemctl restart sshd
log "done. KEEP THIS SESSION OPEN and test in a new terminal:"
log "  ssh -p $SSH_PORT $ADMIN_USER@<server-ip>"
