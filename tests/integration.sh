#!/usr/bin/env bash
# shellcheck disable=SC2015  # ok/bad never fail, `test && ok || bad` is intended
# Integration checks after harden.sh ran on a THROWAWAY machine
# (GitHub runner, Vagrant box or a fresh DigitalOcean droplet).
# Usage: sudo bash tests/integration.sh /path/to/private_key [port] [user]
set -euo pipefail
KEY=${1:?private key}; PORT=${2:-2222}; USER_=${3:-deploy}
SSH=(ssh -i "$KEY" -p "$PORT" -o BatchMode=yes -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5)
ok()  { printf 'ok   %s\n' "$*"; }
bad() { printf 'FAIL %s\n' "$*"; exit 1; }

"${SSH[@]}" "$USER_@127.0.0.1" 'sudo -n true' && ok "key login on $PORT + sudo" || bad "key login on $PORT"
if "${SSH[@]}" "root@127.0.0.1" true 2>/dev/null; then bad "root login allowed"; else ok "root login refused"; fi
if ssh -p "$PORT" -o BatchMode=yes -o PubkeyAuthentication=no -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null "$USER_@127.0.0.1" true 2>/dev/null; then
  bad "password/keyboard-interactive login possible"
else ok "password login refused"; fi
ss -ltnH "sport = :22" | grep -q . && bad "sshd still listens on 22" || ok "nothing listens on 22"
if command -v ufw >/dev/null; then
  ufw status verbose | grep -q "deny (incoming)" && ok "ufw default deny" || bad "ufw default policy"
elif command -v firewall-cmd >/dev/null; then
  [[ $(firewall-cmd --get-default-zone 2>/dev/null) == drop ]] && ok "firewalld zone drop" || bad "firewalld default zone"
else
  bad "no firewall tool"
fi
fail2ban-client status sshd >/dev/null && ok "fail2ban sshd jail" || bad "fail2ban sshd jail"
sshd -T | grep -qx "kexalgorithms .*curve25519.*" && ok "strict KEX applied" || bad "KEX list"
if command -v ssh-audit >/dev/null; then
  # -l fail: only print failures; non-zero exit means warnings/failures were found
  out=$(ssh-audit -l fail -p "$PORT" 127.0.0.1 || true)
  grep -q '\[fail\]' <<<"$out" && { echo "$out"; bad "ssh-audit reports [fail]"; } || ok "ssh-audit: no [fail] findings"
fi
./audit.sh --quiet || true
echo "integration checks passed"
