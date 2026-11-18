#!/usr/bin/env bash
# Quick read-only audit: what is exposed and how SSH is configured.
set -uo pipefail
echo "== listening sockets (non-loopback) =="; ss -tulpnH | awk '$5 !~ /^(127\.|\[::1\])/'
echo; echo "== effective sshd settings =="; sshd -T 2>/dev/null | grep -Ei '^(port|permitrootlogin|passwordauthentication|allowusers|authenticationmethods) '
echo; echo "== ufw =="; ufw status verbose 2>/dev/null || echo "ufw not active"
echo; echo "== fail2ban sshd =="; fail2ban-client status sshd 2>/dev/null || echo "fail2ban sshd jail not running"
echo; echo "== docker.sock exposure =="; ls -l /var/run/docker.sock 2>/dev/null || echo "no docker"
echo; echo "== pending security updates =="; apt list --upgradable 2>/dev/null | grep -ci security || true
