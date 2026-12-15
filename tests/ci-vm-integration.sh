#!/usr/bin/env bash
# Full apply + integration checks (GitHub VM or privileged systemd container).
# Must run as root.
set -euo pipefail

ROOT="${GITHUB_WORKSPACE:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$ROOT"

[[ $(id -u) -eq 0 ]] || { echo "run as root (sudo $0)" >&2; exit 1; }

KEY="${CI_SSH_KEY:-/root/.ssh/ci_key}"
mkdir -p "$(dirname "$KEY")"
chmod 700 "$(dirname "$KEY")"
if [[ ! -f $KEY ]]; then
  ssh-keygen -q -t ed25519 -N "" -f "$KEY"
fi

PUBKEY="$(cat "${KEY}.pub")" SAFETY_TIMEOUT=0 INSTALL_AUDIT_TOOLS=1 ./harden.sh
bash tests/integration.sh "$KEY"
PUBKEY="$PUBKEY" SAFETY_TIMEOUT=0 INSTALL_AUDIT_TOOLS=1 ./harden.sh | tee second-run.log
grep -q "done: 0 change(s)" second-run.log
./audit.sh --ssh-audit --lynis || true