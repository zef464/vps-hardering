#!/usr/bin/env bash
# Run ci-vm-integration.sh inside a distro image with systemd (privileged Docker on ubuntu-* runners).
set -euo pipefail

IMAGE=${1:?image (e.g. debian:12, fedora:42, almalinux:9)}

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

RUN_IMAGE=$IMAGE
if [[ $IMAGE == debian:12 || $IMAGE == debian:13 ]]; then
  TAG="vps-hardening-ci:${IMAGE//[:\/]/-}"
  docker build -t "$TAG" \
    -f "$ROOT/tests/docker/debian-systemd.Dockerfile" \
    --build-arg "BASE_IMAGE=$IMAGE" \
    "$ROOT/tests/docker"
  RUN_IMAGE=$TAG
fi

INIT=/sbin/init
if ! docker run --rm --entrypoint test "$RUN_IMAGE" -x /sbin/init 2>/dev/null; then
  INIT=/usr/sbin/init
fi

CID=$(docker run -d --privileged --cgroupns=host \
  --tmpfs /tmp --tmpfs /run \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  -v "$ROOT:/work:rw" \
  -w /work \
  -e GITHUB_WORKSPACE=/work \
  "$RUN_IMAGE" "$INIT")

cleanup() { docker rm -f "$CID" >/dev/null 2>&1 || true; }
trap cleanup EXIT

ready=0
for _ in $(seq 1 90); do
  state=$(docker exec "$CID" systemctl is-system-running 2>/dev/null || echo unknown)
  case $state in
    running|degraded) ready=1; break ;;
  esac
  sleep 2
done
if [[ $ready -ne 1 ]]; then
  echo "systemd did not become ready in $IMAGE" >&2
  docker logs "$CID" 2>&1 | tail -80 >&2 || true
  exit 1
fi

docker exec "$CID" bash /work/tests/ci-vm-integration.sh