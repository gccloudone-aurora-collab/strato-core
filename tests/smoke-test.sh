#!/usr/bin/env bash
set -euo pipefail

IMAGE="${1:?Container image required}"
CAPTURE_DIR="$(mktemp -d)"
NAME="sysdig-smoke-$$"

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$CAPTURE_DIR"
}
trap cleanup EXIT

uname -a
test -r /sys/kernel/btf/vmlinux
docker run --rm "$IMAGE" --version
docker run --rm "$IMAGE" --libs-version

echo "=== Capture on host kernel ==="
if ! timeout 90s docker run --name "$NAME" --privileged \
  --net=host \
  -v /var/run/docker.sock:/host/var/run/docker.sock \
  -v /dev:/host/dev \
  -v /proc:/host/proc:ro \
  -v /boot:/host/boot:ro \
  -v /lib/modules:/host/lib/modules:ro \
  -v /usr:/host/usr:ro \
  -v "$CAPTURE_DIR:/capture" \
  "$IMAGE" --modern-bpf --log-level warning \
  -M 10 -w /capture/test.scap; then
  docker inspect "$NAME" --format '{{json .State}}' || true
  sudo dmesg | tail -100 || true
  exit 1
fi

test -s "$CAPTURE_DIR/test.scap"
echo "=== Replay captured events ==="
docker run --rm -v "$CAPTURE_DIR:/capture:ro" "$IMAGE" \
  -r /capture/test.scap -n 1 -p 'SYSDIG_SMOKE:%evt.type' > "$CAPTURE_DIR/events.txt"
grep -q '^SYSDIG_SMOKE:' "$CAPTURE_DIR/events.txt"
echo "Modern eBPF capture and replay passed."
