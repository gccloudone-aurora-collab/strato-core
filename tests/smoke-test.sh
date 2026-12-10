
#!/usr/bin/env bash
set -euo pipefail

IMAGE="${1:?Container image required}"
CAPTURE_DIR="$(mktemp -d)"
NAME="strato-smoke-$$"

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$CAPTURE_DIR"
}
trap cleanup EXIT

# Allow the non-root analysis process to access captures.
chmod 755 "$CAPTURE_DIR"

echo "=== Host kernel ==="
uname -a
test -r /sys/kernel/btf/vmlinux

echo "=== Strato version ==="
docker run --rm --user 65532:65532 "$IMAGE" --version

echo "=== Validate Falco event dissector ==="

mkdir -m 755 "$CAPTURE_DIR/empty-extcap"

docker run --rm \
  --user 65532:65532 \
  -e STRATOSHARK_EXTCAP_DIR=/empty-extcap \
  -v "$CAPTURE_DIR/empty-extcap:/empty-extcap:ro" \
  "$IMAGE" -G plugins > "$CAPTURE_DIR/plugins.txt"

cat "$CAPTURE_DIR/plugins.txt"
grep -F 'falco-events.so' "$CAPTURE_DIR/plugins.txt"

echo "=== Validate system-call fields ==="
docker run --rm --user 65532:65532 "$IMAGE" \
  -G fields > "$CAPTURE_DIR/fields.txt"

grep -F 'proc.exepath' "$CAPTURE_DIR/fields.txt"
grep -F 'evt.rawres' "$CAPTURE_DIR/fields.txt"
grep -F 'evt.type' "$CAPTURE_DIR/fields.txt"

echo "=== Detect modern eBPF interface ==="
docker run --rm --privileged \
  --entrypoint /usr/bin/dumpcalls \
  -v /proc:/host/proc:ro \
  -v /sys:/host/sys:ro \
  "$IMAGE" --extcap-interfaces \
  > "$CAPTURE_DIR/interfaces.txt"

cat "$CAPTURE_DIR/interfaces.txt"
grep -F 'modern_bpf' "$CAPTURE_DIR/interfaces.txt"

echo "=== Capture on host kernel ==="
docker run -d --init --name "$NAME" --privileged \
  --entrypoint /usr/bin/dumpcalls \
  -v /proc:/host/proc:ro \
  -v /sys:/host/sys:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v "$CAPTURE_DIR:/capture" \
  "$IMAGE" \
  --extcap-interface modern_bpf \
  --fifo /capture/test.scap \
  --capture

# Allow the capture engine to initialize.
for attempt in $(seq 1 45); do
  if [[ -s "$CAPTURE_DIR/test.scap" ]]; then
    break
  fi

  if [[ "$(docker inspect -f '{{.State.Running}}' "$NAME")" != "true" ]]; then
    docker logs "$NAME"
    exit 1
  fi

  sleep 1
done

test -s "$CAPTURE_DIR/test.scap"

# Generate activity while capture is running.
for attempt in $(seq 1 10); do
  ls /proc >/dev/null
  sleep 1
done

echo "=== Stop capture ==="
docker stop --timeout 20 "$NAME"
docker logs "$NAME"

EXIT_CODE="$(docker inspect -f '{{.State.ExitCode}}' "$NAME")"

echo "Capture container exit code: $EXIT_CODE"

docker inspect "$NAME" --format '{{json .State}}'

if [[ "$EXIT_CODE" != "0" ]]; then
  echo "ERROR: Capture container did not shut down gracefully"
  exit 1
fi
test -s "$CAPTURE_DIR/test.scap"

echo "=== Prepare capture for non-root replay ==="
sudo chmod 644 "$CAPTURE_DIR/test.scap"
ls -lh "$CAPTURE_DIR/test.scap"

echo "=== Replay captured events ==="
docker run --rm \
  --user 65532:65532 \
  -v "$CAPTURE_DIR:/capture:ro" \
  "$IMAGE" \
  -r /capture/test.scap \
  -n \
  -Y evt.type \
  -T fields \
  -e evt.type > "$CAPTURE_DIR/events.txt"

grep -q '[^[:space:]]' "$CAPTURE_DIR/events.txt"
head -20 "$CAPTURE_DIR/events.txt"

echo "Modern eBPF capture and replay passed."
