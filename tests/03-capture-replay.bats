#!/usr/bin/env bats
load helpers/common

setup_file() {
  setup_image
  export CAPTURE_DIR="$BATS_FILE_TMPDIR/capture"
  export NAME="strato-bats-$$-${RANDOM}"
  mkdir -m 755 "$CAPTURE_DIR"
  chmod 755 "$BATS_FILE_TMPDIR"
  uname -a
  test -r /sys/kernel/btf/vmlinux

  docker run --rm --privileged --entrypoint /usr/bin/dumpcalls \
    -v /proc:/host/proc:ro -v /sys:/host/sys:ro \
    "$IMAGE" --extcap-interfaces > "$CAPTURE_DIR/interfaces.txt"
  cat "$CAPTURE_DIR/interfaces.txt"
  grep -F modern_bpf "$CAPTURE_DIR/interfaces.txt"

  docker run -d --init --name "$NAME" --privileged \
    --pid=host \
    --network=host \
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
      return 1
    fi

    sleep 1
  done

  test -s "$CAPTURE_DIR/test.scap"

  echo "=== Generate system-call activity ==="

  for attempt in $(seq 1 10); do
    ls /proc >/dev/null
    sleep 1
  done

  echo "=== Generate known UDP payload ==="

  python3 "$BATS_TEST_DIRNAME/helpers/generate-payload.py" "$CAPTURE_DIR/expected-payload.hex"

  echo "=== Stop capture ==="

  docker stop --timeout 20 "$NAME"
  docker logs "$NAME"

  EXIT_CODE="$(docker inspect -f '{{.State.ExitCode}}' "$NAME")"
  export EXIT_CODE

  echo "Capture container exit code: $EXIT_CODE"

  docker inspect "$NAME" --format '{{json .State}}'

  test -s "$CAPTURE_DIR/test.scap"

  echo "=== Prepare capture for non-root replay ==="

  sudo chmod 644 "$CAPTURE_DIR/test.scap"
  ls -lh "$CAPTURE_DIR/test.scap"

}

teardown_file() {
  if [[ -n "${NAME:-}" ]]; then
    docker logs "$NAME" || true
    docker rm -f "$NAME" >/dev/null 2>&1 || true
  fi
}

@test "Modern eBPF capture writes events and shuts down gracefully" {
  test -s "$CAPTURE_DIR/test.scap"
  [ "$EXIT_CODE" = 0 ]
}

@test "Captured events replay as a non-root user without networking" {
  replay -Y evt.type -T fields -e evt.type > "$CAPTURE_DIR/events.txt"
  grep -q '[^[:space:]]' "$CAPTURE_DIR/events.txt"
  head -20 "$CAPTURE_DIR/events.txt"
}

@test "Replay preserves complete inbound and outbound 192-byte UDP buffers" {
  replay -Y 'evt.type in {"sendto", "recvfrom"} and evt.rawres == 192 and evt.buffer' \
    -T fields -E occurrence=f -e evt.type -e evt.buffer \
    > "$CAPTURE_DIR/payloads.tsv"
  python3 "$BATS_TEST_DIRNAME/helpers/validate-payload.py" "$CAPTURE_DIR"
}
