#!/usr/bin/env bats
load helpers/common

setup() {
  setup_image
}

@test "CLI reports its version as a non-root user" {
  run strato --version
  [ "$status" -eq 0 ]
  printf '%s\n' "$output"
}

@test "Falco event dissector loads without extcap discovery" {
  mkdir -m 755 "$BATS_TEST_TMPDIR/empty-extcap"
  chmod 755 "$BATS_TEST_TMPDIR"
  docker run --rm --user 65532:65532 \
    -e STRATOSHARK_EXTCAP_DIR=/empty-extcap \
    -v "$BATS_TEST_TMPDIR/empty-extcap:/empty-extcap:ro" \
    "$IMAGE" -G plugins > "$BATS_TEST_TMPDIR/plugins.txt"
  cat "$BATS_TEST_TMPDIR/plugins.txt"
  grep -F 'falco-events.so' "$BATS_TEST_TMPDIR/plugins.txt"
}
