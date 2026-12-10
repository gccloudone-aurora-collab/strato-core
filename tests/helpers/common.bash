# Shared image configuration for all Bats groups.
setup_image() {
  IMAGE="${STRATO_TEST_IMAGE:?Set STRATO_TEST_IMAGE to the container image to validate}"
  export IMAGE
}

# All offline analysis runs as the image's non-root user.
strato() {
  docker run --rm --user 65532:65532 "$IMAGE" "$@"
}

replay() {
  docker run --rm --user 65532:65532 --network none \
    -v "$CAPTURE_DIR:/capture:ro" "$IMAGE" -r /capture/test.scap -n "$@"
}
