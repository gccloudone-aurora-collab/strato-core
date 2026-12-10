#!/usr/bin/env bats
load helpers/common

setup_file() {
  setup_image
  strato -G fields > "$BATS_FILE_TMPDIR/fields.txt"
}

assert_field() {
  awk -F '\t' -v field="$1" \
    '$3 == field {found=1} END {exit !found}' "$BATS_FILE_TMPDIR/fields.txt"
}

@test "System-call fields are registered" {
  for field in proc.exepath evt.rawres evt.type evt.buffer; do
    echo "Checking $field"
    assert_field "$field"
  done
}

@test "Container metadata fields are registered" {
  for field in container.id container.name container.image.repository \
    container.image.tag container.image.id container.full_id; do
    echo "Checking $field"
    assert_field "$field"
  done
}
