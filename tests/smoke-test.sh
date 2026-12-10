#!/usr/bin/env bash
set -euo pipefail

export STRATO_TEST_IMAGE="${1:?Container image required}"
TEST_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec bats --print-output-on-failure "$TEST_DIR"/*.bats
