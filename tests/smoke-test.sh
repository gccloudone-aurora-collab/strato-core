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

echo "=== Validate DNS parsing and correlation boundaries ==="
g++ -std=c++17 -Wall -Wextra -Werror "$(dirname "$0")/network-evidence.cpp" -o "$CAPTURE_DIR/network-test"
"$CAPTURE_DIR/network-test"

echo "=== Host kernel ==="
uname -a
test -r /sys/kernel/btf/vmlinux

echo "=== Strato version ==="
docker run --rm \
  --user 65532:65532 \
  "$IMAGE" --version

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

docker run --rm \
  --user 65532:65532 \
  "$IMAGE" -G fields > "$CAPTURE_DIR/fields.txt"

grep -F 'proc.exepath' "$CAPTURE_DIR/fields.txt"
grep -F 'evt.rawres' "$CAPTURE_DIR/fields.txt"
grep -F 'evt.type' "$CAPTURE_DIR/fields.txt"
grep -F 'evt.buffer' "$CAPTURE_DIR/fields.txt"

echo "=== Validate container metadata fields ==="

for field in \
  container.id \
  container.name \
  container.image.repository \
  container.image.tag \
  container.image.id \
  container.full_id
do
  if ! awk -F '\t' -v field="$field" \
    '$3 == field {found=1} END {exit !found}' \
    "$CAPTURE_DIR/fields.txt"; then
    echo "ERROR: Missing container metadata field: $field"
    exit 1
  fi

  echo "Validated field: $field"
done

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

sudo install -m 600 /dev/null "$CAPTURE_DIR/evidence.jsonl"
sudo install -m 600 /dev/null "$CAPTURE_DIR/test.scap"
docker run -d --init --name "$NAME" --privileged --stop-signal SIGINT \
  -e STRATO_EVIDENCE_FILE=/capture/evidence.jsonl \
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
for _ in $(seq 1 45); do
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

echo "=== Generate system-call activity ==="

# Exercise both process and write extraction without putting arguments in evidence.
/usr/bin/printf '%s' strato-argument-canary > "$CAPTURE_DIR/write-marker"

for _ in $(seq 1 10); do
  ls /proc >/dev/null
  sleep 1
done

echo "=== Generate known UDP payload ==="

python3 - "$CAPTURE_DIR/expected-payload.hex" <<'PY'
import os
import socket
import sys
import time
from pathlib import Path

# Generate a binary payload exceeding the original 80-byte snaplen.
payload = os.urandom(192)

Path(sys.argv[1]).write_text(payload.hex() + "\n")

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
    receiver.bind(("127.0.0.1", 0))
    receiver.settimeout(5)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        for _ in range(3):
            sender.sendto(payload, receiver.getsockname())

            received, _ = receiver.recvfrom(4096)

            if received != payload:
                raise SystemExit("UDP payload mismatch")

            time.sleep(1)

print(f"Successfully transmitted {len(payload)} bytes over UDP")
PY

echo "=== Generate a local DNS answer and matching TCP connection ==="

sudo python3 - > "$CAPTURE_DIR/network.json" <<'PY'
import json
import os
import socket

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as resolver, \
     socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client, \
     socket.socket() as listener, socket.socket() as stream:
    for sock in (resolver, client, listener, stream):
        sock.settimeout(5)
    resolver.bind(("127.0.0.77", 53))
    client.connect(resolver.getsockname())
    question = b"\x06strato\x04test\x00\x00\x01\x00\x01"
    client.send(bytes.fromhex("123401000001000000000000") + question)
    _, peer = resolver.recvfrom(512)
    reply = (bytes.fromhex("123481800001000100000000") + question
             + bytes.fromhex("c00c000100010000003c00047f000001"))
    resolver.sendto(reply, peer)
    assert client.recvfrom(512)[0] == reply
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    stream.setblocking(True)
    stream.connect(listener.getsockname())
    listener.accept()[0].close()
    print(json.dumps([os.getpid(), listener.getsockname()[1]]))
PY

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

echo "=== Validate capture-time evidence before replay ==="
sudo chown "$(id -u):$(id -g)" "$CAPTURE_DIR/evidence.jsonl"
python3 - "$CAPTURE_DIR/evidence.jsonl" <<'PYTHON'
import json
import sys
from pathlib import Path

contents = Path(sys.argv[1]).read_text()
rows = [json.loads(line) for line in contents.splitlines()]
assert rows[0] == {"schema": 1}
assert rows[-1] == {"complete": len(rows) - 2}
assert any(r.get("process", {}).get("proc.name") == "printf" for r in rows)
assert any((r.get("file", {}).get("fd.name") or "").endswith("/write-marker") for r in rows)
assert "strato-argument-canary" not in contents
assert "evt.buffer" not in contents and "proc.cmdline" not in contents
pid, port = json.loads(Path(sys.argv[1]).with_name("network.json").read_text())
answers = [r["dns"] for r in rows if r.get("dns", {}).get("domain") == "strato.test"]
assert any(a.get("answer") == "127.0.0.1" and a["ttl"] == 60
           and int(a["proc.pid"]) == pid and int(a["fd.sport"]) == 53
           and a["fd.l4proto"] == "udp" for a in answers)
connections = [r["connection"] for r in rows if "connection" in r]
assert all(int(c["fd.sport"]) > 0 for c in connections)
assert any(c["fd.sip"] == "127.0.0.1" and int(c["fd.sport"]) == port
           and c.get("dns.domain") == "strato.test" and c["fd.l4proto"] == "tcp"
           and int(c["proc.pid"]) == pid and c["proc.name"] and c["proc.exepath"]
           and c["evt.type"] == "connect" and c["result"] == "success"
           and int(c["evt.rawres"]) == 0 and c["timestamp_ns"] > answers[0]["timestamp_ns"]
           for c in connections)
PYTHON

echo "=== Prepare capture for non-root replay ==="

sudo chown 65532:65532 "$CAPTURE_DIR/test.scap"
ls -lh "$CAPTURE_DIR/test.scap"

echo "=== Replay captured events ==="

docker run --rm \
  --user 65532:65532 \
  --network none \
  -v "$CAPTURE_DIR:/capture:ro" \
  "$IMAGE" \
  -r /capture/test.scap \
  -n \
  -Y evt.type \
  -T fields \
  -e evt.type > "$CAPTURE_DIR/events.txt"

grep -q '[^[:space:]]' "$CAPTURE_DIR/events.txt"
head -20 "$CAPTURE_DIR/events.txt"

echo "=== Validate captured network payload ==="

docker run --rm \
  --user 65532:65532 \
  --network none \
  -v "$CAPTURE_DIR:/capture:ro" \
  "$IMAGE" \
  -r /capture/test.scap \
  -n \
  -Y 'evt.type in {"sendto", "recvfrom"} and evt.rawres == 192 and evt.buffer' \
  -T fields \
  -E occurrence=f \
  -e evt.type \
  -e evt.buffer > "$CAPTURE_DIR/payloads.tsv"

python3 - "$CAPTURE_DIR" <<'PY'
import sys
from pathlib import Path

directory = Path(sys.argv[1])

expected = bytes.fromhex(
    (directory / "expected-payload.hex").read_text().strip()
)

matched = set()

for line in (directory / "payloads.tsv").read_text().splitlines():
    fields = line.split("\t")

    if len(fields) != 2:
        continue

    event, encoded = fields

    try:
        captured = bytes.fromhex(encoded.replace(":", ""))
    except ValueError:
        continue
    print(
        f"Event: {event}, "
        f"expected: {len(expected)} bytes, "
        f"captured: {len(captured)} bytes, "
        f"match: {captured == expected}"
    )
    if captured == expected:
        matched.add(event)

required = {"sendto", "recvfrom"}
missing = required - matched

if missing:
    raise SystemExit(
        f"ERROR: Complete UDP payload not recovered for: {sorted(missing)}"
    )

print(f"Successfully recovered all {len(expected)} payload bytes")
print("Validated outbound and inbound UDP buffers")
PY

echo "Network payload capture and replay passed."
echo "Modern eBPF capture and replay passed."
