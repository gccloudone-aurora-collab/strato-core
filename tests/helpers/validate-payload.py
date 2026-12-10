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
