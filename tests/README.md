# Image validation

Install Bats (`sudo apt-get install bats` on Ubuntu), Docker, and Python 3.
Live capture requires native AMD64 Linux with readable `/sys/kernel/btf/vmlinux`,
permission to run privileged Docker containers, and sudo for capture file permissions.

Run every group against the same candidate image:

```bash
STRATO_TEST_IMAGE=strato-core:ci-amd64 bats --print-output-on-failure tests/*.bats
```

The existing entry point runs the same suite:

```bash
bash tests/smoke-test.sh strato-core:ci-amd64
```

| Group | Coverage |
| --- | --- |
| `01-cli.bats` | Non-root version command and Falco dissector discovery with an empty extcap directory |
| `02-fields.bats` | Exact registration of system-call and container metadata field names |
| `03-capture-replay.bats` | Modern eBPF interface, live capture, graceful shutdown, offline non-root replay, and complete 192-byte UDP buffers in both directions |

Each file can run independently, for example:

```bash
STRATO_TEST_IMAGE=strato-core:ci-amd64 bats tests/02-fields.bats
```

The capture group creates one capture in `setup_file` for its three tests. It
generates system-call traffic and a random UDP payload before stopping capture.
Replay uses that capture with networking disabled. `teardown_file` prints capture
logs and removes the container, including after a setup or test failure. Bats
manages the temporary files. Helpers hold shared Docker commands and the original
Python payload generation and verification logic.

Both PR validation and publishing run all groups on each existing runner in the
runtime matrix. A failed assertion fails the job and continues to block publishing.
