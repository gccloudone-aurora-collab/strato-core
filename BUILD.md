# Build and maintenance

Use the provided dev container for Melange, Apko and Cosign. The package is Linux AMD64 only. An ARM host may need emulation for compilation; runtime eBPF testing requires a native AMD64 Linux host with BTF and Docker.

```bash
melange keygen
melange build melange.yaml --signing-key melange.rsa --arch x86_64
apko build apko.yaml sysdig-modern-bpf:ci output.tar \
  --keyring-append melange.rsa.pub --arch x86_64
docker load < output.tar
bash tests/smoke-test.sh sysdig-modern-bpf:ci-amd64
```

Never commit local signing keys. The CI build uses a temporary APK signing key.

## Dependency updates

- Sysdig version and expected source commit are in melange.yaml.
- Falco libraries version and exact commit are in the fetch step in melange.yaml. The source tree is passed directly to CMake; upstream Sysdig's older default dependency is not used. The CLI may report a local library version, so use the source pins as the authoritative build version.
- Renovate is configured to propose source updates using the version and digest pairs. Review both pins together; if a tag resolves to a different commit the build must fail. Increase the Melange epoch (APK revision) when changing packaging or dependencies without changing Sysdig's version; reset it when the upstream version changes. Confirm Renovate detects both source dependencies in its dashboard.
- Clang 19 and the Wolfi package list are intentionally controlled. Daily CI rebuilds pick up rolling Wolfi updates; these are not bit-for-bit reproducible.
- Keep modern eBPF enabled and legacy engines disabled. Build on Ubuntu 24.04 until the rolling runner supports all build dependencies.
- Require build, Trivy and both runtime tests before merging. Test downstream capture analysis before promoting a new digest to consumers. Update required status checks if their names change.
- The Trivy gate rejects fixable high/critical vulnerabilities. Review unfixed vulnerabilities separately; the scan does not prove that all source dependencies are indexed.

## Compatibility history

The prior image used Falco libs 0.21.0 with backports [#2893](https://github.com/falcosecurity/libs/pull/2893) and [#3119](https://github.com/falcosecurity/libs/pull/3119). Libs 0.26.1 includes both fixes and [#3021](https://github.com/falcosecurity/libs/pull/3021), so the backports and socket helper adaptation are removed in this candidate. Sysdig API compatibility with the newer libraries must be established in CI. The system yaml-cpp target adaptation is retained.

Known-good rollback image (validated on Linux 7.0.0-1020-azure):

```text
ghcr.io/gccloudone-aurora-collab/sysdig-modern-bpf@sha256:0822746769b5febffeb674f6007e8ce114da4c6a1002b11cc0522fc844aa9b70
```

Do not delete the known-good digest while evaluating the upgrade. On failure, keep consumers pinned to it and investigate CI logs before changing release aliases.

## Capture-time evidence

Set `STRATO_EVIDENCE_FILE` on `dumpcalls --capture` to a dedicated writable file alongside the
SCAP. Leave it unset for the original SCAP-only behavior. Pre-create two distinct mode 0600 files
in a private directory, mount only those files and send SIGINT to stop the container. Require a
zero exit status before consuming either file. Delete both after analysis.

The optional file contains JSON Lines. The first record is `{"schema":1}`. Each observation has
one key, `process`, `file`, `connection`, `dns` or `container`, with a metadata object as its
value. The last record is `{"complete":N}`, where N counts the observation records written. Reject
an absent or mismatched count. The collector deduplicates up to 16,384 different rows at a time.
Consumers should merge repeated observations and partial container metadata by ID.

The same capture filter applies to both files. File events describe opens for writing.
Container enrichment depends on available runtime metadata. The collector omits arguments,
environments and raw buffers. Paths and DNS names can still be sensitive.

### Network observations

Each connection records the client process (`proc.pid`, `proc.name`, `proc.exepath`, `user.name`),
server IP and port (`fd.sip`, `fd.sport`), transport (`fd.l4proto`), syscall (`evt.type`),
signed return value (`evt.rawres`) and Unix time in nanoseconds (`timestamp_ns`). TCP reports
connect calls. UDP also reports sendto, sendmsg and sendmmsg events. Missing client roles,
unspecified addresses and zero ports are skipped. Timestamps make repeated observations
distinct, so busy captures can produce larger sidecars.

`result` describes the syscall. A nonnegative return means `success`, EINPROGRESS and EALREADY
on connect mean `pending`, and other errors mean `failed`. A successful UDP send does not
confirm delivery. Pending TCP attempts have no inferred final status.

DNS rows retain `domain` and include the receiving process, resolver endpoint, syscall and
timestamp. Each matching A or AAAA answer adds an `answer` IP and effective `ttl` in seconds,
limited by the shortest TTL in the answer set and ordered CNAME chain. An incomplete answer
section can still produce a question-only row. Only conventional single-question UDP responses
on port 53 are parsed. Capture length limits, cached resolutions and encrypted DNS can leave gaps.

An optional `dns.domain` on a connection means exactly one observed name matched that IP
earlier in the same process lifetime and remained valid. This is a hint, never proof of the
requested hostname. No association is made across PIDs or without process start metadata.
The cache stops matching for the rest of the capture if it exceeds 4,096 process/IP pairs or
16 names per pair. DNS and connection records continue independently. Consumers should accept
additional schema 1 fields and check the result before counting successes.
