# Sysdig Modern BPF

[![Release](https://github.com/gccloudone-aurora-collab/sysdig-modern-bpf/actions/workflows/release.yaml/badge.svg)](https://github.com/gccloudone-aurora-collab/sysdig-modern-bpf/actions/workflows/release.yaml)

A downstream OCI distribution of the open-source Sysdig CLI, built from pinned upstream sources with Melange and Apko on Wolfi. It enables modern eBPF capture without a legacy kernel module or driver loader. Only Linux AMD64 is currently supported.

## Usage

```bash
docker pull ghcr.io/gccloudone-aurora-collab/sysdig-modern-bpf:latest
docker run --rm ghcr.io/gccloudone-aurora-collab/sysdig-modern-bpf:latest --version
```

Run a host capture and replay test on a Linux host with BTF and Docker:

```bash
bash tests/smoke-test.sh ghcr.io/gccloudone-aurora-collab/sysdig-modern-bpf:latest
```

The capture container runs privileged. Use only a trusted, digest-pinned image on a host you administer. Capture files may contain sensitive process or network information.

## Releases

The release workflow builds daily and on main changes. It scans the exact candidate with Trivy and requires capture/replay on Ubuntu 24.04 and ubuntu-latest before publishing. Cosign signs the digest before the rolling tags are promoted.

Tags: `latest`, UTC date (`YYYYMMDD` and `YYYYMMDD-amd64`), package version (for example, `0.41.4-r2`), and unique `sha-<commit>-<run-id>-<attempt>`. Rolling tags are mutable; pin digests for deployments.

```bash
cosign verify \
  --certificate-identity "https://github.com/gccloudone-aurora-collab/sysdig-modern-bpf/.github/workflows/release.yaml@refs/heads/main" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/gccloudone-aurora-collab/sysdig-modern-bpf:latest
```

See [BUILD.md](BUILD.md) for build and maintenance instructions, [CHANGELOG.md](CHANGELOG.md) for changes, and [SECURITY.md](SECURITY.md) for reporting security issues.

See [image validation](tests/README.md) for the Bats test groups and
[source patches](patches/README.md) for the ordered build patches.
