# Changelog

## Unreleased

- Replace patched Falco libraries 0.21.0 with upstream 0.26.1; bump Sysdig APK revision to r2.
- Remove verifier backports and socket helper adaptation.
- Share build and scan workflow across PRs and releases; require native runtime capture and replay.
- Publish signed digest and unique build tags; retain rolling aliases.
- Simplify AMD64 workflows, restrict CodeQL to Actions, track source pins with Renovate and replace inherited documentation.

## 0.41.4-r1

- Backport Falco fixes #2893 and #3119 to restore modern eBPF capture on Linux 7.0.
- Successful downstream run: https://github.com/KingBain/ghost-based-sensors/actions/runs/46483270672
