# Stratoshark source patches

`melange.yaml` applies these unified diffs with the Melange `patch` pipeline,
using `-p1` and zero fuzz, after fetching dependencies and before compiling.
Paths are relative to the pinned Wireshark/Stratoshark source checkout.

Apply them in this order (as recorded in `melange.yaml`):

| Patch | Purpose |
| --- | --- |
| `0001-headless-library-discovery.patch` | Discover Falco libraries when building the headless CLI |
| `0002-dumpcalls-graceful-shutdown.patch` | Register the capture shutdown callback |
| `0003-container-metadata-enrichment.patch` | Initialize the container plugin, preserve metadata events, expose supported container fields, and accept supported field flag combinations |
| `0004-configurable-capture-snaplen.patch` | Configure `STRATO_SNAPLEN` with a default of 256 bytes and a range of 80–512 |
| `0005-raw-binary-event-buffers.patch` | Preserve raw `evt.buffer` bytes during replay |

These replace the former inline Python edits without changing the resulting
source. The snaplen patch depends on the preceding container initialization
patch. When updating the pinned upstream source, rebase the patches and run the
package build and all Bats groups before publishing.
