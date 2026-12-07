# Licensing

Lupid is open source. Unless this file says otherwise, everything in this
repository is licensed under the **GNU Affero General Public License v3.0 only**
(`AGPL-3.0-only`). The full text is in [LICENSE](LICENSE).

## Exceptions

| Path | Licence | Why |
|---|---|---|
| [`sdk/`](sdk/) | `Apache-2.0` ([sdk/LICENSE](sdk/LICENSE)) | The client SDKs are built into your own applications. Apache-2.0 lets you ship them in any software, closed-source included. |
| [`crates/agentum-shield-tunnel-protocol/`](crates/agentum-shield-tunnel-protocol/) | `Apache-2.0` ([LICENSE](crates/agentum-shield-tunnel-protocol/LICENSE)) | The wire protocol between Shield and its platform tunnel helper, so anyone can implement a compatible helper. |
| [`crates/agentum-ebpf/`](crates/agentum-ebpf/), [`crates/agentum-ebpf-uprobe/`](crates/agentum-ebpf-uprobe/), [`crates/agentum-ebpf-common/`](crates/agentum-ebpf-common/), [`crates/agentum-ebpf-uprobe-common/`](crates/agentum-ebpf-uprobe-common/) | `AGPL-3.0-only OR GPL-2.0-only` ([LICENSES/GPL-2.0-only.txt](LICENSES/GPL-2.0-only.txt)) | These crates build the kernel-side eBPF programs. The Linux kernel only lets GPL-compatible programs call some BPF helpers, so they are also offered under GPL-2.0. |

## What AGPL-3.0 means in practice

- You can use, study, modify and self-host Lupid for free, including at your
  company. Running it unmodified creates no obligation to publish anything.
- If you distribute Lupid or a modified version of it, you must make the
  complete corresponding source available under AGPL-3.0.
- If you modify Lupid and let people use it over a network, for example as a
  hosted service, you must offer those users the source of your modified
  version (AGPL-3.0 section 13).

This is a summary, not legal advice. [LICENSE](LICENSE) is authoritative.

## Commercial licence

If AGPL-3.0 does not work for your organisation, a commercial licence is
available. Talk to us at [lupid.ai](https://www.lupid.ai).

## Contributions

Contributions are accepted under Apache-2.0. See
[CONTRIBUTING.md](CONTRIBUTING.md#licensing).
