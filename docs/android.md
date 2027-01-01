# Android execution and recovery

Android runs require an already connected root ADB shell. The orchestrator does not enable USB
tethering, change Wi-Fi/mobile data, edit a default route, or manipulate KernelSU/Magisk modules.
Those are device-global choices with vendor-specific recovery behavior.

## Safe topology

Prefer a dedicated NCM/RNDIS `/30` link without Android tethering, DHCP, NAT or Windows ICS:

```text
Android: 192.168.254.1/30
Server:  192.168.254.2/30
```

Use the real interface name in the generated matrix and verify the eBPF TC diagnostics name that
same interface. A connected USB route alone does not guarantee that sing-box's default-interface
monitor selected it.

## Orchestrator configuration

Start from [the example](../configs/android-run.example.json). It selects a raw
loopback smoke test. Replace the serial, binary paths and `matrix_config`.
For eBPF, [generate a matrix](quick-start.md#3-generate-the-matrix) with the
device interface, server address and worker UID. Check both subject names
and the raw controls before deployment. Start the matching servers.

The optional `service` object accepts argument arrays:

```json
{
  "service": {
    "status": ["/absolute/manager", "status"],
    "running_contains": "state=active",
    "stop": ["/absolute/manager", "stop"],
    "start": ["/absolute/manager", "start"]
  }
}
```

Verify the manager commands and capture both running and stopped output first.
`running_contains` is a case-sensitive substring, even when the command
returns a nonzero exit code. Use a unique marker such as `state=active`
when the stopped output is `state=inactive`. A bare `running` also matches
`not running`. Omit this object if the two states cannot be distinguished. The runner reads status first, stops
only a service that was running, waits for it to stop, and restores/waits in a cancellation-independent
cleanup context. Omitting `service` means production service state is untouched; preflight will then
reject a concurrently running sing-box.

Run from the host:

```sh
./build/inbound-bench android-run -config configs/android-run.example.json
```

All remote files stay below `/data/local/tmp/sing-box/inbound-bench-<matrix-id>`. Unless
`keep_remote=true`, only this validated run-scoped directory is recursively removed. A cgroup subject
creates only its previously absent `/sys/fs/cgroup/sbi-<hash>` child and removes it with `rmdir` after
workers exit.

## Optional IPv4 target translation

Omit `target_translation` for an ordinary LAN run. For a separately labelled
translated topology, this optional object takes `virtual_target` and
`physical_target` as IPv4 address/port pairs, nonzero 32-bit `direct_mark`
and `direct_mark_mask`, and an optional `firewall_binary` (default `iptables`).

Raw cases and the raw control must use the physical target. Other cases
use the virtual target, including `subject.target` for direct. The runner
temporarily adds a matrix-specific NAT chain and OUTPUT jump for the virtual
TCP and UDP destination. It translates matching root or marked traffic
to the physical server. Verify mark ownership and possible effects on
other traffic first. Cleanup removes the jump and owned chain. Keep
translated results separate from the unmodified topology.

## Evidence and failure handling

Review the files in `<matrix-id>-android-audit` alongside the pulled results.

| File | Capture point |
| --- | --- |
| `android-before.json` | Before service changes |
| `android-benchmark-before.json` | After stopping a previously running service, when applicable |
| `android-benchmark-after.json` | After benchmark cleanup, before restoring that service |
| `android-after.json` | Final device state after the restore attempt |
| `remote-stdout-stderr.log` | Combined remote matrix output |

Compare the benchmark snapshots using the original snapshot as the baseline
when no service was stopped. The automatic check flags newly present owned
markers for configured chains, rules, routes and links. Missing or failed
commands are skipped. It does not compare all network state, normalize the
entire nftables ruleset or prove the absence of every eBPF attachment.

Review failed commands, per-run cleanup and restoration of the original
service independently. Treat missing evidence as unknown. If verification
fails, inspect the snapshots and lifecycle errors before intervening.
Redact addresses, serial numbers, credentials and unrelated host state
before sharing logs or snapshots.

Real-device eBPF reports should include device model, Android build, kernel release, complete sing-box
startup log when available (benchmark configuration disables normal logging), `tools ebpf status` output and `/sys/fs/pstore/` after any reboot. `tools ebpf status` is
the non-attaching capability probe; the benchmark separately calls `sing-box api ebpf` on the running
instance and stores lightweight snapshots for attachment, recovery and counters.
Collect deep map observations separately outside measurement. Do not substitute one for the other.

CPU idle-state counters are read from sysfs. Wakeup-source counters are recorded only when
`/sys/kernel/debug/wakeup_sources` is already readable; the runner does not mount debugfs or poll it.
An absent field means unavailable evidence, not zero wakeups.
