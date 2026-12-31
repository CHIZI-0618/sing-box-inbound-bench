# Quick start

This guide produces auditable raw data. It does not claim that one inbound is universally faster.

## 1. Build the tools

Build `inbound-bench` for the device under test (DUT) and for the benchmark server. Build sing-box
once with `with_ebpf`; use that exact binary for every non-raw subject. Runtime eBPF evidence uses
the built-in sing-box API and does not require `with_clash_api`.

```sh
go build -o build/inbound-bench ./cmd/inbound-bench
CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -o build/inbound-bench-android-arm64 ./cmd/inbound-bench
```

The sing-box build process is intentionally outside this repository. Save its full commit SHA,
dependency revisions and build tags with the submitted result.

## 2. Prepare the server

Use a wired server that is faster than the DUT path. TCP and UDP can listen on the same numeric port:

```sh
./inbound-bench tcp-server -listen 192.168.254.2:19090
./inbound-bench udp-server -listen 192.168.254.2:19090
```

Do not run the server through a VPN, proxy, NAT or firewall rule that changes the observed client
tuple. Confirm the raw baseline first.

## 3. Generate the matrix

```sh
./inbound-bench generate-matrix \
  --preset smoke \
  --output matrix-lan.json \
  --matrix-id device-link-date \
  --results results \
  --sing-box /absolute/path/to/sing-box \
  --target 192.168.254.2:19090 \
  --interface eth0 \
  --worker-uid 2000 \
  --cooldown-ms 1000 \
  --fail-fast=true \
  --udp-pps 100000 \
  --udp-mtu-pps 10000
```

Start with `--preset smoke` (22 cases), continue with `core` (114) after the topology is proven, and
use `full` (168) only for the publishable run. `--subjects raw,ebpf-tc,ebpf-cgroup` and
`--workloads standby,tcp-rtt,udp-rtt,udp-rtt-unconnected` can create an explicit diagnostic subset.
Run a raw-only pilot before choosing `--udp-pps`. Use `--udp-mtu-pps` for the separate 1432-byte
payload rate; it inherits `--udp-pps` only when omitted. Generate separate 25%, 50% and 75%
offered-load matrices when comparing efficiency. Use `--requests` to set the fixed RTT and TCP-short
operation count without changing the 1000-flow UDP churn workload. Never silently edit a matrix after a run starts;
resume rejects configuration drift.

Generated matrices wait one second between jobs by default. After every UDP PPS job, the runner also
probes the raw physical target with eight low-rate UDP echoes and retries up to five times before it
allows the next randomized case to start. Recovery evidence is stored in `state.json`; exhausting the
probe stops the matrix with partial results instead of attributing stale queue pressure to the next
subject. Tune `--cooldown-ms` for the topology, but do not use cooldown to disguise an offered load
that already overloads the raw baseline.

Generated matrices also default to `fail_fast: true`: the first invalid job is fully cleaned up and
persisted before the matrix returns. Use `--fail-fast=false` only for an intentional diagnostic run
that should collect independent failures despite invalid cases.

The generator gives every non-raw subject the same loopback sing-box API service so its idle memory
and CPU cost is not charged only to eBPF. It invokes `sing-box api ebpf` only for eBPF subjects and
only immediately before and after the timed workload. Connected and unconnected UDP are separate
workload keys and must not be merged.

## 4. Execute and resume

```sh
sudo ./inbound-bench matrix -config matrix-lan.json
```

On interruption, set `resume` to `true` in an otherwise identical matrix and run it again. A result
is skipped only when its JSON is complete and uses the current protocol version. Recreate summaries
without rerunning traffic:

```sh
./inbound-bench summarize -config matrix-lan.json
```

## 5. Decide whether results are publishable

Review `state.json`, `summary.json`, `summary.md`, every invalid repetition and all artifacts. Blocks
without a valid before/after raw control pair, or with more than 5% raw throughput drift, are excluded
from aggregation. A complete directory also needs:

- valid interception proof for every included repetition;
- `restore_verified=true` for every included repetition;
- zero corruption and no infrastructure or lifecycle error; TCP short/idle failures and UDP loss must remain
  visible as measured reliability outcomes instead of being discarded;
- no eBPF attachment/state/recovery change or failure-counter increase between runtime snapshots;
- stable temperature/frequency conditions and a non-bottlenecked server;
- for TCP short outliers, inspect `connect_latency_ns`, `application_latency_ns` and
  `resources.system_tcp` together; a roughly one-second connect spike accompanied by
  `TcpExt.TCPSynRetrans` is network/handshake evidence, while host-wide TCP counters can include
  unrelated device traffic and are not proof by themselves;
- binary hashes and exact source/dependency revisions;
- no mixing of protocol versions, topologies, MTUs or offered loads.

Submit the full directory using the repository issue template, not a screenshot or hand-copied table.

## eBPF 版本与样本验证

保留基准名称 `ebpf-tc`，生成配置、能力探测和运行时证明统一使用
`socket_assign`。当前基准消费 schema 40。测量前后需要同一入站、同一组计数器来源、
递增的采样时间和可用的计数器。启用 cgroup 释放事件时还要求内核丢失数已知。
缺少样本、恢复中、计数器回退或新增丢包时，不能把数据计入排名。

用 `./scripts/check-ebpf-contract.sh ../sing-box` 对照 ebpf-inbound 分支。
脚本通过临时 Go overlay 调用 daemon 的转换函数，按 CLI 的 protobuf JSON 选项生成
两份固定样本。升级协议时加 `--update` 后审查差异并同步解析与失败测试。
历史设备报告只适用于报告记录的版本。

内核未提供进程 I/O 字节计数或权限不足时，结果中的 `client_io_unavailable` 或
`subject_io_unavailable` 为 true。此时不能把缺失的读写值解释成实测零。
测量期间可用性发生变化会使本次测量无效。
