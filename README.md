# sing-box 透明入站基准测试

使用相同的负载和 sing-box 二进制比较本机透明入站。可测试 TCP、UDP、短连接、
持续传输、空闲连接及固定发送速率，保留路径证明、资源采样和每轮恢复结果。

| 测试对象 | 覆盖范围 |
| --- | --- |
| `raw`、`direct` | 裸网络与 sing-box 用户态转发基线 |
| `redirect`、`tproxy` | REDIRECT 仅 TCP，TPROXY 支持 TCP 和 UDP |
| `tun`、`tun-auto-redirect` | TUN 与启用自动重定向的 TUN |
| `ebpf-tc`、`ebpf-cgroup` | 本机 `socket_assign` 和 `cgroup`，不覆盖下游或混合接管 |

## 使用

1. [运行指南](docs/running.zh-Hans.md) · [Quick start](docs/quick-start.md)
2. [Android 部署与恢复](docs/android.md)
3. [实验协议、有效性条件与提交清单](docs/protocol.zh-Hans.md)

## 版本与证据

当前数据协议为 `inbound-bench/v3`，eBPF 诊断使用 schema 40。
所有非 raw 测试使用同一份启用 `with_ebpf` 的 sing-box，诊断通过内置 API 获取。
预热前后验证路径，正式测量前后另取一对轻量样本。计时期间不轮询诊断。

若 `client_io_unavailable` 或 `subject_io_unavailable` 为真，缺失的读写字节数不能按零解释。
计时期间可用性变化会使该轮无效。缺少路径证明、raw 对照或恢复证据的结果只供诊断。

[2026-09-18 Android 真机报告](docs/formal-real-device-report-20260918.md)
记录单台设备在当时版本下的结果。跨设备或跨版本比较需要重新验证。
