# 运行入站基准

以下命令从仓库根目录执行。先阅读 [实验协议](protocol.zh-Hans.md) 和 [Android 部署与恢复](android.md)。

本机最小闭环示例：

```sh
go build -o build/inbound-bench ./cmd/inbound-bench
./build/inbound-bench tcp-server -listen 127.0.0.1:19090
# 在另一个终端运行；raw 会拒绝在发现 sing-box 进程时继续：
./build/inbound-bench run -config configs/raw-tcp-echo.json
```

服务端也可使用 `udp-server`。配置解析拒绝未知字段，结果目录已经存在时拒绝覆盖；API
token 写入结果和 sing-box 配置证据前会被替换为 `<redacted>`。每个 repetition 都会
重新启动被测 sing-box，并在正式计时前完成独立的完整性预热与路径证明。任何阶段失败
都会留下 invalid repetition；Stop、Cleanup 或 VerifyRestore 失败也会反向使本轮无效。
路径证明最多使用 8 个连接/flow 和 8 次回显，不会提前复制 idle/PPS 等正式容量压力。
TCP short 的单连接传输失败和 TCP idle 的建连失败属于被测可靠性/容量结果：worker 会保留
其余成功连接，在 `failed` 保留失败数，并由汇总输出 `Success %`；帧、校验和或路径证明
损坏仍会令 repetition invalid。`Success %` 的分母包含成功操作、TCP `failed` 和 UDP
`lost`，不会把 PPS 丢包显示成 100% 成功。TCP short 的 `latency_ns` 仍表示用户观察到的
完整操作耗时，`connect_latency_ns` 与 `application_latency_ns` 分别用于区分建连停顿和
连接建立后的转发/服务端响应停顿；三组数据只记录成功操作并保持相同的 worker 顺序。
UDP PPS 的 Ops/s 与 Mbit/s 使用 offered-load 的 active 窗口；超时收尾的 drain 时间单独
保留在 workload timing 中，不会再次作为吞吐惩罚。CPU 利用率仍按完整测量 wall time。

矩阵冒烟示例：

```sh
./build/inbound-bench matrix -config configs/matrix-raw-smoke.json
# 中断后，将配置中的 resume 改为 true；已存在且能完整解码的结果不会重跑。
./build/inbound-bench matrix -config configs/matrix-raw-smoke.json
# 也可只重新生成汇总：
./build/inbound-bench summarize -config configs/matrix-raw-smoke.json
```

恢复执行会比较脱敏后的完整矩阵配置；seed、case、工作负载或 subject 参数发生变化时
会拒绝混入旧结果。每个 job 完成后以原子 rename 更新 `state.json`。

生成完整 LAN/USB 横评矩阵：

```sh
./build/inbound-bench generate-matrix \
  --preset full \
  --output matrix-lan.json \
  --matrix-id pixel8-usb-20260915 \
  --results /data/local/tmp/sing-box/results \
  --sing-box /data/local/tmp/sing-box/sing-box \
  --target 192.168.254.2:19090 \
  --interface rndis0 \
  --worker-uid 2000 \
  --cooldown-ms 1000 \
  --fail-fast=true \
  --udp-pps 100000 \
  --udp-mtu-pps 10000
```

生成器提供 `smoke`、`core`、`full` 三档预设，分别展开 22、114、168 个已校验 case。
完整矩阵包括八个 subject 的 standby、TCP RTT、1/8 长流上传下载、1/32/128 短连接、
1/250/500/750/1000 idle 曲线，以及支持 UDP 的七个 subject 的 connected/unconnected RTT、
1/64-flow PPS、MTU payload 和 1000-flow churn；redirect 的 UDP 会按能力表直接不生成，
而不是产生伪失败。可用 `--subjects` 与 `--workloads` 做显式子集测试。

`--udp-pps` 是普通 PPS workload 的全局 offered load；`--udp-mtu-pps` 单独控制 1432-byte
MTU payload，省略时才继承前者。两者都应先用 raw pilot 找到链路可持续范围，再分别生成
25%/50%/75% 三套矩阵，不能把某台设备的默认 100 kpps 当成统一负载结论。`full` 默认
1 次额外 warmup repetition 加 5 次正式重复，`core` 为 1+3，`smoke` 为 0+1；这里的 0
不取消每轮必须执行的路径证明预热。每个 block 前后仍执行 raw control。自定义参数只
覆盖对应 preset 默认值，不可将不同预设或时长的结果混合统计。`--requests` 可固定 RTT
与 TCP short 的离散尝试数；它不改变 `udp-churn` 的 1000-flow 定义。

生成器默认在相邻 job 间冷却 1 秒。UDP PPS job 结束后还会用 `raw_control` 的物理目标
执行最多 5 次、每次 8 包的低速 UDP 恢复探测；只有 8/8 返回才继续下一个随机 case。
探测不计入被测结果，但其次数、计数与错误会写入 `state.json`。持续过载后网络未恢复时
矩阵会保留部分结果并停止，避免把队列残留误记成后续入站的失败。`--cooldown-ms` 可按
拓扑调整；它不能替代先用 raw pilot 选取可持续 offered load。生成器还默认写入
`fail_fast: true`，第一个 invalid job 完成清理并保存状态后即停止；诊断性批量收集可显式
使用 `--fail-fast=false`。

Android 主机侧执行：

```sh
CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -o build/inbound-bench-android-arm64 ./cmd/inbound-bench
go build -o build/inbound-bench ./cmd/inbound-bench
./build/inbound-bench android-run -config configs/android-run.example.json
```

请先替换示例序列号、二进制路径和矩阵路径。默认示例仅运行 raw 回环矩阵。

`android-run` 强制确认 `adb shell id -u` 为 0，把基准二进制、同一份 sing-box 二进制和
重写后的矩阵放入 run ID 专属目录。若配置 `service`，status/stop/start 必须分别写成参数
数组；runner 只在原服务确实运行时停止它，并在任何返回路径以不受原取消信号影响的超时
上下文恢复。运行时请检查 `<matrix-id>-android-audit` 中实际保存的快照与日志。自动检查只覆盖登记标记的新增残留，详见 [Android 恢复说明](android.md)。工具有意不自动切换 USB gadget、移动数据、Wi-Fi、默认路由
或充电状态，这些设备全局动作必须由测试者按实验协议第 3 节的拓扑说明准备。
