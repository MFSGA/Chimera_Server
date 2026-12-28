# HY2 Server Q4 纯下行 CPU profile（2026-12-11）

## 目标与范围

用生产 Hysteria 2 inbound、真实 Chimera Server 转发路径，在本机 loopback 的高并发纯下载负载中采集 Server CPU 热点。此轮只做定位，没有修改 Server 代码。风险 L0（诊断和记录）。

## 固定条件

- Client：Chimera Client `3c710b8079cffb32ce8a7e40f20b525a801b2f78` 的 owned-chunk 候选，Q4。
- Server 数据路径：HY2 handler 与 relay 对应 `b810e444558433e930b662063a902470d4e49b0e`；profile binary SHA-256 `1fe9889edb237c3d0d58789cd097c8fc89fe065f979ca87c7f9b6ffd78a87e4d`。其测试 worktree 提交为 `9b9c61e0b83648a51f92474c05e7ca78399ee891`；后续 master `b8d772cf9cb67d7fc22863ad4773c6be0de07461` 的提交只扩展 P10 结果记录，没有改动该 HY2 数据路径。
- 协议：Hysteria 2 over QUIC/TLS，BBR；客户端池 Q4。
- 网络与机器：Linux x86_64 loopback，AMD Ryzen 7 5800，kernel 6.18.35；Server、Client 和目标端固定 CPU 0–7。
- 负载：256 条并发下载，每条 256 MiB，每格完整交付 64 GiB。采样格前跑 256 条、每条 16 MiB 的暖机，确认完成连接数与交付字节数；该暖机及正式格的 `full_verify` 均为 false，没有逐字节哈希验证。正式格仍完成 256 条连接与预期 64 GiB 字节数校验。
- 采样：`perf 7.2.8 record -e cycles:u -F 99 --call-graph dwarf`，只对 Server 进程采样；52.876 秒、约 16K samples、0 lost。Server release binary SHA-256 如上。profile 下单格吞吐受采样开销影响，不用于与未采样吞吐作对照。

## 观察到的热点

下表为 Server 进程的 `Self` sample 占比，不等同于绝对 CPU 利用率，也不是函数调用耗时的精确计时。

| 符号 | Self samples | 初步归属 |
|---|---:|---|
| libc `__memmove_avx_unaligned_erms` | 29.43% | 内存移动热点；调用者未能解析 |
| Ring AES-GCM encrypt update | 10.10% | QUIC 负载加密 |
| Quinn `Connection::populate_packet` | 6.38% | QUIC 构包 |
| Quinn `PacketBuilder::finish_and_track` | 4.60% | QUIC packet 完成与追踪 |
| Ring AES-GCM `seal` | 3.55% | QUIC packet 加密/封装 |
| Quinn `Connection::poll_transmit` | 3.11% | QUIC 发送调度 |
| Quinn `Connection::on_ack_received` | 2.16% | ACK 处理 |
| H3 `RecvStream::poll_data` closure | 2.08% | H3 数据读取 |

## 源码判读与决策

HY2 TCP 流当前在 `chimera_server_lib/src/handler/hysteria2/connection/tcp_stream.rs` 的 `proxy_tcp` 中并行驱动两个方向：QUIC/H3 到 TCP 走 `copy_owned_chunks`，TCP 到 H3 使用 32 KiB 读缓冲和 `write_all`。profile 明确显示 `memmove` 是最大单个 self symbol，但无法证明这些移动来自 `copy_owned_chunks`、H3 frame、Quinn 接收重组还是其他库代码。

本次 perf header 中 `exclude_callchain_user=1`，`memmove` 样本没有可用的 Rust/H3/QUIC 用户态调用者。因而这是一条**已确认的热点线索**，不是已定位到具体本地代码行的根因；不据此修改或删除拷贝。

另有独立 Server 缓冲 A/B：将 TCP→H3 缓冲由 32 KiB 增至 64 KiB 后，goodput 中位数下降 0.96%，API p95/p99 上升 15.08%/21.86%，Server VmHWM 增加 22.75%。该对照不支持继续盲目增大此缓冲。详细数值见[32/64 KiB A/B 报告](HY2_SERVER_C1000_PROFILE_BUFFER_AB_2026-12-09.md)。

**本轮决策：不改 Server 转发/QUIC 代码，不改变缓冲默认值。** 下一步先用能保留用户态调用链的 profile 或定点基准把 `memmove` 归属到实际调用点；仅当调用点在 Chimera 代码且单独 A/B 同时改善吞吐、CPU/GiB 或尾延迟、未破坏 H3/QUIC/计量/半关闭行为时，才进入实现。此结果仅适用于给定 loopback 负载，不代表物理网卡或 WAN。

## 未覆盖项

- 没有做本 profile 格的逐字节内容哈希校验；仅校验连接完成数与接收字节总数。也没有测 API 混合流、上传、其他连接池、其他客户端/服务端、真实网卡、Bsy/WAN、长 RTT/丢包或多小时稳定性。
- profile 的单格吞吐受 profiler 影响，不作排行榜数据。
- `memmove` 用户态调用链未解析，AEAD 与 QUIC 函数占比是采样估值；没有进行源码热点的参数化 A/B。
- 性能工作仍需按同一协议、安全语义、版本、负载和环境复验；本文件不代表完整兼容性或极限性能结论。
