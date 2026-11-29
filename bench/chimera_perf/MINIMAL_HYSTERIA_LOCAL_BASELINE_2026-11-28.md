# 精简 Hysteria2 本机吞吐基线（2026-11-28）

## 目的与结论

为 HY2 建立独立于其他可选代理协议的 Server 构建档位，并与无代理直连 TLS 源站对比。该构建通过同一 `chimera_server_app` 入口启动生产 Hysteria2 handler 和生产流量计量路径；它没有替换协议实现，也没有加入只供基准使用的数据转发代码。

普通 release 的 90 秒无 profiler 混合负载中，精简 HY2 Server 的接收端有效吞吐为 **14.004 Gbit/s 下行、13.410 Gbit/s 上行**。同一 payload target 的无代理 TLS 直连、并发相同 API 请求为 **24.095/24.351 Gbit/s**。HY2 分别达到直连吞吐的 58.1%/55.1%；小 API 响应的 p99 从直连的 0.915 ms 增至 HY2 的 30.278 ms。旧全功能 Server 的既有值也在相近范围，但 source SHA 和 Cargo.lock 不同；这些结果只能说明数值接近，不能据此得出减少 feature 导致或没有导致性能变化。

这些是本机 loopback 数据，不是 Bsy 或公网线路结果。吞吐差值覆盖 Client、QUIC、H3、Server 和本机 UDP socket 队列，不能只归因于 Server。

## 构建档位

新增 app feature：

```toml
minimal-hysteria = ["chimera_server_lib/hysteria", "chimera_server_lib/traffic"]
```

`traffic` 必须保留，才能测试与默认生产路径相同的流量计量 wrapper。默认 feature 仍是 `full`。构建和检查命令：

```bash
cargo check --locked -p chimera_server_app --no-default-features --features minimal-hysteria
cargo build --locked --release -p chimera_server_app --no-default-features --features minimal-hysteria
```

Cargo manifest 将 `minimal-hysteria` 映射到 `hysteria` 和 `traffic`。这个 profile 会排除 `chimera_server_lib/full` 中的 VLESS、VMess、Shadowsocks、Trojan、REALITY、WireGuard、TUIC 和 library gRPC `api` feature；MCP 仍可能按运行时配置启动。共享的非可选依赖仍会编译，因此它是可复用的 app feature profile，不表示只剩 QUIC 一个 crate。

## 环境和固定输入

- 同一台本机完成对照；各进程使用一致的 CPU 亲和性。具体系统版本、硬件型号和 CPU 编号省略。
- Hysteria2 在本机 UDP loopback 上运行；payload target 为本机 TLS TCP 服务，服务名 `benchmark.local`。
- 代理侧使用 Client q4 / 4 MiB 请求配置和 BBR；bulk 为 8 条并发 SOCKS TCP 流，每条上下行 payload 配置 64 MiB，TLS payload，64 KiB generator buffer。
- API 负载为 4 条持久 HTTP/1.1 会话，每条按 10 请求/秒请求本机 256 字节响应。
- 直连控制使用同一 payload target、TLS 和 generator 参数，不启动 Client SOCKS 代理。
- 90 秒主测期间关闭 perf、QUIC 诊断日志和 payload 全量校验；另做独立的 1 MiB/方向 `--full-verify` smoke。
- 正式吞吐使用普通 optimized release Server；另有 debug symbols + frame pointers 的独立 profiler build，只用于热点定位。

Server 源码基线为 `ca78fd50b9fdd96bb5aefd952c0355f859b5089b` 加本次尚未提交的 feature/doc diff。普通 release 精简 Server 二进制 SHA-256：`7fa4b60928264155fc6992d1d2937b54c6bd243b233686fdbfd7d1ed509c496d`，大小 17,928,160 bytes。Profiler 精简 Server 二进制 SHA-256：`775cc27fa1363d66ef7ef5c682bb3bde024576e1cccefefa3afc25150a0efbeb`。Client 二进制 SHA-256：`d025619dc44f4ce6c35a9be37c1046ae0119923bc274eb40916c15d0ecb0bbad`。Generator：`8195e43c63e967cb25181b865acf9d23c7837746aefb3648ff056555e83782be`。TLS payload target：`dfeab347492d4c7db84bb97397e6cb251a9072892c83dec56a100fce21a265d8`。

## 结果

吞吐是 generator 成功交付业务数据的十进制 Gbit/s 中位数；CV 是同一轮测量速率的变异系数。

| 路径 | 持续时间 | 测量轮数 | 下行 | 上行 | 下行/上行 CV | API 结果 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| TLS payload 直连，无代理 | 45 秒 | 124 | 24.213 Gbit/s | 24.454 Gbit/s | 2.03% / 2.62% | 未同时运行 API 负载 |
| TLS payload 直连 + API | 90 秒 | 246 | 24.095 Gbit/s | 24.351 Gbit/s | 2.29% / 3.34% | 3,604/3,604 成功；p50 0.668 ms、p95 0.816 ms、p99 0.915 ms |
| 本机 HY2，空闲 API | 15 秒 | — | — | — | — | 604/604 成功；p99 0.954 ms |
| 本机 HY2，8 路 bulk + API，普通 release | 90 秒 | 138 | 14.004 Gbit/s | 13.410 Gbit/s | 5.38% / 6.82% | 3,604/3,604 成功；p50 6.977 ms、p95 21.023 ms、p99 30.278 ms |
| 旧提交全功能 Server，本机 HY2 + API | 90 秒 | — | 13.914 Gbit/s | 13.148 Gbit/s | — | 3,604/3,604 成功；p99 约 35.040 ms |

最后一行来自 Server `52d0108c9f6044532bdaade81d26583f0a551797`、binary SHA `9fc93b3775d465b9c4f4b33528fbddecdccc5dd7832f38db414b420bae5ab982` 的既有本机结果；该 run 使用当时的本地 `master`，后来快进到 `ca78fd50` 并更新 Cargo.lock。更早的 candidate `5454718b9ff9c40253d1345a8f7a41625883e274` 是另一条分支快照，没有用于这里列出的 90 秒结果。该组只能作方向性参考，不是同 SHA 的严格 A/B。

90 秒普通 release HY2 运行时 Client、Server、payload target 平均消耗分别为 **2.728、2.582、0.547 CPU 核**。记录到 Client UDP socket drop 18,290、Server UDP socket drop 36,933；同一时段 `/proc/net/snmp` 的系统 UDP `RcvbufErrors` 增加 55,223。该数值在本轮恰好等于两侧 socket drops 之和，表示本机接收队列压力，不是公网丢包率。

单独的 45 秒 profiler build 运行吞吐为 13.508/13.080 Gbit/s，4 个 API 会话共 1,804 次成功请求、p99 34.174 ms。Profiler attach 已启用，因此这个吞吐只用于热点定位，不与普通 release 的 90 秒正式结果混算。6,651 个采样栈的首帧分布中，AWS-LC AEAD `UnboundKey` 占约 30.3%，Quinn `Connection` 8.3%，Quinn Endpoint 4.3%，Quinn UDP socket 3.4%，H3 `SendStream` 3.0%，Server 的 HY2 `MeteredStream<H3RawStream>` 3.0%，Quinn `PacketBuilder` 1.3%。这些是采样栈首帧占比，属于热点定位线索，不是源码行级 CPU 精确归因。Profiler 原始文件保存在本机 `/tmp/chimera-hy2-minimal-hysteria-profile-ca78fd50-20261128/server.perf.data` 和 `server.perf.stat.txt`；对应带符号二进制副本为同目录下的 `chimera_server_app.frameptr`。

本轮采样没有出现 `memmove` 的首帧，因此没有证据把先前全功能 profile 中观察到的拷贝帧直接视为本次最热点。Server H3 读取仍会把 `Bytes` 复制到 Tokio `ReadBuf`，位置在 `chimera_server_lib/src/handler/hysteria2/connection/tcp_stream.rs` 的 `poll_read_quic_chunks`；源码已避免为此额外创建 `Bytes` 句柄。后续应先分别对 Client 和 Server 的 QUIC/AEAD 快路径做同条件采样，再决定是否重构缓冲所有权。

## 验证与限制

- `cargo check --locked -p chimera_server_app --no-default-features --features minimal-hysteria`、默认 feature `cargo check --locked -p chimera_server_app`、普通 release 构建均通过；Hysteria feature 下以 `hysteria2` 过滤的单元测试为 135 passed、0 failed。
- 普通 release 本机 HY2 请求和固定 90 秒双向混合吞吐均通过；1 MiB/方向的 `--full-verify` smoke 完成 48 轮且 generator 正常退出。
- 主测为吞吐测量，没有对全部大流 payload 逐字节全量校验。
- 精简 profile 检查仍报告若干未使用的 XHTTP/通用代码告警；它们不阻止构建，但说明 feature 边界尚未做到所有源码模块都条件编译。
- 本机回环的 UDP 接收队列有 drops；直连基线记录了 payload/API 进程 CPU，但没有记录 generator CPU，因此目前不能直接量化直连与 HY2 的全部 CPU 成本。
- 尚未测试 Bsy 远端线路、公网 RTT/丢包、Mihomo/Xray/官方 HY2 对照；本机 GSO、GRO 开关 A/B 已单独记录如下，不能据此推断公网结果。

## 下一步

1. 使用同一最小负载分别采样 Client 和 Server 的 AEAD、QUIC packet build/receive 路径，保留原始 `perf.data` 和二进制 SHA。
2. 已完成本机 relay copy-buffer 尺寸和 Server GSO/GRO 开关 A/B；下一步补齐 128 KiB 的 Bsy/WAN 表现，以及 1000 路和长时内存表现。
3. 把精简 Server profile 接到既有 cross-client/cross-server 矩阵，再测试 Bsy 线路；公网测试和本机上限分开报告。

## 2026-11-30：服务端 HY2 relay copy buffer 方向性调优

本轮把双向相同的 32 KiB 缓冲改为非对称候选：QUIC→TCP（客户端上传）128 KiB，TCP→QUIC（客户端下载）32 KiB。参数传给 proxy_tcp 的 copy_bidirectional_with_sizes；Tokio 的第一个参数是 QUIC→TCP，第二个是 TCP→QUIC。未改协议、路由、流控、计量或连接生命周期。Server 源码基线为 6f8ee330360c8eb12355f4eaa2f4e4c198004a17，当前工作树包含上述代码和记录修改。

### 固定条件与候选身份

- 本机 loopback；release feature、Client、TLS payload target、generator 和源站固定，进程使用相同 CPU 亲和性。具体硬件与系统版本省略。32/32 KiB 基线 Server binary SHA-256 为 7f2ccae65966cca7c2daf64d5183ad555dbc3a166b1467782364aec0904db6f3；最终 128/32 KiB 候选为 99088f02a75272e3d92d459e95de8cca247ce24844cc5a6abec27ef0af59ce82。曾测的 128/128 KiB binary SHA-256 为 efbc55f0e55efc965ed307d5314d7819ee8a71cc69f652146dd7c0f382b2ff5b，仅作对照、不保留为当前候选。
- Client SHA-256 为 d5b0b9f9a9d97c268efcef7a56b2184fe067e526f32065dc0727b6cf4e6d3c35，generator 为 7989d7f5302cfef4ab954474025839b4bfabfcb1d1c53fd323ffc7b50d1b6e5f，payload target 为 dfeab347492d4c7db84bb97397e6cb251a9072892c83dec56a100fce21a265d8。
- 主要复核为 64 条并发 SOCKS TCP/TLS 流，每流上下行各 64 MiB，每个 ABBA 测量格 15 秒；同时运行 4 条持久 HTTP/1.1 API 会话、每条 10 请求/秒。每格先完成双向 1 MiB full-verify smoke。进行两组反向顺序 ABBA；首组 A=32/32、B=128/32 KiB，反向复测 B=32/32、A=128/32 KiB。每个变体共 4 个格，每格 3 个 generator 速率样本。
- 每个变体的吞吐为 12 个速率样本的算术平均；Server CPU 与 VmHWM 为 4 个测量格的算术平均。API p95/p99 为每格百分位数的算术平均，不是合并原始请求后的全局分位数。逐格速率 CV 使用样本标准差，上传范围 1.70%–4.64%，下载范围 0.77%–3.56%。

### 64 路全双工 + API 结果

| 指标 | 32/32 KiB | 128/32 KiB | 变化 |
|---|---:|---:|---:|
| 客户端上传有效吞吐 | 12.886 Gbit/s | 13.105 Gbit/s | +1.70% |
| 客户端下载有效吞吐 | 10.768 Gbit/s | 10.747 Gbit/s | −0.19% |
| Server CPU / 15 秒 | 42.380 s | 41.498 s | −2.08% |
| API p95 | 82.885 ms | 67.928 ms | −18.05% |
| API p99 | 154.789 ms | 136.770 ms | −11.64% |
| Server VmHWM | 140,293 KiB | 142,126 KiB | +1.31% |
| API 请求数 / 错误数 | 2,736 / 0 | 2,749 / 0 | 均无错误 |

本机 64 路结果支持把 128/32 KiB 留作下一步验证的候选：上传有小幅提升、下载基本持平、Server CPU 与 API 尾延迟降低。吞吐样本数有限，VmHWM 均值增加约 1.8 MiB；因此不能据此宣称普遍提速，也不能把峰值内存变化归因于 buffer 本身。

## 2026-11-30：Server GSO 开关 ABBA

为判断 GSO 是否值得继续做 WAN 复核，在隔离构建中只将 Server 的 `TransportConfig.enable_segmentation_offload` 从默认开启改为关闭；两版都固定 128/32 KiB relay buffer、同一 Client、源站、配置和发生器。关闭版没有写回仓库源码。顺序为 GSO 开 → 关 → 关 → 开；每格均先通过双向 1 MiB `--full-verify`，再测 64 条并发 SOCKS TCP/TLS 流、每流上下行各 64 MiB，单格至少 15 秒。各进程保持相同 CPU 亲和性。GSO-on/off Server 二进制 SHA-256 分别为 `99088f02a75272e3d92d459e95de8cca247ce24844cc5a6abec27ef0af59ce82` / `6381cd6b134eda66bfd90d730b2d5de6ecb63521966914fe9cf0724452506406`。

| 顺序 | Server GSO | 上传中位数 / CV | 下载中位数 / CV | 有效速率样本数 | Server VmHWM |
|---|---|---:|---:|---:|---:|
| A1 | 开 | 13.267 Gbit/s / 3.27% | 10.858 Gbit/s / 1.23% | 3 | 139,336 KiB |
| B1 | 关 | 12.950 Gbit/s / 3.00% | 4.789 Gbit/s / 2.05% | 2 | 116,440 KiB |
| B2 | 关 | 12.532 Gbit/s / 3.65% | 4.745 Gbit/s / 2.65% | 2 | 116,696 KiB |
| A2 | 开 | 12.618 Gbit/s / 5.87% | 10.632 Gbit/s / 2.47% | 3 | 138,400 KiB |

合并逐轮样本后，GSO 开启上传/下载中位数为 **13.092 / 10.728 Gbit/s**，关闭后为 **12.765 / 4.777 Gbit/s**。关闭 GSO 后上传低约 **2.5%**，下载低约 **55.5%**。这说明 Server 发往 Client 的 QUIC 批量分段对本机下行吞吐很关键；生产默认已开启 GSO，因此本轮不增加新的生产开关或改动默认值。各格样本数不完全相同（开启 6 个、关闭 4 个），应把结果视为本机强信号，后续仍需在真实链路复核。

另做独立的 15 秒诊断负载验证开关是否生效，诊断数据不并入吞吐 A/B：GSO 开启时 13 个有效区间的 `tx_packets / tx_ios` 中位数为 **6.326**（范围 5.877–9.907）；关闭时 9 个区间均为 **1.000**。Quinn 的 UDP 统计说明 `ios` 可因 GSO/GRO 或批量系统调用而小于 datagram 数；Linux `quinn-udp` 将多段 `Transmit` 经 `UDP_SEGMENT` 发送。结合关闭版恢复到 1:1，可确认这次 Server 负载确实走了 GSO 分段路径。该计数不验证 GRO，也不单独代表 NIC 硬件卸载；GRO 单变量对照见下节。

## 2026-11-30：Server UDP GRO 开关 ABBA

再对接收方向做独立实验：两版均保持 Server GSO 开启、128/32 KiB relay buffer 和相同的 Client、源站、配置、发生器；隔离复制 `quinn-udp 0.5.14`，GRO-off 版只跳过对活动 UDP socket 设置 `UDP_GRO`。测试顺序为 GRO 开 → 关 → 关 → 开；每格先通过双向 1 MiB `--full-verify`，再测 64 条并发 SOCKS TCP/TLS 流、每流上下行各 64 MiB、至少 15 秒，各进程保持相同 CPU 亲和性。两版诊断字段相同、测量期关闭诊断日志。GRO-on/off Server 二进制 SHA-256 分别为 `ea5b137577fd3252287279bdd2896ba6c44354c9fd128299785bf04394aab0b5` / `0f74242e862f0ae605017e6cf189a5ac6d0e9100ab6c04e31e613f994b355fe4`。

| 顺序 | Server UDP GRO | 上传中位数 / CV | 下载中位数 / CV | 有效速率样本数 | Server VmHWM |
|---|---|---:|---:|---:|---:|
| A1 | 开 | 13.005 Gbit/s / 3.95% | 11.002 Gbit/s / 0.89% | 3 | 138,940 KiB |
| B1 | 关 | 6.298 Gbit/s / 1.01% | 10.621 Gbit/s / 0.64% | 2 | 131,664 KiB |
| B2 | 关 | 6.178 Gbit/s / 0.96% | 10.576 Gbit/s / 0.30% | 2 | 133,112 KiB |
| A2 | 开 | 12.759 Gbit/s / 4.41% | 10.746 Gbit/s / 1.51% | 3 | 141,424 KiB |

合并逐轮样本后，GRO 开启上传/下载中位数为 **12.996 / 10.804 Gbit/s**，关闭后为 **6.237 / 10.585 Gbit/s**。关闭 GRO 后上传低约 **52.0%**，下载低约 **2.0%**。变化主要出现在 Server 收到 Client 数据的方向，符合 GRO 对批量收包路径的作用；本机结果支持保留 Quinn 在 Linux UDP socket 上默认启用 GRO，不需要新增生产开关。各格样本数为开启 6 个、关闭 4 个，结果仍需在 Bsy/WAN 复核。

独立 8 路诊断负载中，Quinn `rx_datagrams/rx_ios` 两版都为 1.0。源码检查表明该连接层计数按已解码包更新，不能表示内核 socket 的 `recvmsg` 次数；因此没有把它当作 GRO 生效证据。GRO A/B 结论来自只改变活动 socket `UDP_GRO` 设置的二进制 ABBA 吞吐结果。诊断计数没有增加到正式代码。

### 被筛掉的 128/128 KiB 方案与内存成本

- 128/128 KiB 在 64 路单组筛查中，相比 32/32 KiB 的上传变化约 −0.10%、下载 −2.98%、API p95 +9.4%、p99 +18.4%，Server VmHWM 增加约 18.4 MiB。它没有达到当前目标，故不保留为候选。
- 128/32 KiB 相比 32/32 KiB 理论上每条活跃 relay 多持有约 96 KiB copy buffer；64 路约多 6 MiB，1000 路约多 93.75 MiB（假设每条流同时持有两方向缓冲）。256/512 路实际 VmHWM 见下；1000 路与长时 RSS 仍未实测。
- 2026-11-30 另做两组反向 ABBA：256 路、每流双向 4 MiB、每格 15 秒，共 8 格，全部通过双向 1 MiB full-verify。32/32 KiB 基线 31 个逐轮样本的上传/下载中位数为 11.213/10.045 Gbit/s；128/32 KiB 候选 34 个样本为 13.730/10.219 Gbit/s，变化 **+22.4% / +1.7%**。合并样本 CV 分别为基线 14.94%/4.56%、候选 13.58%/4.77%；每一组相邻候选上传格都高于基线，但该负载没有前台 API。
- 256 路四格 Server VmHWM 平均为基线 149,446 KiB、候选 174,369 KiB，增加约 **24.3 MiB**，与理论额外 `256 × 96 KiB = 24 MiB` 接近。512 路单组 ABBA 的 VmHWM 平均增加约 **45.0 MiB**，也接近理论 48 MiB；但上传 CV 达 24%–28%、下载 CV 约 9.5%，吞吐中位数变化不足以作结论（上传 +2.4%、下载 −0.9%）。独立复核按逐轮速率记录重算了 GSO/GRO 与 256/512 路的中位数、CV 和百分比；没有可供逐格复算的 CPU JSON，VmHWM 原始采样因此未独立核验，二进制与每格样本的对应关系也只能依据本记录中的构建元数据。256 路支持保留 128/32 KiB 作候选，512 路只验证了内存成本，仍需更稳定的 512 路复测和 1000 路长时检查。
- 32→64 KiB 的旧 ABBA 仅提高约 0.52% 吞吐、Server CPU 降约 0.63%，不足以支持该档位。

### 其他已撤回原型与验证范围

- 曾尝试重构 H3 owned-buffer relay。Bytes→Tokio ReadBuf 拷贝位于客户端上传方向；逐 chunk 直接写目标 socket 使吞吐下降约 47%，poll-gather + vectored-write 约变化 +0.18%。两种原型均已撤回，现有 profile 也没有证明这次拷贝是主要热点。
- 双向 128 KiB 的较低并发实验有小幅收益，但在 64 路下出现 API 尾延迟和内存回退，因此最终采用只扩大上传方向的 128/32 KiB 候选。回退方法是把两个传入尺寸都恢复到 32 KiB。
- 当前证据只有本机 loopback。Bsy/WAN、1000 路长时内存和其他客户端/服务端组合仍待测；没有据本轮结果推断公网表现。
- 最终 128/32 KiB 源码已通过 cargo test --locked -p chimera_server_lib --features hysteria --lib hysteria2::connection -- --test-threads=1（69 passed）、cargo clippy --locked -p chimera_server_lib --all-targets --features hysteria -- -D warnings、cargo fmt --all -- --check 与 git diff --check；独立 L2 review 为 PASS，无代码阻断项。Reviewer 按反向 ABBA 映射复核了本节 64 路原始速率和 CPU/API 字段，未读取 host 元数据。128/128、32→64 与已撤回原型为此前分开的筛选试验，本次 Reviewer 未重新计算其原始记录。Bsy/WAN、长时内存和官方客户端互通矩阵仍待完成。

## 复现参数与逐轮结果

Server 命令为 `chimera_server_app --config <本机 loopback HY2 配置> --format json`；Client 为 `chimera-hy2-core-perf-client --config <q4/4 MiB 配置> --proxy-name local-hy2 --listen 127.0.0.1:59805`。配置文件内容保留在本机，不写入结果文档。

源站命令行参数：`target --listen 127.0.0.1:52080 --buffer-size 65536 --worker-threads 1 --tcp-nodelay --tls-cert <本机证书> --tls-key <本机私钥>`。Generator 的共同参数为：

```text
--target 127.0.0.1:52080
--upload-bytes 67108864 --download-bytes 67108864 --concurrency 8
--warmup 0 --runs 10 --duration-secs 90 --buffer-size 65536
--inner-tls --tcp-nodelay --tls-server-name benchmark.local
--timeout-secs 120 --worker-threads 1
```

HY2 场景另加 `--socks5 127.0.0.1:59805`。直连场景不传 `--socks5`。API 源站是本机 Python HTTP/1.1 服务，固定返回 256 字节；4 个连接分别以 10 请求/秒运行。去除本机路径和其他元数据后的 508 条逐轮 goodput 记录见 [CSV](results/MINIMAL_HYSTERIA_LOCAL_GOODPUT_2026-11-28.csv)。
