# HY2 本机 Q4 全双工 Server 交叉对照（2026-12-11）

## 目的与范围

固定 Client、连接池、Hysteria 2 over QUIC/TLS、API 和双向业务负载，只切换 Chimera Server 与官方 Hysteria Server，比较 loopback 下端到端的 goodput、API 尾延迟、CPU、内存和慢速连接速率分布。风险 L0；本轮只测量和记录，没有修改 Server 源码、配置默认值或运行参数。

这是同机 Linux loopback 测试，不代表物理网卡、Bsy 或公网结果。服务端交叉结果是当前实际配置的端到端比较：官方 v2.14.0 与 Chimera 的拥塞控制默认行为未被证明完全一致，不能把差异单独归因到 Server 的 Rust/Go 实现。

## 测试条件和身份

- Linux x86_64，AMD Ryzen 7 5800，kernel 6.18.35；Client、两种 Server 和内容目标在同机，固定 CPU affinity 0–7。
- 固定 Chimera Client 候选、Q4（4 条已认证 QUIC 会话）、HY2 over QUIC/TLS。测试 8 个并发上传流和 8 个并发下载流，每方向每流 64 MiB，90 秒持续窗口；8 个方向流同时运行。
- 同时通过 Client SOCKS5 以 40 HTTP/1.1 requests/s、64 workers、256-byte response 请求 API。每格先跑 10 秒空载基线，再做负载测试；API p95/p99 为从计划发出时间到完成时间的端到端分位数。
- 每格前执行 16 流、每方向 1 MiB 的完整内容验证。五轮配对按交错顺序运行；五对样本均通过完整校验，API 错误为零。上传与下载按接收端成功交付字节计量。
- API 请求曾因私有临时配置仅允许 bulk 目标端口而未被代理；在测试配置中放行 API 目标后，Server `--check` 与 HTTP-over-SOCKS smoke 均通过。早期失败单元不参与统计。
- Client 候选源码 `3c710b8079cffb32ce8a7e40f20b525a801b2f78`，release binary SHA-256 `b702c22265aa7721ee6b327fa404516156ad9a2854e445dd17a8c49100926f67`。
- Chimera Server 测试数据路径源码 `b810e444558433e930b662063a902470d4e49b0e`，release binary SHA-256 `39de18f093be85fbd0df3f21131095594308b178052062340064f3a363d766c0`。官方 Hysteria Server v2.14.0 binary SHA-256 `fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2`。
- P10 generator SHA-256 `85aa66b893b4fcebe9bf802772728632bc1211d01a520cfb3eeb2dced141aa97`；内容目标 SHA-256 `60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b`。发生器选项为 `--runs 1 --warmup 0 --buffer-size 65536 --inner-tls --tcp-nodelay --timeout-secs 240 --worker-threads 1`。临时 runner 和测试配置未入库，因此无法从仓库直接一键重放。

## 五对样本汇总

吞吐按接收端交付的业务字节计算。CPU/GiB 以 90 秒 Server 进程 CPU 时间除以同窗口实际交付数据量。HWM 是进程峰值。

| 指标 | Chimera Server | 官方 Hysteria v2.14.0 | Chimera 相对变化 |
|---|---:|---:|---:|
| 合计上传+下载吞吐中位数 | **13.728 Gbit/s** | 10.736 Gbit/s | +27.9% |
| 配对合计吞吐变化 | — | — | 中位 +28.5%，范围 +23.9% 至 +30.0%，五对全为正 |
| 上传中位数 | 6.517 Gbit/s | 6.223 Gbit/s | +4.7% |
| 下载中位数 | 7.088 Gbit/s | 4.693 Gbit/s | +51.1% |
| API p95 / p99 | 33.603 / 58.106 ms | 12.302 / 19.143 ms | Chimera p99 约 3.0 倍 |
| API 完成 / 错误 | 18,066 / 0 | 18,102 / 0 | 均无错误 |
| Server CPU 秒 / 交付 GiB | 1.728 | 2.406 | −28.2% |
| Client CPU 秒 / 交付 GiB | 1.834 | 1.800 | +1.9% |
| Server / Client 最大 HWM | 298.9 / 122.8 MiB | 60.9 / 104.6 MiB | Chimera Server 峰值更高 |
| 上传每连接 P10 / P50 比率 | 0.764 | 0.956 | Chimera 上传分布更偏斜 |
| 下载每连接 P10 / P50 比率 | 0.901 | 0.885 | 两者接近 |

Chimera 五个合计吞吐样本为 13.9307、13.7278、13.3778、13.8062、13.6837 Gbit/s；官方样本为 10.7200、10.6814、10.7942、10.7364、10.9392 Gbit/s。相对差值分别为 +29.95%、+28.52%、+23.93%、+28.59%、+25.09%。

## 判读和后续

本机 Q4 混合负载中，Chimera Server 的总业务吞吐更高，优势主要在下载，且每 GiB Server CPU 较低；代价是 API 尾延迟约高三倍、Server 峰值内存高约 238 MiB，并且上传慢速流相对中位流更慢。上传 P10 的绝对速率约为 Chimera 840 Mbit/s、官方 784 Mbit/s，但归一化 P10/P50 比率显示两端的连接分配形态不同。

因此目前能确认的是“给定配置下的端到端 loopback 结果”，还不能判定优势由 Server 实现本身、默认拥塞控制、调度或流量分配中的哪一项导致。后续先明确并尽可能对齐两端的拥塞控制和 pacing 行为，再针对 API 尾延迟、Server HWM 与上传公平性做本机验证；这批结果不作为 Bsy/WAN 预测，也不支持直接调整产品默认值。

## 覆盖限制

- 没有测物理 NIC/GSO/GRO 开关、外网线路、Bsy、长 RTT、丢包、低速网络或多小时稳定性。
- 没有验证不同客户端/系统平台或其他 HY2 连接池大小下的服务端交叉结果。
- 临时 runner 配置未保留入库。下一次重复该矩阵前，应把不含密钥和本机路径的 runner 编排固化到 `bench/chimera_perf/`，并记录双方实际拥塞控制协商/默认参数。
