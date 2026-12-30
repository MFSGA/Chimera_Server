# VLESS 服务端对齐记录 · 2026-12-30

本轮覆盖 VLESS 入站和运行它所需的接收、转发、管理接口。以实际目标端收到的字节、路由去向、计数变化及关闭行为作为验收依据。功能与配置边界见[配置说明](../../chimera_server_lib/src/config/README.md#vless-inbound-users)和[支持矩阵](README.md#runtime-and-control-plane-coverage-notes)。

## 基线与复现

| 角色 | 固定版本 |
| --- | --- |
| 改动前服务器 | Chimera Server `227b2613194d20d9aa7cb7f83499a90ce7e1041b` |
| 正式客户端和对照服务器 | [Xray v26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22)，`cb0b20ee851d7fd68a903756b0c6ae3cd6486349`，Go 1.27.5 |
| 源码与第二套客户端、服务器 | [Xray 主线固定快照](https://github.com/XTLS/Xray-core/tree/cfae0322b45a1b31e774499cd3acfdd1a45d5978)，Go 1.27.4。此构建也显示 26.12.22，应按提交区分 |
| 环境 | Linux x86_64，Rust 1.101.0，回环网络。IPv6 另在仅有回环的网络命名空间验证 |

正式版 Xray 可执行文件 SHA-256 为 `1c5640ac2686869b34620ced0677c46482279bd371fb290dc4bade4a5fec7fcd`。主线构建为 `82951eaed145ae91b2f0f8b2dcd8287bb82e928890ea3b723c29d106a0ec9c87`。此次单独读取参考源码，仓库的 `ref/xray-core` 指针保持原值。

## 按用户影响排序的证据

| 阶段 | 实现与对照 | 还需注意 |
| --- | --- | --- |
| 2 · Vision UDP | 在 TCP + TLS 及 TCP + REALITY 上转发 XUDP。普通 Vision 客户端对 UDP/443 的请求没有到达目标，显式采用 `xtls-rprx-vision-udp443` 后两个组合均回显 16/16。UDP/53 均回显 16/16。两个 Go 服务器结果相同。原 Chimera 在允许的两类场景均为 0/16 | 后缀只写在客户端。服务端仍用 `xtls-rprx-vision`。Vision 内部的 Mux 只准 UDP。显式 Vision 直接请求原生 UDP 会被拒绝 |
| 3 · TCP Multiplex | 普通 VLESS 复用 TCP 和 XUDP，TCP 子流独立路由、超时和计量。验证并发、同一载体上的子流结束与复用、慢写回压、ID 重用和旧帧丢弃 | 单个载体最多同时 64 个 TCP 子流，最多 1024 个会话 ID。VMess 的 TCP Mux、Reverse Mux 和 XHTTP XMUX 有各自的协议语义 |
| 6 · VLESS Encryption | 增加服务端 `vless-encryption` 能力。实测 native、xorpub、random，X25519、ML-KEM-768 和组合密钥，1-RTT 与 0-RTT，Vision、XUDP、错误密钥、错误账号、恢复、重放拒绝和填充时序。覆盖 `testseed` 继承及越界 | 默认构建启用。加密与 fallback 互斥。恢复时重新验证账号。交换阶段有单独的超时与并发上限，票据缓存有界 |
| 1 · 用户与连接 | 删除普通 VLESS 用户时，同一账号原有 TCP、TLS Vision、REALITY Vision、WS、gRPC、HTTPUpgrade、XHTTP-TLS、原生 UDP、XUDP 均停止。原版已有的连接仍可转发。重加同名用户不会使旧连接复活 | 区分账号、入站、面板授权的生命周期。删除入站还会终止未认证连接。不同代账号不能接管旧的 GlobalID |
| 4 · VLESS Route | 按传输 UUID 的第 6、7 字节（从 0 起）取得路由值。静态和动态路径验证 0 与 43981、规则缺省、空条件以及用户流量归属 | 路由提示由客户端选择。授权与计费只使用配置账号。会造成相同认证键的账号组合在发布前被拒绝 |
| 5 · 回落与 Reverse | 按 SNI、ALPN 和路径回落，覆盖 TCP、Unix、Linux 抽象地址、PROXY v1/v2 及管理接口。真实双 Bridge 同标签下删除一个账号只终止其工作连接，最后一个退出后撤销对应出口。普通匿名默认出口在此过程中保持可用 | 匹配账号后损坏的请求不会交给回落。Unix 上传 EOF 后仍可在限时内下行。Reverse 需要显式路由，首次发布等待普通出口有时限 |
| 5 · 动态接入 | 文件和 `HandlerService` 共享接收设置编译。端口组覆盖 RAW、gRPC、XHTTP、mKCP 和 XHTTP/3，第二端口冲突时整组回滚。测试 PROXY 头先于安全层、动态证书、嗅探和回读 | 管理查询不返回 TLS 私钥、证书路径、REALITY 私钥或可重用的解密密钥。重新创建监听器时需重新提供凭据 |
| 7 · 验证 | 两个 Go 构建分别作为客户端和对照服务端，另做配置、错误输入、重连和性能实验 | 成功的组合逐项记录。此轮未做真实公网、Windows 运行或生产部署验证 |

## 升级前检查

1. 检查同一入站内的 ID 和由短 ID 转换得到的 UUID。忽略第 6、7 字节后相同的账号要换用不同凭据。配置 `"vlessRoute": "0"` 表示匹配路由零，数值 `0` 表示空条件。
2. 确认管理端保有创建监听器所需的原始密钥。默认私网保护仍生效，回环验证只允许测试端口。只有可信前置代理才能向开启 PROXY 协议的端口提供来源信息。
3. 动态添加普通 Freedom 可省略发送设置或使用官方 CLI 的默认空设置。非空 `sendThrough`、`targetStrategy` 等不能在这里生效，会显式报错。计划在线删除的出口应配置唯一标签。具名出口的文件重名校验、部分管理错误码和纯空白标签与 Go 仍有差异。
4. 使用 Rust API 构造配置的调用方需核对 `RuleConfig.vless_route`、监听端口、`BindLocation::Ports` 和 `TcpSocketPolicy.tproxy` 等类型及新增字段。旧版穷举匹配和结构体字面量可能需要修改。
5. 完整限制见 [Vision 和加密](../../chimera_server_lib/src/config/README.md#vless-encryption-and-vision)、[回落](../../chimera_server_lib/src/config/README.md#vless-fallbacks)及[监听设置](../../chimera_server_lib/src/config/README.md#vless-receiver-settings)。没有将 XDRIVE、完整客户端出站、任意 TLS/REALITY 参数或所有跨平台行为计为已对齐。

## 用例选择和验证边界

默认构建的改动前后两个可执行文件均用 `cargo build --release --locked -p chimera_server_app` 构建。前者 SHA-256 为 `1df4407e905263a30ef2b4e7a08a48f36818a0d8e9c61986bfe260ed71a9a2d2`，后者为 `d0d1812ef6713d2c761725ad24b2215d5996b7a0378cc24ad230e1bb99eba756`。这是本机产物标识，不能用作其他工具链的构建要求。

常规检查采用以下命令。全功能测试的网络环境仅有 IPv4、IPv6 回环，使用隔离的 Linux 网络命名空间和连接跟踪。执行测试前丢弃该命名空间内的管理权限，分别覆盖原目标查询和无权限操作。默认测试另用普通用户环境及独立构建目录。两组均将 `XRAY_BIN` 设为正式版。

```bash
cargo fmt --all -- --check
git diff --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
RUST_TEST_THREADS=3 cargo test --locked
RUST_TEST_THREADS=3 REQUIRE_VLESS_IPV6=1 REQUIRE_HUB_IPV6_OVERLAY=1 \
  cargo test --workspace --all-features --locked --offline
```

精简组合执行 `cargo check --locked -p <包名> --no-default-features`，再按下表每一项单独传 `--features`。无功能配置也计入组合数。

| 包 | 开启的功能组 |
| --- | --- |
| `chimera_server_app` | 空、`minimal-vless-core`、`minimal-vless`、`minimal-vless-tls`、`minimal-vless-reality`、`vless-encryption`、`vless-reverse`、`vless-reverse-tls`、`vless-reverse-reality`、`full-performance`、`full-core` |
| `chimera_server_lib` | 空、`api`、`api,vless`、`vless,grpc_transport`、`vless-encryption,vless-reverse,ws,vless,api` |

以下命令展示互通测试的实际筛选条件。先在工作区生成测试程序，再从 Cargo 输出取得路径，各执行两轮。先后将 `XRAY_BIN` 设为正式版和固定主线构建。将 `CHIMERA_BIN` 设为本轮默认 Release，环境需要 OpenSSL 及可用的 IPv4、IPv6 回环。指定严格标志后，缺少 IPv6 将报错。

```bash
set -eu
cargo test --locked --offline --workspace --all-features --no-run >bins.log 2>&1
export REQUIRE_VLESS_IPV6=1 REQUIRE_HUB_IPV6_OVERLAY=1
runtest() {
  tbin=$(sed -nE "s@.*Executable tests/${1}.rs \\(([^)]+)\\)@\\1@p" bins.log | tail -1)
  test -x "$tbin"
  shift
  "$tbin" --test-threads=1 --nocapture "$@"
}
for xr in "$XRAY_STABLE" "$XRAY_MAIN"; do
  export XRAY_BIN="$xr"
  runtest reality_vision_matrix_e2e --include-ignored
  runtest reality_vision_negative_e2e --include-ignored
  runtest vless_invalid_command_xray_e2e --include-ignored
  runtest grpc_xray_compat_e2e --include-ignored
  runtest vless_reverse_xray_e2e --ignored
  runtest xray_client_proxy_e2e --ignored vless vision reality xhttp \
    through_chimera_grpc through_chimera_httpupgrade xudp \
    route_only_sniffed_domain native_routing_user_domain --skip hysteria
done
```

部分测试使用编译时记录的 `CARGO_BIN_EXE_chimera_server_app`。仅设置 `CHIMERA_BIN` 无法替换它们。本轮额外在独立挂载命名空间内，把前五组的 Cargo 测试服务器路径映射到同一默认 Release，以 SHA-256 确认文件后重跑。该过程不改变外部构建目录。对照用例仍使用 Xray 服务端。

| 检查 | 结果 |
| --- | --- |
| 格式、diff、Clippy | 通过。依赖和清单仍有既有警告 |
| 默认工作区 | 2,033 通过，0 失败，151 忽略 |
| 全功能工作区 | 2,094 通过，0 失败，155 忽略 |
| 精简构建与面板 | 16 个构建组合通过。另用 `cargo test --locked -p chimera_server_lib --lib --no-default-features --features api,vless,freedom-default-policy -- managed_vless_removal_receipt removal_receipt_tracks --test-threads=1` 通过 2 项 |
| 两版 Xray 的六组专项用例 | 每版依次为 17、10、1、19、6、55，合计 216 次通过。前五组额外用默认 Release 复核 106 次通过。两组有重叠 |
| TCP Multiplex 回压 | 另以两版客户端各重复 12 次 `runtest xray_client_proxy_e2e --ignored xray_client_vless_tcp_multiplex`，24 次均通过 |
| 文件 Route 和动态入站 | 官方客户端、3 个服务器，每个入口各 28 种组合，其中 17 种含加密。静态 84/84、动态 84/84。另对原版、候选和两个 Go 端测 UDP/53、UDP/443 及删除用户后的目标收包情况 |

常规测试含重复项和非 VLESS 用例，忽略的项目未计入通过数。仅专项选择的忽略用例另行执行。删除用户的 TCP 实验中，改动前后都拒绝新认证。原版旧连接仍能再回显 5 字节，双向计数从 5 增至 10。候选和两个 Go 版本均收到 EOF，双向计数停在 5。原生 UDP 和 XUDP 使用目标端实际收包确认。

## 性能复测

机器为 AMD Ryzen 7 5800，Linux 6.18.35 x86_64。仅测本机 IPv4 回环。服务端固定使用逻辑 CPU 2、3，Go 使用 `GOMAXPROCS=2`，Chimera 设置 `TOKIO_WORKER_THREADS=2`。客户端使用 4–7，回显端和负载工具使用 0、1、8、9。各端同一时刻只有一个普通用户，启用空闲的 HandlerService，目标只允许指定本机测试端口。保持默认编译功能，未跳过认证或字节验证。

每个格子的绝对值为该实现各轮的中位数。相对变化为每轮先用候选值除以对照值再减一，最后取中位数。它与两个中位数直接相除有差别。正数表示数值增加，延迟和 CPU 增加对使用者不利。每组单独创建网络命名空间，避免上一组遗留的连接占用端口。没有将预热或中断时未完成的组纳入正式数据。

### 直连普通 VLESS TCP

发送标准 VLESS 请求和 128 字节数据，每次新建连接，校验响应头和逐字节回显。每轮都测三个服务端，轮换全部六种顺序。1 并发每端 12 轮，每轮预热 128 次再测 2,000 次。16 并发每端 24 轮，每轮预热 512 次再测 6,000 次。正式计数共 504,000 次，全部通过。

| 并发 | 原版 / 新版 / Go 每秒请求 | 原版 / 新版 / Go 的 P99（微秒） | 新版相对原版每秒请求 | 新版相对 Go 每秒请求 |
| --- | --- | --- | --- | --- |
| 1 | 6,411 / 6,295 / 4,695 | 229 / 228 / 499 | −3.75%，5/12 轮更快 | +29.34%，12/12 轮更快 |
| 16 | 17,322 / 17,948 / 11,544 | 1,995 / 1,997 / 5,540 | +1.17%，15/24 轮更快 | +51.13%，24/24 轮更快 |

单并发保留小幅变慢的信号。以进程总 CPU 时间除以预热和正式请求总数，单并发每次从 119.7 增至 122.4 微秒，16 并发从 79.3 降至 76.3 微秒。P99 配对变化分别为 +5.75% 和 +4.00%。最初在共享回环做的 12 轮短测每轮只有 1,000 次，16 并发每秒请求的中位数低 3.62%，P99 中位数高 11.01%。扩大样本并隔离网络后未复现同等幅度的下降，不能由此推断所有负载都没有性能成本。

开发中还发现一项可独立验证的开销。为监听器再包一层异步取消时，`ConnectionTaskOwner` 交给任务跟踪器的最大 Future 字段从 36,840 增至 74,040 字节。将服务停止和监听器撤销放入同一个 `select!` 后降至 37,024 字节。在该阶段的 12 对短测中，合并取消分支相对嵌套版本每秒请求的配对中位数提高 11.18%。这是中间版本间对比，不是相对 master 的增益。尺寸使用 `RUSTC_BOOTSTRAP=1 CARGO_INCREMENTAL=0 cargo rustc --locked -p chimera_server_lib --lib -- -Zprint-type-sizes` 观察，不能等同于常驻内存。

### 官方 Xray 客户端转发

通过本地 SOCKS5 进入官方客户端，按协议连接被测服务器，再到回显目标。每个实现 6 轮。三端共有的能力使用全部六种顺序，原版缺少的能力只比较新版与官方 Go 服务器，两端分别先跑 3 次。TCP 先用 16 并发测 128 字节短连接，再以 8 并发测每流每方向 64 MiB，普通 TCP 为 128 MiB。普通 TCP 每轮 6,000 次短连接，Multiplex 为 2,048 次，1-RTT 加密与加密 Vision 各 256 次，其余 1,536 次。每组预热 512 次。大流量按相同墙钟区间计算单方向有效载荷，包含连接建立时间。Vision 的目标是普通回显，没有使用内层应用 TLS 直通。

UDP 测试使用 8 个 SOCKS5 关联。每个关联收到上一包的回显后才发下一包，检查来源、端口、序号及完整内容。每组预热 256 包，再分别回显 8,192 个 128 字节包及 8,192 个 1,200 字节包。这是受往返时延影响的回显速率。

下表前三个指标各列的三个值均按 **原版 / 新版 / Go** 排列。空缺表示原版未提供相应能力。最后两列为配对变化。恢复类用例开启 60 秒票据并预热，没有逐请求统计票据命中情况。TCP Multiplex 由客户端设置 `settings.multiplex.maxInnerConns=8`。

#### TCP

| 组合 | 短连接次数/秒 | 128 字节 P99（毫秒） | 每方向 Gbit/s | 相对原版，短 / 长 | 相对 Go，短 / 长 |
| --- | --- | --- | --- | --- | --- |
| 普通 TCP | 13,733 / 14,203 / 8,390 | 2.77 / 2.89 / 11.10 | 14.40 / 13.89 / 14.22 | +6.8% / -1.7% | +68.4% / -8.1% |
| TCP Multiplex | — / 12,584 / 10,849 | — / 4.22 / 5.36 | — / 5.58 / 6.55 | — | +15.5% / -16.5% |
| TLS Vision | 3,689 / 3,144 / 2,627 | 9.37 / 11.61 / 26.26 | 6.40 / 6.35 / 7.60 | -14.7% / -2.5% | +38.4% / -18.3% |
| REALITY Vision | 2,890 / 2,250 / 1,638 | 11.59 / 18.83 / 25.10 | 6.02 / 6.27 / 6.35 | -26.6% / +3.1% | +31.1% / +3.8% |
| Encryption 1-RTT | — / 195 / 210 | — / 111.91 / 111.39 | — / 5.34 / 5.58 | — | -2.0% / +1.0% |
| Encryption 恢复 | — / 7,444 / 5,296 | — / 5.08 / 22.19 | — / 7.15 / 7.04 | — | +37.1% / +1.2% |
| ML-KEM 配置恢复 | — / 9,043 / 5,293 | — / 3.86 / 18.58 | — / 7.36 / 7.90 | — | +70.7% / -9.8% |
| Encryption + Multiplex | — / 12,215 / 9,355 | — / 1.73 / 5.78 | — / 3.33 / 4.01 | — | +20.8% / -17.3% |
| Encryption + Vision | — / 212 / 202 | — / 111.55 / 111.65 | — / 7.02 / 7.91 | — | +0.4% / -10.8% |

9 种组合共 126 组测量，249,312 次短连接及 1,008 条大流量连接均按完整长度回显，大流量每方向 72 GiB。普通和加密 Multiplex 的长传每次都比 Go 消耗更多服务端 CPU，配对变化分别为 +63.8% 和 +23.5%。普通 Multiplex 的长传在六轮中均较慢。当前证据能确认开销存在，尚不足以断定是复制、调度或某个队列造成。

#### XUDP

| 组合 | 128 字节包/秒 | 128 字节 P99（毫秒） | 1,200 字节包/秒 | 相对原版，128 / 1,200 字节 | 相对 Go，128 / 1,200 字节 |
| --- | --- | --- | --- | --- | --- |
| 普通 XUDP | 91,851 / 88,264 / 57,869 | 0.17 / 0.17 / 0.45 | 88,513 / 83,849 / 57,172 | -3.1% / -2.5% | +52.9% / +49.7% |
| TLS Vision XUDP | — / 53,062 / 37,711 | — / 0.49 / 1.47 | — / 51,387 / 29,788 | — | +42.2% / +47.3% |
| REALITY Vision XUDP | — / 54,143 / 32,917 | — / 0.46 / 1.92 | — / 53,636 / 32,063 | — | +61.1% / +63.9% |
| Encryption XUDP | — / 44,002 / 36,199 | — / 0.13 / 0.29 | — / 44,039 / 34,985 | — | +24.2% / +28.6% |

4 种 UDP 组合的 54 组测量共收到 884,736 个正确回显，两个规格各 442,368 个。所有 180 组 TCP 和 UDP 测量均检查了预热是否完整，各自网络命名空间的 `ListenDrops`、`ListenOverflows`、`TCPTimeWaitOverflow` 均无增量。每组启动时 `TIME_WAIT` 为零。正式统计只含完整组，保留了一次中断前的 6 个普通 TCP 格子供追溯，未补齐或混算。

测量时固定程序所在的 CPU，主机上仍有其他进程。进程 CPU 由 Linux 计数器差值估算，短连接计入 1.35 秒收尾，长传记录到负载程序退出。RSS 和文件描述符约每 20 毫秒采样。每轮服务端和客户端重启，一轮内从预热到长传共用同一进程。回环结果不能直接换算公网性能，短时波动可能改变排名。

### Vision 短连接复核

初次对照后，仅保留原版和新版 Chimera 服务端，客户端仍为同一批官方稳定版程序。沿用相同的 16 并发、512 次预热、1,536 次短连接及 8 流每流每方向 64 MiB 的回显设计。两个版本交替先开始，各组合再做 12 对，不与初测取平均。两次都记录了请求、延迟、服务端进程 CPU 和大流量结果。

| 组合 | 轮数 | 短连接次数/秒变化 | 新版更快的轮数 | 短连接 P99 变化 | 每请求 CPU 变化 | 大流量吞吐变化 |
| --- | --- | --- | --- | --- | --- | --- |
| TLS Vision，三端 | 6 | -14.74% | 2/6 | +26.80% | +1.35% | -2.50% |
| TLS Vision，两端复核 | 12 | -1.32% | 5/12 | +2.63% | +0.00% | +0.83% |
| REALITY Vision，三端 | 6 | -26.65% | 0/6 | +62.09% | +12.77% | +3.13% |
| REALITY Vision，两端复核 | 12 | +1.72% | 7/12 | -2.95% | +0.00% | +1.15% |

两端复核的 48 组均通过，另计 73,728 次短连接和每方向 24 GiB 长传。TLS 和 REALITY 的初次短连接回退均未在交替复核中稳定复现。初测中 REALITY 的每请求 CPU 用时六轮都上升，复核时中位变化为零。复核更改了版本排列和运行时段，不能证明是某个函数、客户端、主机负载或三端轮换造成了差距。保留两次记录，不能据此保证生产环境没有回退。

### 加密 XUDP 首包和超时

为判断 1-RTT 首包延迟是否来自转发，保持同一网络、客户端、服务端和负载，在两端更换填充配置。每项各运行 80 组，每组 8 个新关联，每关联 2 个 1,200 字节包。首包取 640 个首包的中位数，后续包取各组 P50 的中位数。两端都按每项 1,280 次回显校验，同时检查目标接收记录。

| 填充条件 | 新版首包（毫秒） | Go 首包（毫秒） | 新版后续（微秒） | Go 后续（微秒） |
| --- | --- | --- | --- | --- |
| 默认 | 71.467 | 71.516 | 151 | 175 |
| 单段 | 1.741 | 2.313 | 246 | 235 |
| 两段，间隔 1 毫秒 | 3.215 | 2.790 | 191 | 238 |
| 两段，间隔 50 毫秒 | 52.312 | 52.036 | 187 | 239 |

[Go 的默认填充参数](https://github.com/XTLS/Xray-core/blob/cfae0322b45a1b31e774499cd3acfdd1a45d5978/proxy/vless/encryption/common.go#L259-L263)与 [Rust 的实现](../../chimera_vless_wire/src/encryption/config.rs#L170)均包含随机间隔。两边首包随填充间隔一起变化，说明默认握手时序对首包影响很大。诊断没有改变产品默认配置，也不能用这组毫秒级延迟解释秒级超时。

早期小样本里，旧候选和 Go 对照各有一次加密 UDP 读超时。对应关联在失败后中止，两次记录均为完成 56/64 个请求。不能把余下 8 个请求都认定为实际丢包。

最终又在默认填充下做了 40 对客户端与服务端重启。每端各 960 个关联，6,400 个请求均正确回显，目标记录的序号和字节数一致。冷启动首包中位数为新版 68.924 毫秒、Go 66.371 毫秒。这些验证没有复现早期超时，其根因和消失条件尚未确定。

## 交付范围

本轮仅覆盖文中列出的 VLESS 服务端能力。运行验证使用 Linux 本机，尚未执行 Windows、真实广域网、线上升级或远端 CI。独立审查已按实现阶段进行。协议、身份、加密和管理面校验有兼容风险，`LESSONS.md` 的修改仍需维护者审核。此记录不代表发布批准。

本地另附 `VLESS-bench-20261230.zip`。包内有测试源程序、命令、二进制哈希、逐轮计数和结果校验脚本，不含服务器二进制、运行配置、私钥或原始服务日志。进入包内的 `perf` 目录可以直接读取已完成的数据。

```bash
python3 summarize.py
python3 summarize.py runs/recheck-vision runs/recheck-reality
python3 directns.py --read --out runs/isolated-16
python3 directns.py --read --out runs/isolated-1
python3 tables.py
python3 timings.py
python3 check_traces.py
```
