# Engineering Lessons — Chimera Server

此文件是 AI 与维护者共用的**可验证经验库**，不是架构替代品、缺陷清单或自动调整权限的依据。

- 开始任何行为变更前检索与受影响模块相关的 Lessons；没有相关条目时按 `AGENTS.md` 工作即可。
- 只记录**有证据的已发生问题**。未解决问题、猜测、待验证方案归入 Issue / 设计文档，不能冒充已确认根因。
- 新条目要求：日期、对应 Issue/PR/commit/CI、复现/影响、根因、预防措施、可执行的回归验证、状态。
- 不粘贴密码、密钥、认证负载、完整运行配置、私人数据；日志先脱敏。
- 重复问题可提议强化 `docs/ai-development-governance.md` 或 `AGENTS.md`，但**修改制度需要维护者审查**，不能以 AI 复盘直接放宽 CI。
- 不从过往提交次数推断已通过测试，不把没跑的 ignored 用例当已验证。

## 索引

| ID | 日期 | 模块 | 问题 | 状态 | 证据 |
| --- | --- | --- | --- | --- | --- |
| LESSON-20270102-001 | 2027-01-02 | Tsubasa UDP | 单工作线程下部分流等待过久 | 本地回归通过 | `a82426c`，见下方 1,024 流复测 |
| LESSON-20270101-002 | 2027-01-01 | Tsubasa UDP | 同时建流时出现重置或首包无回显 | 本地回归通过 | `d0960b1`，见下方 512 流复测 |
| LESSON-20270101-001 | 2027-01-01 | 精简特性测试 | 测试输入在到达目标断言前就被拒绝 | 本地回归通过 | `1c8b525`，见下方两组库测试 |
| LESSON-20261230-001 | 2026-12-30 | Lifecycle | 共用地址导致无关用户断线 | 本地验证通过 | `e56992e`，见受管会话回归 |
| LESSON-20261229-001 | 2026-12-29 | Python 压测 | 截断回包被计为完整下载 | 本地回归通过 | `6c154a57`，见下方复现及 `bench/test_proxy_io.py` |
| LESSON-20261228-001 | 2026-12-28 | XHTTP / TCP | 上传 EOF 导致活跃下行被截断 | 本地回环验证通过 | `6c154a57` 与 Go Xray 26.12.22 对照 |
| LESSON-20261226-002 | 2026-12-26 | Freedom / VLESS | 别名被忽略导致策略和认证偏差，错误回显配置值 | 本地回环验证通过 | `ebb0086` 与 Go Xray 26.12.22 对照 |
| LESSON-20261226-003 | 2026-12-26 | QUIC UDP / VLESS | 出站规则与入站用户校验须覆盖所有适配器 | 本地回环回归 | `34de33f` 与 Go Xray 26.12.22 对照 |
| LESSON-20261225-001 | 2026-12-25 | CI / Rust | 本地旧工具链漏检了格式和 Clippy 问题 | Rust 1.101.0 本地检查通过 | [CI 51688691518](https://github.com/MFSGA/Chimera_Server/actions/runs/51688691518/job/159781511757) |
| LESSON-20261223-001 | 2026-12-23 | CI | GitHub 阻止公开仓库的 pull_request_target 触发，任务数为零 | 已改用无权限通知和默认分支复核，待线上事件验证 | [运行 51273544246](https://github.com/MFSGA/Chimera_Server/actions/runs/51273544246)，执行 `python3 .github/scripts/auto_merge_after_ci.py --self-test`，再检查 Dependabot PR 的通知与同 SHA CI |
| LESSON-20261211-003 | 2026-12-11 | Test / Performance | 探针将已测得的 API 超时当成测试执行失败，跳过完整汇总 | 十格数据已恢复并验证；临时 runner 需修正完成状态语义 | Q4/Q8 的 10 格、精确吞吐字节和全部 API 结果已持久化；Q8 有 1 次 timeout；runner 在结束后因零错误断言退出 1，独立分析器据保留数据生成并验证汇总 |
| LESSON-20261211-002 | 2026-12-11 | Test / Performance | 1,000 流吞吐汇总把可变批次数和上中位数当作可比速率 | 固定工作量复测完成；初始筛查已排除 | 初筛 cell 的方向批次数为 1 或 2；双批 cell 的 `upload_median_mbps` 选中 6.496 Gbit/s，而总字节数/完整方向时长为 4.395 Gbit/s；固定两批/方向、共同窗口除总字节的五对复测见性能报告 |
| LESSON-20261211-001 | 2026-12-11 | Test / Performance | Q4 五轮配对 runner 只运行了一格/变体 | 已修复并复验；少采样结果已排除 | 旧 summary 实有 2 格而非 10 格；新的配对摘要验证器拒绝该结果，三批修正后的 10 格结果通过 |
| LESSON-20261209-001 | 2026-12-09 | Security / Diagnostics | 本地 HY2 压测配置检查输出了测试认证值 | 已轮换临时凭据；未写入仓库 | 临时配置字段检查曾输出完整 `settings` 对象；随后轮换认证值，路径白名单检查和配置校验通过 |
| LESSON-20261203-005 | 2026-12-03 | Test / Platform | Windows 测试构建缺少父模块函数路径限定 | 修复并通过跨平台 CI 复验 | PR run 47134542936 的 Windows `cargo test --workspace --all-features --locked` 报 E0425；修正后 run 47136741608 Windows tests 通过 |
| LESSON-20261203-004 | 2026-12-03 | Lifecycle / Shutdown | 零连接宽限期让协作式服务清理立即超时 | 本地修复和回归通过；待维护者审阅 | 修复前零宽限期的协作式 TUN owner 清理返回 TimedOut；分离清理 allowance 后同一测试通过 |
| LESSON-20261203-003 | 2026-12-03 | Shadowsocks / Diagnostics | Base64 解码错误暴露无效凭据字节及偏移 | 本地修复和回归通过；待维护者审阅 | 测试输入 `QUJD$` 的解码错误包含字节值 `36` 和偏移 `4`；配置错误回归现不包含该信息 |
| LESSON-20261203-002 | 2026-12-03 | Feature / Listener | mKCP 未编译时，直接构造的 XHTTP/gRPC 配置绕过末尾的 transport 检查 | 本地修复和精简组合回归通过；待维护者审阅 | 本轮工作树修复前两个监听器反例均启动成功；将 capability 检查移至分发前后，同一测试 2 passed |
| LESSON-20261203-001 | 2026-12-03 | Feature / REALITY | REALITY 单 feature 漏启用其 VLESS handler 依赖 | 修复后单 feature 检查通过 | 初次 `cargo check --locked -p chimera_server_lib --no-default-features --features reality` 因缺少 `VlessFallback`、`VlessUser` 和 VLESS handler 编译失败；显式声明依赖后同一检查通过 |
| LESSON-20261202-003 | 2026-12-02 | Feature / REALITY | Reality feature 借用 rustls feature unification 选择 aws-lc-rs backend | 独立配置 crate 测试通过 | 初次 `cargo test -p chimera_server_config --locked` 失败，显式 feature 修复后 33 tests 通过 |
| LESSON-20261202-002 | 2026-12-02 | Lifecycle / MCP | listener owner 停止后已升级 WebSocket 仍存活 | 本地修复、连接关闭测试和跨平台 CI 通过 | [CI run 46866982451](https://github.com/MFSGA/Chimera_Server/actions/runs/46866982451)，本地 owner abort 复现和回归测试 |
| LESSON-20261202-001 | 2026-12-02 | Test / VLESS | 错误 UUID 互通测试缺少可达性对照，正确 UUID 也可能误报通过 | 修正后真实客户端与反向对照通过 | 本地 Xray 26.9.9 受控 UUID 替换 |
| LESSON-20261201-002 | 2026-12-01 | Feature / 管理 API | 管理 API 与单独协议组合的条件编译错位 | 本地精简构建、测试和限定 Xray 互通通过；最终提交 CI 通过 | [基线 e184f48](https://github.com/MFSGA/Chimera_Server/commit/e184f487a5129d5e3e5d1fc0932c209af6b69d28)，[最终提交 CI](https://github.com/MFSGA/Chimera_Server/actions/runs/46782193226) |
| LESSON-20261201-001 | 2026-12-01 | Feature | TUIC 单 feature 构建缺少其调用的出站函数 | 本地单 feature 编译通过；最终提交 CI 通过 | [基线 1c11c75](https://github.com/MFSGA/Chimera_Server/commit/1c11c75c2b63fbafaa85bae1cef9f401f6efd1c6)，[最终提交 CI](https://github.com/MFSGA/Chimera_Server/actions/runs/46743111648) |
| LESSON-20261026-006 | 2026-10-26 | Workflow | 分支刷新用 PR 列表中不存在的 `changed_files` 字段，导致静默跳过 | Fix and CI verified; no sibling PR remained for live refresh | [candidate CI 40357296127](https://github.com/MFSGA/Chimera_Server/actions/runs/40357296127), [PR #33 CI 40358997828](https://github.com/MFSGA/Chimera_Server/actions/runs/40358997828), [auto-merge and refresh 40360401512](https://github.com/MFSGA/Chimera_Server/actions/runs/40360401512), [merged PR #33](https://github.com/MFSGA/Chimera_Server/pull/33) |
| LESSON-20261026-005 | 2026-10-26 | Workflow | 非必需检查失败阻止必需 CI 全绿的依赖 PR 自动合并 | Verified | [PR #57 CI run 40350145110](https://github.com/MFSGA/Chimera_Server/actions/runs/40350145110), [auto-merge run 40351798054](https://github.com/MFSGA/Chimera_Server/actions/runs/40351798054), [merged PR #57](https://github.com/MFSGA/Chimera_Server/pull/57) |
| LESSON-20261026-004 | 2026-10-26 | Workflow | 合法的 `- uses: owner/action@SHA` 行未通过 Actions 依赖范围检查 | Verified | [PR #57 CI run 40350145110](https://github.com/MFSGA/Chimera_Server/actions/runs/40350145110), [auto-merge run 40351798054](https://github.com/MFSGA/Chimera_Server/actions/runs/40351798054), [merged PR #57](https://github.com/MFSGA/Chimera_Server/pull/57) |
| LESSON-20261026-003 | 2026-10-26 | Workflow | Dependabot PR 合并后，其余 PR 分支没有刷新 | Trigger and post-merge job verified; sibling branch update needs a later multi-PR run | [Merged PR #57](https://github.com/MFSGA/Chimera_Server/pull/57), [refresh workflow run 40351798054](https://github.com/MFSGA/Chimera_Server/actions/runs/40351798054), [latest refresh run 40360401512](https://github.com/MFSGA/Chimera_Server/actions/runs/40360401512) |
| LESSON-20261026-001 | 2026-10-26 | Release/Workflow | 发布候选没有生成 master 分支保护要求的 Required checks | Push path verified; `ADMIN_PAT` scope pending | [Failed release run 40269089545](https://github.com/MFSGA/Chimera_Server/actions/runs/40269089545), [candidate CI run 40275048242](https://github.com/MFSGA/Chimera_Server/actions/runs/40275048242) |
| LESSON-20261026-002 | 2026-10-26 | Release/Workflow | 发布候选推送仍使用只读 checkout 凭据 | Local fix and static checks passed; remote push pending | [Failed release run 40286277675](https://github.com/MFSGA/Chimera_Server/actions/runs/40286277675) |
| LESSON-20261023-001 | 2026-10-23 | Workflow | 自动合并首次预检未重试暂时不完整的 CI job 列表 | Verified | [CI run 39916929938](https://github.com/MFSGA/Chimera_Server/actions/runs/39916929938), [auto-merge run 39917597051, attempts 1–2](https://github.com/MFSGA/Chimera_Server/actions/runs/39917597051), [merged PR #31](https://github.com/MFSGA/Chimera_Server/pull/31), [fix CI run 39919191799](https://github.com/MFSGA/Chimera_Server/actions/runs/39919191799) |
| LESSON-20261017-001 | 2026-10-17 | Test/Workflow | Xray smoke test 依赖被忽略的本地证书 | Verified | [Failed run 39077494361](https://github.com/MFSGA/Chimera_Server/actions/runs/39077494361), [passing rerun 39078597338](https://github.com/MFSGA/Chimera_Server/actions/runs/39078597338) |
| LESSON-20261017-002 | 2026-10-17 | Test/Workflow | Xray smoke 的 loopback echo 目标被 Freedom 私网默认规则拒绝 | Verified | [Local reproduction log](/tmp/chimera-xray-client-vless-tcp-none-149849-1792278770553/chimera.stderr.log), [passing rerun 39078597338](https://github.com/MFSGA/Chimera_Server/actions/runs/39078597338) |
| LESSON-20261016-001 | 2026-10-16 | Workflow | 自动合并范围误设为所有同仓 PR | Mitigated locally; corrective CI pending | [Overbroad policy commit 4bbe716](https://github.com/MFSGA/Chimera_Server/commit/4bbe71611aaf332fda0d93d7044e2d6fa0c90c98) |
| LESSON-20261015-001 | 2026-10-15 | Workflow | 自动合并预检把 Actions jobs 响应误判为列表 | Pushed; remote verification pending | [Auto-merge run 38738346030](https://github.com/MFSGA/Chimera_Server/actions/runs/38738346030) |

## 记录模板（复制后填写；不要将空白模板当作事故记录）

```markdown
### LESSON-YYYYMMDD-001: 简明标题
- 发现日期（UTC）：
- 分类：Protocol / Security / Lifecycle / Config / Platform / CI / Workflow / Release
- 严重度：Critical / High / Medium / Low
- 状态：Open / Mitigated / Verified
- 证据：Issue / PR / commit / CI 运行链接或本地复现记录
- 影响范围：协议×传输×安全×TCP/UDP / feature / 平台（若适用）
- 观察到的失败：预期行为 / 实际行为
- 根本原因：由什么证据支持？仍有什么不确定性？
- 修复措施：变更路径或提交
- 预防措施：规范、测试、静态检查、审查清单
- 回归验证：命令、环境、Xray/client 版本、结果
- 重复事件：关联到其他独立事故（若有）
- 是否提议升级为强制规则：是 / 否；审批链接
```

## 已确认经验

### LESSON-20261228-001 上传 EOF 后仍需处理下行活动与取消

- 2026-12-28 UTC，Protocol / Lifecycle，High。Linux 本机 VLESS + XHTTP / TLS / H2 stream-one。
- 在 `6c154a57` 上补充 `xhttp_half_close_e2e` 用例后，目标写侧在干净 END_STREAM 后过早关闭，128 KiB 慢响应未传完。原有等待 FIN 的目标只验证了空响应。
- 请求 EOF 触发响应取消。单独保留响应和目标连接后，单向计时仍会在有进度时直接返回部分结果。仅调整读取容量无法修复。
- 修复将上传 EOF、响应取消和最终关闭分开，单向计时按周期核对活动序号。目标先发 FIN 时也需保留上传，否则客户端遇到 InactiveStreamId。仅在客户端流出错时取消响应，本地上传管道关闭时仍应排空已缓存的响应。回归覆盖两侧先后结束、收到重置、零超时和无活动回收。
- 用 `XRAY_BIN` 指向官方 Go Xray 26.12.22，运行 `cargo test --locked -p chimera_server_app --test xhttp_half_close_e2e -- --test-threads=1`，4 项通过。`cargo test --locked -p chimera_server_lib --lib session::policy_stream::tests` 覆盖双向计时边界。本记录不变更治理规则。

### LESSON-20261211-003: API 错误数不能让已完成测量丢失汇总
- 发现日期（UTC）：2026-12-11
- 分类：Test / Performance
- 严重度：Low
- 状态：Q4/Q8 数据已从逐格记录恢复并复验；一次性 runner 的最终断言问题已识别。
- 证据：产品 Client Q4/Q8 runner 持久化了 10/10 格和全部逐格 API 结果，其中 Q8 有 1 次 `TimeoutError`；数据汇总循环随后因 `any(row['api_loaded']['errors'])` 抛错退出，未生成汇总文件。保留数据经独立分析器验证后生成 [Q4/Q8 report](bench/chimera_perf/results/HY2_PRODUCT_CLIENT_Q4_Q8_C1000_2026-12-11.md)。
- 影响范围：性能结果的完整性与错误率解释；没有发现产品转发或协议行为受测试脚本退出状态影响。
- 观察到的失败：预期十格完成后总能写出汇总；实际测量格和请求结果已全部保存，但一次观测到的 API timeout 被当成禁止汇总的测试执行失败。
- 根本原因：临时 runner 将“测量是否完整”和“性能质量是否满足零错误”合并成一个最终断言；未把 timeout 作为数据结果写入 summary。
- 修复措施：使用独立离线分析器基于十格持久化数据生成摘要，保留 timeout 数量及其请求延迟；Q4/Q8 比较报告明确注明原 runner 的 exit 1 来自该最终断言。
- 预防措施：性能 runner 应在所有样本结束后先持久化完整 summary；再将 API 错误数作为结果字段和独立质量结论。延迟分位数应说明是否包含失败请求。
- 回归验证：`python3 -m py_compile /tmp/chimera-hy2-product-client-q4-q8-c1000-analyze-20261211.py` 与该 analyzer 执行均通过；校验 10 格、5 格/池、固定 Server、完整预检、精确字节数和全部 API 结果，并报告 Q4 0 错误、Q8 1 timeout。
- 重复事件：与 LESSON-20261211-001 和 LESSON-20261211-002 有关，但本次是结果质量门误用导致不写 summary，不是样本数量或吞吐公式错误。
- 是否提议升级为强制规则：否；已在本次结果分析和报告中区分测量完整性与性能错误率。

### LESSON-20261211-002: 1,000 流测试把可变批次数和上中位数当作可比速率
- 发现日期（UTC）：2026-12-11
- 分类：Test / Performance
- 严重度：Low
- 状态：已修正测量口径并复验；初始 1,000 流筛查结果未用于结论。
- 证据：初筛 `baseline-server-r1-Q4-B` 上传方向完成两批，JSON 汇总选择上中位数 `6.496 Gbit/s`；该方向总字节数 `67,108,864,000` 除以完整测量时长 `122.194 s` 为 `4.395 Gbit/s`。其他 cell 可能只完成一批。固定两批/方向的十格配对结果、逐批记录和共同窗口定义见 [Q4 sent-packet-history report](bench/chimera_perf/results/HY2_SENT_PACKET_HISTORY_Q4_2026-12-11.md)。
- 影响范围：性能数据和优化决策；没有发现 Server 或 Client 转发行为受影响。
- 观察到的失败：预期比较相同的全双工业务工作量，实际每个方向完成的传输批次数可能不同；偶数样本的 nearest-rank 中位数又选中较高速率，且两个方向使用各自不同的时间窗，导致相加值不是完整测试窗口的业务吞吐。
- 根本原因：生成器的 `--duration-secs` 是最短测量时长，未在时限边界中断当前批次；循环会整批运行至最少批次数和时长均满足。生成器汇总用 nearest-rank median，而临时 runner 直接相加两个方向各自的中位数。
- 修复措施：固定每方向恰好两批、逐格校验精确字节数；主吞吐指标改为同一 API 测试墙钟区间内两方向成功字节之和除以共同 elapsed；保留每批速率并将旧筛查标记为排除。
- 预防措施：方向批次数不固定时，不比较单方向 run median 或其和；全双工主指标必须使用同一时间窗。需要限时采样时，使用能在共同截止时刻停止并计量实际传输字节的持续流量发生器。
- 回归验证：临时 runner `python3 /tmp/chimera-hy2-sent-history-c1000-fixedpair-retry2-20261211.py` 成功完成 10/10 格；每方向均为 1,000 条流、64,000 MiB，API 错误为 0；`python3 -m py_compile` 通过。数值与限制见上述性能报告。
- 重复事件：相关但不同于 LESSON-20261211-001 的配对 runner 样本数量错误；两者均表明需校验最终数据而不能相信计划标签。
- 是否提议升级为强制规则：否；修正后的记录、固定工作量和报告口径已经落实。

### LESSON-20261211-001: Q4 五轮配对 runner 只运行了一格/变体
- 发现日期（UTC）：2026-12-11
- 分类：Test / Performance
- 严重度：Low
- 状态：已修复并复验；少采样结果已排除。
- 证据：HY2 sent-packet-history 临时汇总文件报告 `cell_count=2`、baseline 与 candidate 各 `n=1`，虽然 runner 名称和轮次字段声称执行了五对。新的结果验证器对该两格摘要返回错误 `expected exactly 10 completed cells`；三批修正后的摘要均有十格且通过验证。
- 影响范围：性能结论的样本量与统计判断；没有发现应用转发、配置或协议行为受影响。
- 观察到的失败：预期执行 5 对（10 格），实际只执行一格 baseline 和一格 candidate，样本不足以支持重复性结论。
- 根本原因：临时 runner 只在 `sample_plan` 中放入两个 tuple，并把轮次数字 `5` 当成执行次数；主循环对每个 tuple 只运行一次。原断言只是重述这两个 tuple，没有验证最终单元数。
- 修复措施：展开成十个显式交错单元，并增加逐变体数量与完整结果校验；新增 `bench/chimera_perf/validate_paired_q4.py`，拒绝缺样本、校验失败、API 错误和无效二进制摘要。
- 预防措施：解读或发布 Q4 配对性能结果前，先对每批摘要运行配对结果验证器；不根据轮次标签推断实际样本数。
- 回归验证：`python3 -m py_compile bench/chimera_perf/validate_paired_q4.py`、`python3 bench/chimera_perf/validate_paired_q4.py --self-test` 通过；三批各 10 格摘要验证通过；旧的两格摘要被验证器拒绝。数值与限制见 [Q4 sent-packet-history report](bench/chimera_perf/results/HY2_SENT_PACKET_HISTORY_Q4_2026-12-11.md)。
- 重复事件：无已知关联事件。
- 是否提议升级为强制规则：否；小型样本数量验证器已加入压测工具。

### LESSON-20261209-001: 本地 HY2 压测配置检查输出了测试认证值
- 发现日期（UTC）：2026-12-09
- 分类：Security / Diagnostics
- 严重度：Low
- 状态：已轮换本地临时凭据；未将认证值写入仓库或性能报告。
- 证据：本机 HY2 loopback 压测准备期间，一条 `jq` 检查命令输出了完整 `settings` 对象，其中包含临时配置的认证字段。工具输出中没有显示生产配置；该临时凭据已立即轮换，新的服务端配置校验通过。
- 影响范围：本地临时压测配置与本任务诊断输出；没有代码、仓库配置或生产服务受到影响的证据。
- 观察到的失败：预期查看 TLS certificate/key 字段路径，实际命令输出了包含认证值的整个 settings 对象。
- 根本原因：查询选择了 `.settings` 全部值，而不是仅选择允许显示的结构路径；这是对现有“不得输出密码、认证负载或完整配置”规则的执行失误。
- 修复及预防：轮换本地测试凭据；后续只用字段路径或明确的非敏感 allowlist 检查配置。安全路径查询只输出证书字段路径；不打印完整对象后再尝试补做脱敏。
- 回归验证：对轮换后的临时配置运行字段路径 allowlist 查询，仅输出 `certificateFile` / `keyFile` 路径；`chimera_hysteria2_server --config <rotated-temp-config> --check` 退出码为 0。未运行 Rust 测试，因为此次问题只涉及诊断命令。
- 重复事件：与 LESSON-20261203-003 同属诊断暴露敏感内容的模式，但本次由宽泛配置查询造成，根因不同。
- 是否提议升级为强制规则：否；现有规则已明确禁止输出完整配置和认证值，按 allowlist 读取即可避免复现。

### LESSON-20261203-005: Windows 测试构建缺少父模块函数路径限定
- 发现日期（UTC）：2026-12-03
- 分类：Test / Platform
- 严重度：Medium
- 状态：已修复并通过 Linux、Windows workspace CI 复验。
- 证据：PR #120 的首次 CI run `47134542936` 在 Windows `Workspace tests` 阶段报 `E0425: cannot find function shutdown_server_runtime in this scope`，位置为 `chimera_server_lib/src/server.rs:1322`。Linux 同一全 feature 测试可编译，因为 TUN/Linux cfg 导入了该函数。
- 影响范围：Windows 下 `chimera_server_lib` 的全 feature 单元测试编译；未影响生产 runtime 代码。
- 根本原因：测试模块中的 `shutdown_server_runtime` 导入受 Linux TUN cfg 限制，新 listener 测试却在 Windows feature 组合中裸调用该名称。
- 修复及预防：改为 `super::shutdown_server_runtime(...)` 显式引用父模块函数；新增测试调用共享 helper 时使用明确模块路径，并由 Windows 测试矩阵编译。
- 回归验证：修复后 Linux 定向测试 `cargo test --locked -p chimera_server_lib --all-features --lib server::tests::zero_connection_grace_still_allows_listener_abort_to_finish -- --exact` 为 1 passed；GitHub CI run `47136741608` 在 SHA `7aec039101a229511ec2e21694b7063972df72d4` 上 Windows `cargo test --workspace --all-features --locked`、Linux workspace tests、Lint、5 个 feature jobs、Linux GNU/musl 与 Windows MSVC builds 全部通过，`Required checks` 成功。
- 重复事件：此前未记录同类跨平台测试导入错误。
- 是否提议升级为强制规则：否；现有平台门控和 Windows CI 要求足以覆盖。

### LESSON-20261203-004: 零连接宽限期让协作式服务清理立即超时
- 发现日期（UTC）：2026-12-03
- 分类：Lifecycle / Shutdown
- 严重度：Medium
- 状态：本轮工作树中修复并复验；未进入发布版本，待维护者审阅。
- 证据：独立审阅指出 shutdown 把 `shutdown.gracePeriodSeconds` 同时用作连接排空和 listener/service owner 清理期限。配置允许零值；以协作式 TUN owner 在收到取消后等待 10 ms 的回归测试验证，修复前返回 `TimedOut` 并报告内核资源状态未知。
- 影响范围：将 shutdown connection grace 设置为零、且 listener/service owner 需要异步调度才能完成取消清理的路径；不表示有证据显示已发布版本受到影响。
- 根本原因：将“立即停止连接排空”误当成“服务 owner 无需调度时间即可退出”。
- 修复及预防：零连接宽限期仍立即结束连接排空，但为 listener/service owner 清理保留一秒；非零值仍使用配置期限。覆盖直接 listener abort 与需要协作式调度的 service owner 两条路径。
- 回归验证：修复前 `CARGO_TARGET_DIR=/tmp/chimera-tun-linux-target CARGO_BUILD_JOBS=4 cargo test --locked -p chimera_server_lib --all-features --lib server::tests::zero_connection_grace_still_allows_cooperative_service_cleanup -- --exact` 失败，服务错误为 `cooperative service cleanup timed out; kernel resource state is unknown`；修复后同一命令 1 passed。完整 server-lib 单元测试 1400 passed、5 ignored。
- 是否提议升级为强制规则：否；现有生命周期规则要求区分连接排空和 owner 清理。

### LESSON-20261203-003: Base64 凭据错误泄露无效字节
- 发现日期（UTC）：2026-12-03
- 分类：Security / Diagnostics
- 严重度：Medium
- 状态：本轮工作树中修复并复验；待维护者审阅。
- 证据：原 Shadowsocks 2022 密钥解析把 Base64 解码器错误直接写入配置错误；本地以测试值 `QUJD$` 调用同一解码器，得到 `Invalid symbol 36, offset 4.`，其中 36 是无效凭据字节的数值。
- 影响范围：使用无效 Shadowsocks 2022 Base64 密钥时，配置或管理接口错误可能暴露一个无效字节及其偏移；未发现完整凭据被该错误直接输出的证据。
- 根本原因：信任第三方解码错误适合直接展示，没有区分其输入是敏感凭据。
- 修复及预防：保留错误类型并改用固定文案；涉及凭据的第三方解析错误均应先检查是否含输入片段、字节或偏移。
- 回归验证：`cargo test --locked -p chimera_server_lib --all-features --lib config::server_config::builder::tests::shadowsocks_inbound_rejects_invalid_credentials -- --exact` 1 passed，断言无效输入不会在诊断中包含该测试字节值或原始凭据。
- 是否提议升级为强制规则：否；现有敏感配置诊断规则已覆盖此问题。

### LESSON-20261203-002: 缺失 transport 能力检查位于监听分发之后
- 发现日期（UTC）：2026-12-03
- 分类：Feature / Listener
- 严重度：Medium
- 状态：本轮工作树中修复并复验；未进入发布版本，待维护者审阅。
- 证据：新增 mKCP feature 隔离的初版中，`cargo test --locked -p chimera_server_lib --lib --no-default-features --features vless,grpc_transport uncompiled_mkcp_is_rejected_before_` 的 XHTTP 与 gRPC 两个直接构造配置反例均失败，原因是监听器启动成功。将检查移至分发前后，同一命令 2 passed。
- 影响范围：初版未编译 `mkcp` 的 server-lib 构建中，直接构造 `Transport::Mkcp` 与 XHTTP/gRPC wrapper 的路径已复现；静态检查发现 WireGuard 也在原 transport match 前分发，但未单独复现。普通文件配置在编译阶段已拒绝，默认 `full` 保留 mKCP。该缺陷在审阅期间发现，没有证据表明它进入过已发布版本。
- 根本原因：缺失能力错误只放在通用 `Transport` match 中，而 XHTTP/gRPC 等监听分支可在执行该 match 前返回。
- 修复及预防：在注册身份和所有协议监听分发前检查 uncompiled transport；同时在最终 transport match 保留防御性错误，并覆盖直接构造的 XHTTP 和 gRPC 反例。
- 回归验证：上述精简 feature 命令 2 passed；`cargo test --locked -p chimera_server_lib --lib --no-default-features --features hysteria,traffic mkcp` 3 passed，涵盖配置别名及直接构造的 SOCKS 路径。另以 full 等价的逐项 features 去除 `mkcp` 运行 `xray_compatible_examples_validate_through_public_config_path` 时，原测试错误地要求 mKCP 示例通过；改为断言缺失能力错误后，同一集成测试 1 passed。
- 是否提议升级为强制规则：否；现有 feature 隔离和 fail-closed 要求足以覆盖此问题。

### LESSON-20261203-001: REALITY 单 feature 漏启用 VLESS handler
- 发现日期（UTC）：2026-12-03
- 分类：Feature / Protocol
- 严重度：Medium
- 状态：修复后本地精简构建和定向测试通过；当前切片跨平台 CI 尚未运行。
- 证据：初次 `cargo check --locked -p chimera_server_lib --no-default-features --features reality` 在 `reality` handler 中找不到 `VlessFallback`、`VlessUser`、`vless_handler` 和 `vless_users_snapshot`；修复后同一命令成功。
- 影响范围：server-lib 只启用 `reality` 而不启用默认 feature 的构建；完整 feature 组合此前会隐式启用 VLESS 并掩盖该缺项。
- 根本原因：REALITY handler 直接调用 VLESS 用户认证与 Vision 会话实现，但 `reality` feature 没有声明 `vless` 依赖，工作区默认 feature unification 掩盖了不完整的 capability graph。
- 修复措施：`chimera_server_lib` 的 `reality` feature 显式包含 `vless`，并仅在 `reality` 与 `vless` 同时启用时导出专用 TCP REALITY 启动 facade；不改变 REALITY wire 行为。
- 预防措施：feature gate 必须覆盖其实现实际调用的协议能力；对每个公开的单 feature 入口运行 `--no-default-features --features <feature>` 构建，不能依赖 workspace feature unification。
- 回归验证：`cargo check --locked -p chimera_server_lib --no-default-features --features reality`、`cargo check --locked -p chimera_server_lib --no-default-features --features vless,reality,traffic` 和 `cargo test --locked -p chimera_server_lib --lib tcp_reality_server::tests`（3 passed）；全 workspace all-target/all-feature Clippy 与专用 REALITY crate build 通过。Rust 1.100.1 的专用 crate check 亦通过。
- 重复事件：与 [LESSON-20261201-001](#lesson-20261201-001-tuic-单-feature-构建的出站函数条件不一致) 同为公开 feature 漏声明调用方能力，但本例跨越 REALITY 与 VLESS handler 边界。
- 是否提议升级为强制规则：否；现有 feature 隔离要求已要求检查独立 feature 组合。

### LESSON-20261202-003: REALITY feature 借用 rustls feature unification
- 发现日期（UTC）：2026-12-02
- 分类：Feature / Config
- 严重度：Medium
- 状态：Verified
- 证据：首次独立运行 `cargo test -p chimera_server_config --locked` 时，`aws-lc-rs` build script 因未选择 `aws-lc-sys`、`non-fips` 或 `fips` 任一 backend feature 而失败。server 组合构建由 `rustls/aws_lc_rs` feature unification 掩盖了 `chimera_reality` manifest 的缺项；独立 schema crate 加载 REALITY CipherSuite 后暴露了该边界。
- 影响范围：独立启用 `chimera_reality/reality` feature 且没有其他 Rustls consumer 的构建；先前 server 组合构建未受影响。
- 观察到的失败：独立 config crate test 在 AWS-LC native build 前退出，测试没有运行。
- 根本原因：`chimera_reality` 的 `reality` feature 启用了可选 `aws-lc-rs` 依赖，但未自行启用其 native backend；workspace 其他依赖偶然补上 feature，造成包单独使用时构建失败。
- 修复措施：在 `chimera_reality/Cargo.toml` 的 `reality` feature 显式加入 `aws-lc-rs/aws-lc-sys`，与项目 rustls provider 所选 backend 一致；该修复只闭合 feature graph，不改变 REALITY wire 或密钥行为。
- 预防措施：新 crate/独立 feature 应在 `--no-default-features` 与需要的 feature 单独组合下验证，不将 workspace feature unification 当作依赖声明。
- 回归验证：修复后 `cargo test -p chimera_server_config --locked` 通过（33 passed，0 failed）；`cargo clippy --workspace --all-targets --all-features -- -D warnings` 通过。独立 config test 覆盖 `chimera_server_config` 的默认 `full` feature，包括 `reality`。
- 重复事件：与 feature isolation 的一般风险有关；未发现同一 backend 选择故障的既往条目。
- 是否提议升级为强制规则：否；现有 feature isolation 规则已要求检查实际依赖图和精简组合。

### LESSON-20261202-002: MCP owner 退出后连接未关闭
- 发现日期（UTC）：2026-12-02
- 分类：Lifecycle
- 严重度：Medium
- 状态：本地修复、回归测试和当前提交的跨平台 CI 均通过。
- 证据：在从 `ccbd76f185c8ead8b4b726be369779fc31cc52c2` 提取 MCP 且尚未改变生命周期的工作树中，建立真实 WebSocket、完成 ping 后 abort 并 await listener owner；连接在 500 ms 内没有关闭，测试按预期失败。基线源码由 Axum 独立调度 upgrade handler，owner 只持有监听和轮询任务；尚未单独在原提交重建相同测试。
- 影响范围：同进程服务停止 MCP owner 后已升级的 WebSocket；不据此推断服务进程退出后仍有连接，也不声明生产事故。
- 根本原因：owner 退出没有通知已经升级的 handler；handler 及其发送任务可继续持有连接和状态。
- 修复措施：owner 独占生命周期 channel 的 sender；其结束时通知订阅与非订阅 WebSocket handler 退出，并保持运行时请求与通知的原无偏选择。关闭后 handler 的异步清理不由 owner 的 JoinHandle 等待；未升级 HTTP 连接和慢客户端队列不在此修复范围。
- 预防措施：对 listener/upgrade owner 分别测试启动失败回滚、关闭期间已有连接和任务的去向；不能把 listener handle 结束当作所有子连接已 join。
- 回归验证：`CARGO_TARGET_DIR=/tmp/chimera-server-api-feature-verify CARGO_BUILD_JOBS=4 cargo test -p chimera_mcp --locked tests::stopping_owner_closes_existing_websocket -- --exact` 检查已订阅和未订阅连接在两秒内关闭及 listener 停止；服务端启动回滚与两种 traffic feature 的真实进程测试见 [架构记录](ARCHITECTURE.md#11-目录演进与工程边界)。
- 跨平台 CI：提交 `3c8eb4b307d775aa3843aeb0187428f2d89f0362` 的 [run 46866982451](https://github.com/MFSGA/Chimera_Server/actions/runs/46866982451) 全部 12 个 job 通过，包含 Linux/Windows tests、GNU/musl/MSVC builds、feature compatibility、Clippy 与 `Required checks`。Push 当时绕过了仍处于 expected 状态的 `Required checks`；该状态随后由本次 CI 成功完成。
- 重复事件：无已知关联事件。
- 是否提议升级为强制规则：否；现有生命周期规则已要求明确任务 owner。

### LESSON-20261202-001: 错误 UUID 测试缺少可达性对照
- 发现日期（UTC）：2026-12-02
- 分类：Test / Protocol
- 严重度：Medium
- 状态：修正后本地真实客户端与反向对照通过；当前切片的跨平台 CI 尚未运行。
- 证据：在 socket crate 提取工作树中，使用临时 wrapper 将该测试生成的 Xray 配置中唯一 VLESS 用户从 `WRONG_TEST_UUID` 改为 `TEST_UUID`，其余夹具不变，旧的 `xray_client_with_wrong_uuid_cannot_proxy_through_chimera_tls_vision` 仍报告通过，目标连接计数为零。临时配置确认实际使用正确 UUID，server 日志没有错误 UUID 诊断。
- 影响范围：此 ignored 测试的判定能力；不能据此推断生产认证曾经放行无效 UUID。先前真正错误 UUID 的测试日志含认证拒绝诊断，但旧测试本身没有断言它。
- 根本原因：旧用例只检查代理未成功、目标未接收连接；其回环目标也受 Freedom 私网默认规则约束，没有同配置正确 UUID 的可达性对照，因此其他失败路径可能让测试误报通过。未抓取上述正确 UUID 对照的具体路由拒绝日志，不能断言 Freedom 是唯一失败原因。
- 修复措施：仅放行此 fixture 的 TCP 回环目标端口；先以正确 UUID 经同一服务端和目标完成 echo，再以错误 UUID 验证目标计数不再增加，并在有界时间内断言服务端认证拒绝诊断；子进程固定 `RUST_LOG=error`。
- 预防措施：认证负向互通测试应有同目标可达的正向对照，必要时断言安全诊断；对照 mutation 使错误输入变为有效输入时，负向断言必须失败。
- 回归验证：`CARGO_TARGET_DIR=/tmp/chimera-server-api-feature-verify CARGO_BUILD_JOBS=4 cargo test -p chimera_server_app --test xray_client_proxy_e2e xray_client_with_wrong_uuid_cannot_proxy_through_chimera_tls_vision --locked -- --ignored --exact` 在 Linux 和本地 Xray 26.9.9 下通过。将 `XRAY_BIN` 指向仅替换测试临时配置 UUID 后执行同一二进制的 wrapper，再执行同一命令，修复后的测试按预期因成功 echo 而失败。wrapper 只修改测试生成的临时 JSON，不修改仓库配置。
- 重复事件：与 [LESSON-20261017-002](#lesson-20261017-002-xray-smoke-的-loopback-echo-目标被-freedom-私网默认规则拒绝) 同涉及回环 fixture 与 Freedom 规则，此外本例确认了负向断言缺少可达性对照。
- 是否提议升级为强制规则：否；先通过该测试的正负对照防止回归。

### LESSON-20261201-002: 管理 API 与协议 feature 的条件编译错位
- 发现日期（UTC）：2026-12-01
- 分类：Feature / Config
- 严重度：Medium
- 状态：本地精简 feature 编译、测试和限定 Xray 互通通过；最终提交 CI 通过。
- 证据：以 `e184f487a5129d5e3e5d1fc0932c209af6b69d28` 为基线，`cargo check -p chimera_server_lib --no-default-features --features api` 及 `api,vless`、`api,vmess`、`api,trojan`、`api,shadowsocks`、`api,hysteria`、`api,grpc_transport` 组合均因缺失类型、方法或 WireGuard 变体而失败；`api,wireguard` 通过。
- 影响范围：上述管理 API 精简 feature 构建；不能由此推断已编译完整 feature 的运行时故障。
- 根本原因：VMess、Shadowsocks、Trojan 的三个解析 helper 分别使用了相邻协议的 feature 条件；通用增用户 helper 仅在 Hysteria 或 WireGuard 下编译；删除用户时无条件引用了可选 WireGuard 变体。完整 feature 构建同时启用各协议，掩盖了条件不一致。
- 修复措施：将三个 helper 与其所属协议对齐，让通用增用户 helper 始终可用，并只在编译 WireGuard 时匹配其变体；完整 feature 下函数体和邮箱语义保持不变。另将只用于 Trojan gRPC 的测试 helper 和 imports 限定到两个 feature 均启用的组合。
- 预防措施：修改管理 API 的协议条件时逐项编译 API 单独及 API 加单协议的组合，并检查未编译协议的显式拒绝行为；不要以 all-features 成功代替精简验证。当前 CI 未自动执行这些 API 精简组合，后续纳入 CI 需单独审查工作流变更。
- 回归验证：Linux 本地上述 8 组 `cargo check -p chimera_server_lib --no-default-features --features <组合>` 均通过；精简 API 的协议拒绝、SOCKS 用户管理拒绝和各协议现有目标用例通过。仅启用 `minimal-vless,chimera_server_lib/api` 的 app 与 Xray 26.9.9 在 `grpc_vless_multi_user_compat_with_xray_core` 中完成用户查询、添加和删除对照；其他管理场景未据此宣称互通。初次使用项目 `target` 运行精简测试时缺少生成的 `oid_db.rs`，未进入测试；原因未确定，后改用独立临时 Cargo 目录重新构建并通过。提交 `90cc44aed23cf53eed47aa8bc208b705ad39e41e` 的 [CI run 46782193226](https://github.com/MFSGA/Chimera_Server/actions/runs/46782193226) 通过；该 CI 不覆盖上述 API 精简组合。具体命令和限制见 [架构记录](ARCHITECTURE.md#11-目录演进与工程边界)。
- 重复事件：与 [LESSON-20261201-001](#lesson-20261201-001-tuic-单-feature-构建的出站函数条件不一致) 同属 feature 条件与调用方不一致，但涉及独立调用链。
- 是否提议升级为强制规则：否；现有 feature 隔离要求已明确要求检查相关精简组合。

### LESSON-20261201-001: TUIC 单 feature 构建的出站函数条件不一致
- 发现日期（UTC）：2026-12-01
- 分类：Platform / Feature
- 严重度：Medium
- 状态：本地单 feature 编译通过；包含修复的最终提交 CI 通过。
- 证据：以 `1c11c75c2b63fbafaa85bae1cef9f401f6efd1c6` 为基线的工作树中，执行 `cargo check -p chimera_server_lib --no-default-features --features tuic`，编译器分别报告找不到 `connect_tcp_outbound_with_vless_route` 和 `select_direct_outbound_with_policy_identities`。当时工作树还有 VLESS wire 提取，但 TUIC 单 feature 没有启用 VLESS；两个出站文件在复现时未修改。
- 影响范围：未同时启用 Hysteria 的 TUIC 精简构建；不据此推断运行时故障或其他平台结果。
- 观察到的失败：TUIC 包装函数参与编译，但其直接调用的两个共享函数被排除，产生 `E0425`。
- 根本原因：两个包装函数启用 `tuic`，而对应的共享函数只启用 `hysteria` 或测试；完整 feature 构建同时打开 Hysteria，掩盖了依赖条件不一致。
- 修复措施：将共享函数的条件扩展到 `tuic`，保持原函数体与调用参数不变。
- 预防措施：改动共享函数或调用链的 feature 条件时，核对每个调用方的独立 feature 构建，不能用 all-features 结果代替。
- 回归验证：Linux 本地执行相同的 `cargo check -p chimera_server_lib --no-default-features --features tuic` 通过；该检查不执行 TUIC 网络互通测试。包含修复的最终提交 `2def2c1e7676d1769ec1b44ccfd7423fec7c5d01` 的 [CI](https://github.com/MFSGA/Chimera_Server/actions/runs/46743111648) 通过；CI 不替代该单 feature 编译检查。
- 重复事件：无已知关联事件。
- 是否提议升级为强制规则：否；现有 feature 隔离工作规范已覆盖此问题。

### LESSON-20261026-006: 分支刷新使用 PR 列表中不存在的 `changed_files` 字段
- 发现日期（UTC）：2026-10-26
- 分类：Workflow
- 严重度：Medium
- 状态：修复与 CI 已验证；没有剩余 PR 可供生产刷新循环更新
- 证据：PR #57 已由 [auto-merge run 40351798054](https://github.com/MFSGA/Chimera_Server/actions/runs/40351798054) 合并，但同一运行的刷新 job 没有发出 branch update 请求；之后 PR #55 的 head `0edda13` 仍基于 `7d82093`，而 `master` 已前进到合并提交 `dbd661d`。GitHub REST API 的 `/pulls?state=open&base=master` 列表项不含 `changed_files`；单个 `/pulls/{number}` 详情包含该字段。
- 影响范围：成功合并后需要更新的开放 Dependabot PR。刷新 job 表面成功，但分支仍落后，CI 没有基于新 master 重跑。
- 观察到的失败：`refresh_open_dependabot_branches` 用列表响应的 `pull_request.get("changed_files")` 做变更文件数量校验，得到 `None` 后静默跳过 PR。
- 根本原因：GitHub 的列表与单 PR 详情响应字段不同；代码错误地将 `changed_files` 视为列表响应必有字段。
- 修复措施：先读取单 PR 详情并复核 head SHA/落后状态，再使用详情中的 `changed_files` 校验完整文件列表后请求更新分支。
- 预防措施：刷新自测中的列表 PR 对象刻意省略 `changed_files`，详情对象保留字段；断言落后 PR 仍发出带 `expected_head_sha` 的更新请求。
- 回归验证：`python3 .github/scripts/auto_merge_after_ci.py --self-test`、`PYTHONPYCACHEPREFIX=/tmp/chimera-automerge-pycache python3 -m py_compile .github/scripts/auto_merge_after_ci.py`、`git diff --check` 通过；候选提交 [8fc8f8c](https://github.com/MFSGA/Chimera_Server/commit/8fc8f8cab162557fc063e883231d88c41f04986e) 的全平台 CI [40357296127](https://github.com/MFSGA/Chimera_Server/actions/runs/40357296127) 通过。随后通过 GitHub 更新 PR #33 的分支到主分支最新提交，生成新 head `fb4ec99`；新 head 的全平台 CI [40358997828](https://github.com/MFSGA/Chimera_Server/actions/runs/40358997828) 全部通过，并由 [auto-merge run 40360401512](https://github.com/MFSGA/Chimera_Server/actions/runs/40360401512) 自动合并。该次合并后的刷新 job 成功运行，但当时已没有其他开放 Dependabot PR，因此生产环境中的“刷新其他开放分支”循环没有可更新目标；列表缺少 `changed_files` 的情形由策略自测覆盖。
- 重复事件：与 LESSON-20261026-003 所记刷新触发遗漏独立；003 的触发修复已在 #57 成功合并后运行，但此处字段缺失导致更新未发生。
- 是否提议升级为强制规则：否；为列表/详情 API 字段差异补充准确回归测试即可。

### LESSON-20261026-005: 非必需检查失败阻止必需 CI 全绿的依赖 PR 自动合并
- 发现日期（UTC）：2026-10-26
- 分类：Workflow
- 严重度：Medium
- 状态：已验证
- 证据：PR #57 修复后 head `3e07860918c6568848e61e83ee7a5dc80dedf8ce` 的 [CI run 40350145110](https://github.com/MFSGA/Chimera_Server/actions/runs/40350145110) 所有 job 均通过；[auto-merge run 40351798054](https://github.com/MFSGA/Chimera_Server/actions/runs/40351798054) 通过 GitHub 合并 API 合并 PR #57，合并提交为 `dbd661d613706339131625f2188e6f51e0155075`。此前可选吞吐检查失败使 GitHub 将 PR 标记为 `UNSTABLE`；修复允许无冲突且 `mergeable=true` 的 unstable PR 由 GitHub API 最终裁决。
- 影响范围：全部符合范围且必需 CI 全绿、但存在失败的非必需检查的 Dependabot PR。
- 观察到的失败：有效 Required checks 成功后，符合范围的 #57 仍未合并。
- 根本原因：合并预检只接受 `mergeable_state == clean`；GitHub 的 `UNSTABLE` 状态包含失败的非必需 check，即使 PR 无冲突且唯一必需状态检查已成功。
- 修复措施：对无冲突的 `unstable` PR 也使用固定 head SHA 调用 GitHub 同步合并 API；由 API 执行当前分支保护检查。HTTP 405/409 按未就绪安全跳过，不绕过保护。
- 预防措施：策略自测覆盖 clean 合并、mergeable unstable 合并、存在冲突时不调用 API，以及 GitHub 拒绝合并时安全跳过。
- 回归验证：PR #57 修复后 head `3e07860918c6568848e61e83ee7a5dc80dedf8ce` 通过所有 required CI；[auto-merge run 40351798054](https://github.com/MFSGA/Chimera_Server/actions/runs/40351798054) 成功自动合并。另一处刷新缺陷由 LESSON-20261026-006 追踪。
- 重复事件：与 LESSON-20261026-004 的 YAML 列表项解析故障独立。
- 是否提议升级为强制规则：否；通过固定 SHA 的 GitHub 合并 API 和显式拒绝测试维持保护边界。

### LESSON-20261026-004: 合法的 Actions 列表项未通过依赖范围检查
- 发现日期（UTC）：2026-10-26
- 分类：Workflow
- 严重度：Medium
- 状态：已验证
- 证据：PR #57 的 [required CI run 40338987847](https://github.com/MFSGA/Chimera_Server/actions/runs/40338987847) 全部通过；其 [auto-merge run 40340988665](https://github.com/MFSGA/Chimera_Server/actions/runs/40340988665) 却报告改动受保护路径或文件清单不完整。PR 只替换 `.github/workflows/proxy-throughput.yml` 和 `.github/workflows/release.yml` 中同一 action 的固定 SHA；后者使用 `- uses: ...@SHA` 这种标准列表语法。
- 影响范围：仅 GitHub Actions 固定 SHA 更新 PR；Cargo 依赖更新不受影响。
- 观察到的失败：CI 全绿的 #57 没有合并，自动化把 action 固定 SHA 行误判为不允许的 workflow 改动。
- 根本原因：`ACTION_REFERENCE_LINE` 只识别缩进后直接出现的 `uses:`，未识别 YAML 步骤列表中的 `- uses:`。
- 修复措施：解析 action 引用时记录缩进与 YAML 列表标记；只允许移除行与新增行的结构完全一致且 action 名相同的 40 位 SHA 替换。
- 预防措施：自测覆盖普通 `uses:` 属性、`- uses:` 列表项，并拒绝在替换时改变列表标记或缩进；保留拒绝 `run`、标签引用、文件新增和其他 workflow 内容的断言。
- 回归验证：修复后的 PR #57 head `3e07860918c6568848e61e83ee7a5dc80dedf8ce` 通过全部 required CI，随后在 [auto-merge run 40351798054](https://github.com/MFSGA/Chimera_Server/actions/runs/40351798054) 成功自动合并。另一处刷新缺陷由 LESSON-20261026-006 追踪。
- 重复事件：与 LESSON-20261026-003 同属 Dependabot 自动化，但根因独立。
- 是否提议升级为强制规则：否；补齐针对两种合法 YAML 写法的测试即可。

### LESSON-20261026-003: Dependabot PR 合并后，其余 PR 分支没有刷新
- 发现日期（UTC）：2026-10-26
- 分类：Workflow
- 严重度：Medium
- 状态：触发和 post-merge job 已验证；生产刷新循环需在存在多个开放 Dependabot PR 时再验证
- 证据：PR #56 于 2026-10-26 合并后，`master` 前进到 `2cb1aea`，但打开的 GitHub Actions Dependabot PR #55、#57、#44、#38 仍以 `b0aa752` 为 base。关联的 [Auto-merge workflow_run #40319763484](https://github.com/MFSGA/Chimera_Server/actions/runs/40319763484) 中刷新 job 被跳过，因为原 job 只监听 `pull_request_target.closed`。GitHub 文档说明 `GITHUB_TOKEN` 触发的事件默认不会启动后续 workflow；例外是 `workflow_dispatch` 与 `repository_dispatch`，而自动触发 PR synchronize 检查应使用 GitHub App 或 PAT 令牌：[triggering a workflow](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow)。
- 影响范围：一个依赖 PR 合并后，其他同批 Dependabot PR 保持旧基线，不能按新主分支重新运行 required CI。
- 观察到的失败：PR #55 与 #57 的原始 required CI 成功，但它们仍落后于最新 `master`；后续 merge preflight 因基线过期无法继续。
- 根本原因：刷新逻辑仅依赖 PR 关闭事件。由自动合并工作流使用 `GITHUB_TOKEN` 合并时，GitHub 不会再触发依赖的关闭事件工作流，因此没有分支刷新请求。
- 修复措施：刷新 job 在成功的 CI `workflow_run` 中等待合并 job 完成，然后从 GitHub 读取相关 PR 的最新状态；确认它确已合并且属于允许的 Dependabot 依赖范围后，用 `ADMIN_PAT` 更新落后 PR 分支。人工合并仍由正常的 pull-request closed 事件处理；特权刷新工作流不提供手动 dispatch 入口。实际分支更新需要仓库 PAT 拥有 `Pull requests: write`，自动合并仍使用受保护的 `GITHUB_TOKEN`。
- 预防措施：测试关闭事件和成功 CI 完成事件的来源校验；拒绝其他事件作为刷新来源；让更新分支使用能触发正常 `synchronize` CI 的 token；要求更新 API 的目标 head SHA 与预读值匹配。
- 回归验证：`python3 .github/scripts/auto_merge_after_ci.py --self-test`、`python3 -m py_compile .github/scripts/auto_merge_after_ci.py`、`/tmp/chimera-actionlint/actionlint .github/workflows/auto-merge.yml`、`git diff --check` 均通过。PR #33 更新后 head `fb4ec99` 的全平台 CI [40358997828](https://github.com/MFSGA/Chimera_Server/actions/runs/40358997828) 通过，随后自动合并；[40360401512](https://github.com/MFSGA/Chimera_Server/actions/runs/40360401512) 的 post-merge refresh job 成功。该次没有第二个开放 Dependabot PR，因此用 `ADMIN_PAT` 对另一个真实 PR 发起 branch update 的分支刷新路径仍需等多 PR 场景再验证。
- 重复事件：无已知关联事件。
- 是否提议升级为强制规则：否；这是现有自动化触发链路缺陷，修复由默认分支上的受信 workflow event 驱动。

### LESSON-20261026-001: 发布候选没有生成 master 分支保护要求的 Required checks
- 发现日期（UTC）：2026-10-26
- 分类：Release / Workflow
- 严重度：High
- 状态：候选 push CI 与 `master` 保护检查已验证；`ADMIN_PAT` 权限范围和完整发布运行仍待确认
- 证据：[失败的 Build and Release run 40269089545](https://github.com/MFSGA/Chimera_Server/actions/runs/40269089545) 中，候选 SHA `81514397e5a85d1f8084c8d16d8dcb597680b885` 的平台预检、功能矩阵、release gates 和制品作业通过；原子更新 `master` 与标签时，GitHub 因 required status check `Required checks` 为 expected 而拒绝推送。第一次修复产生的 [候选 CI run 40272322244](https://github.com/MFSGA/Chimera_Server/actions/runs/40272322244) 通过，但它是 `workflow_dispatch` 事件，GitHub 不将其作为该保护分支的可接受 required check。随后提交 `017e0410455ebad6f4cbafd94f4e817274495f89` 被直接推到 `master`；GitHub 明确报告绕过了 expected 检查规则。最终提交 `4e3f23bbaba8d6d42d31572b70b1d2cd9836f0f2` 的 [候选 push CI run 40275048242](https://github.com/MFSGA/Chimera_Server/actions/runs/40275048242) 与 [master CI run 40275982137](https://github.com/MFSGA/Chimera_Server/actions/runs/40275982137) 全部成功；候选 SHA 上的 `Required checks` 来自 `github-actions` App ID 15368，与 `master` 所需检查相同。该提交推到 `master` 时 GitHub 没有报告绕过。GitHub 的 [required status check 故障排查说明](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks)列出的可用触发事件包含 `push`，不包含 `workflow_dispatch`。
- 影响范围：稳定发布；候选版本的所有发布作业可通过，但 `master` 与标签的原子推送因严格分支保护失败。
- 观察到的失败：发布 run 的其他验证和构建步骤成功；最终 Git push 失败，且原子操作未留下 `master` 版本更新或稳定标签。
- 根本原因：发布准备 job 用 `GITHUB_TOKEN` 将临时 release candidate 分支推送到远端，因此 GitHub 不会启动新的 `push` workflow。第一次修复改成 `workflow_dispatch`，但该事件的检查上下文仍不符合 Required checks 的保护规则。另一次直接 `master` 推送由管理员身份完成，且仓库规则不强制管理员遵守保护；GitHub 的明确响应指出此次推送绕过了 required check。虽然这次推送是用户授权的直接推送，但没有先验证管理员身份会绕过保护，违反了既定的“不得绕过保护”操作约束。
- 修复措施：将 `ci.yml` 的 push 分支范围扩展至 `release-candidate-*`；发布准备 job 使用现有 `ADMIN_PAT` 仅推临时候选分支，使实际 `push` 事件触发普通 CI；候选验证脚本只接受精确 workflow、push 事件、分支和完整候选 SHA，并要求唯一成功的 `Required checks` 汇总 job 后才允许 `Publish`。发布最终写入仍使用受保护规则约束的 `GITHUB_TOKEN`。没有放宽分支保护或跳过 required check。
- 预防措施：CI 脚本自测覆盖迟到 run、忽略旧 `workflow_dispatch`、重复候选 run、失败 CI、缺失/重复 required job、错误 SHA 和非候选分支。发布文档要求候选令牌为仓库级 Contents write，且不得有 administration/bypass 权限。推 `master` 前先确认所用身份与分支规则的实际执行行为；不得依据普通 CI 绿灯推断保护已生效。
- 回归验证：`python3 .github/scripts/release_candidate_ci.py --self-test`、`python3 -m py_compile .github/scripts/release_candidate_ci.py`、`python3 .github/scripts/release_version.py --self-test`、`python3 .github/scripts/auto_merge_after_ci.py --self-test`、`git diff --check` 均通过；`/tmp/chimera-actionlint/actionlint .github/workflows/release.yml .github/workflows/ci.yml`（actionlint 1.7.12）通过。真实 candidate `push` 事件的 CI、Required checks 来源、严格保护下向 `master` 快进推送，以及该 SHA 的 master CI 均通过。没有运行完整发布工作流，因为它会创建稳定 tag 和 GitHub Release。仓库 secret `ADMIN_PAT` 的权限范围无法从 GitHub Secret 元数据读取；真实 release 工作流中的令牌推送仍未执行。维护者需确认其为仅限本仓库 Contents write 且没有 administration/bypass 权限的令牌。
- 重复事件：无已知关联事件。
- 是否提议升级为强制规则：否；现有保护规则保持不变，补齐 candidate SHA 的 required CI 即可。

### LESSON-20261026-002: 发布候选推送仍使用只读 checkout 凭据
- 发现日期（UTC）：2026-10-26
- 分类：Release / Workflow
- 严重度：High
- 状态：本地修复与静态检查通过；真实候选推送和 `ADMIN_PAT` 权限范围待远端验证
- 证据：[失败的 Build and Release run 40286277675](https://github.com/MFSGA/Chimera_Server/actions/runs/40286277675) 在候选推送步骤返回 HTTP 403 `Permission to MFSGA/Chimera_Server.git denied to github-actions[bot]`。工作流已在 runner 上生成候选版本 `v26.10.26`、提交 `e308fc6a9a8d725d48c56caeab5b1fa4b0ee0a1f`，但候选分支没有推送到远端；后续 CI、发布门禁和 Publish 均跳过，也没有创建标签或 Release。
- 影响范围：稳定发布在任何候选 CI 或发布门禁启动前失败。
- 观察到的失败：准备 job 的 `Push release candidate to trigger required CI` 步骤以 `github-actions[bot]` 身份被拒绝；该 job 的 checkout 使用只有 `contents: read` 权限的 `GITHUB_TOKEN`。Actions 日志显示 checkout 将其凭据放在临时配置文件并通过 `includeIf` 引入；推送脚本中的 `git config --local --unset-all http.https://github.com/.extraheader` 没有移除被 include 的值。
- 根本原因：脚本使用 `GIT_ASKPASS` 提供 `ADMIN_PAT`，但 checkout 持久化的 `GITHUB_TOKEN` HTTP extraheader 仍然生效，Git push 因而使用只读 bot 凭据。隔离配置复现确认，对仓库本地配置执行 `--unset-all` 不会删除由另一个 `includeIf` 配置文件提供的同名值。远端日志不能证明 `ADMIN_PAT` 自身的权限范围；它可能未被用作有效凭据。
- 修复措施：prepare job 的 checkout 设置 `persist-credentials: false`。checkout 仍使用 `GITHUB_TOKEN` 读取代码，但不会把它留给后续 Git 命令；候选分支推送只通过 `ADMIN_PAT` 的 `GIT_ASKPASS` 认证。Required checks、分支保护、候选分支范围与最终发布权限均不变。
- 预防措施：保持候选 checkout 凭据不持久化；远端验证时确认 `ADMIN_PAT` 是有效且仅限本仓库 Contents 写入的凭据，不授予 administration 或绕过保护权限。未确认该令牌前，不得据本地静态检查宣称真实发布已验证。
- 回归验证：`/tmp/chimera-actionlint/actionlint .github/workflows/release.yml`（通过）、`git diff --check`（通过）；隔离 Git 配置复现验证了 include 配置下本地 `--unset-all` 的局限。尚未运行完整发布工作流；修复后的远端候选 push 和密钥授权范围仍未验证。
- 重复事件：与 LESSON-20261026-001 的 Required checks 来源问题不同；该候选在 `Required checks` 之前便因身份权限被拒绝。
- 是否提议升级为强制规则：否；针对 checkout 凭据生命周期的显式设置与真实候选 push 验证可覆盖。

### LESSON-20261023-001: 自动合并预检没有重试暂时不完整的 CI job 列表
- 发现日期（UTC）：2026-10-23
- 分类：Workflow
- 严重度：Medium
- 状态：Verified
- 证据：PR #31 head `58f20524bc6510f2a4f92c90ba7e2bff31110c00` 的 [CI run 39916929938](https://github.com/MFSGA/Chimera_Server/actions/runs/39916929938) 全部 12 个必需 job 均成功。该次完成事件的 [自动合并 run 39917597051 第一次执行](https://github.com/MFSGA/Chimera_Server/actions/runs/39917597051) 报告缺少成功 job；同一预检使用相同 CI run 重跑后，[第二次执行成功并合并 PR #31](https://github.com/MFSGA/Chimera_Server/pull/31)。修复提交 `ee61eb93450de9b680aa5b9b710fa950253f88cd` 的 [CI run 39919191799](https://github.com/MFSGA/Chimera_Server/actions/runs/39919191799) 全部 12 个 job 成功，包含 `Required checks`。
- 影响范围：符合资格的 Dependabot Cargo PR 在 CI 全绿时可能因第一次检查 job 列表不完整而保持打开。
- 观察到的失败：CI 成功后自动合并首次预检报告缺少必需 job 并安全跳过；随后对同一 workflow-run 事件重跑则成功。
- 根本原因：脚本只读取一次 Actions jobs API；当该读取没有显示全部已完成 job 时立即跳过，没有对短暂不完整的列表做有界重试。首次响应内容未被保留，具体缺失字段或 job 不确定；同一 run 后续重读和重跑均成功，支持这是短时可见性问题。
- 修复措施：将必需 job 检查区分为暂未可见/运行中、失败和重复；只对暂未可见或未完成的 job 列表最多重读五次，间隔两秒。失败、重复和重试耗尽仍安全跳过，并报告相关 job 名称。
- 预防措施：策略自检使用模拟 API 覆盖先返回不完整列表、后返回全绿列表的重试路径，以及重试耗尽、真实失败和重复 job 不误合并的情况。
- 回归验证：`python3 .github/scripts/auto_merge_after_ci.py --self-test`（通过，覆盖临时不完整后恢复、重试耗尽、失败和重复 job）、`python3 -m py_compile .github/scripts/auto_merge_after_ci.py`（通过）、`git diff --check`（通过）；推送后的 [CI run 39919191799](https://github.com/MFSGA/Chimera_Server/actions/runs/39919191799) 在 commit `ee61eb93450de9b680aa5b9b710fa950253f88cd` 上 12/12 job 成功。
- 重复事件：LESSON-20261015-001 涉及不同问题（jobs API 分页响应形状），不是同一故障。
- 是否提议升级为强制规则：否；以脚本重试和回归自检覆盖该短时不完整响应。

### LESSON-20261017-001: Xray smoke test 误依赖被忽略的本地证书
- 发现日期（UTC）：2026-10-17
- 分类：CI
- 严重度：Low
- 状态：Verified
- 证据：[失败的 Xray Compatibility Smoke run 39077494361](https://github.com/MFSGA/Chimera_Server/actions/runs/39077494361) 首个测试在 `first_cert_sha256_hex` 打开 `cert/cert.pem` 时失败；修复后的 [Xray Compatibility Smoke run 39078597338](https://github.com/MFSGA/Chimera_Server/actions/runs/39078597338) 全部通过。
- 影响范围：`xray_client_can_proxy_tcp_through_chimera_vless_tcp` 在干净 checkout 中无法启动；该测试的 TCP/none 分支不使用 TLS。
- 观察到的失败：手动 smoke workflow 下载和验证 Xray 成功，运行第一个端到端测试时因 `cert/cert.pem` 不存在而 panic；`cert/` 被 `.gitignore` 忽略。
- 根本原因：公共传输测试 helper 在匹配 TCP/WebSocket/TLS 场景之前无条件打开工作区证书，而非 TLS 场景也执行这一步。开发者本地忽略目录掩盖了 clean-checkout 问题。
- 修复措施：仅在 WebSocket TLS 用例中于临时测试目录生成证书，并据此计算 pin；非 TLS 用例不再访问 `cert/`。
- 预防措施：端到端测试证书由测试自身生成；手动兼容性 workflow 需在干净的 GitHub runner 上运行。
- 回归验证：使用校验和固定的 Xray 26.7.28 客户端，GitHub workflow 中 VLESS TCP、gRPC、HTTPUpgrade 三条精确 ignored 测试均通过；另在本地运行的 `xray_client_can_proxy_tcp_through_chimera_vless_ws` 与 `xray_client_can_proxy_tcp_through_chimera_vless_wss` 用例也通过。workflow：[39078597338](https://github.com/MFSGA/Chimera_Server/actions/runs/39078597338)。
- 重复事件：无已知关联事件。
- 是否提议升级为强制规则：否；问题局限于测试夹具的自包含性。

### LESSON-20261017-002: Xray smoke 的 loopback echo 目标被 Freedom 私网默认规则拒绝
- 发现日期（UTC）：2026-10-17
- 分类：CI
- 严重度：Low
- 状态：Verified
- 证据：Xray 26.7.28 下复现；Chimera 日志 `/tmp/chimera-xray-client-vless-tcp-none-149849-1792278770553/chimera.stderr.log` 显示选中了 `direct` Freedom outbound，随后以 `TCP outbound routing rejected connection` 关闭会话。修复后的 [Xray Compatibility Smoke run 39078597338](https://github.com/MFSGA/Chimera_Server/actions/runs/39078597338) 通过。
- 影响范围：手动 smoke 中 VLESS TCP、gRPC、HTTPUpgrade 三项都通过 loopback TCP echo server 验证数据面。
- 观察到的失败：Xray 成功连入 Chimera，SOCKS 建立成功，但请求 `127.0.0.1:<echo-port>` 被拒绝，客户端读取 echo 时遇到 EOF。
- 根本原因：Chimera 按 Xray VLESS 默认规则拒绝私有 IP；测试夹具没有为本地 echo 目标设置显式 Freedom allow 规则。这不是传输实现故障。
- 修复措施：仅在三个兼容性测试的 Freedom 配置中允许 `127.0.0.1/32`、TCP 和该测试随机分配的 echo 端口；生产策略保持不变。
- 预防措施：端到端测试使用受限的显式策略放行本机 fixture，不能通过放宽生产默认策略来绕开测试环境限制。
- 回归验证：GitHub workflow 中 VLESS TCP、gRPC、HTTPUpgrade 三条精确 ignored 测试全部通过；本地使用同一固定版本 Xray 的这三项及额外 VLESS WebSocket TLS 用例也分别通过。Xray client：26.7.28；`ref/xray-core`：`701af60772cda123492f86e383e1fdba066614a9`。workflow：[39078597338](https://github.com/MFSGA/Chimera_Server/actions/runs/39078597338)。
- 重复事件：2026-12-02 本地执行 Trojan TCP/UDP 域名策略 ignored 测试时，在 TCP echo 阶段遇到 EOF，尚未到 UDP；测试原配置没有为两个回环 fixture 指定 Freedom allow。参照既有默认规则后，仅添加该测试 TCP/UDP 随机端口与 `127.0.0.1/32` 的 allow，同一命令在 Xray 26.9.9 下通过允许与拒绝场景。此次未在原提交单独重建基线或抓取拒绝日志；测试配置缺口与修正前后结果支持上述判断。命令：`CARGO_TARGET_DIR=/tmp/chimera-server-api-feature-verify CARGO_BUILD_JOBS=4 cargo test -p chimera_server_app --test xray_client_proxy_e2e xray_client_trojan_domain_access_policy_allows_and_rejects_target -- --ignored --exact`。
- 重复事件（2026-12-04 UTC）：在 `217fd55` 使用 Xray 26.9.9 运行 HY2 Brutal trace、VLESS 和 XHTTP 域名策略 ignored 测试时，多个 TCP 回显先后遇到 EOF 或 reset；这些 fixture 同样没有为本地目标配置 Freedom allow。仅在临时配置允许回环 TCP 后，两个 Brutal trace 均通过；XHTTP/3 转发也恢复，但继承的 `RUST_LOG=warn` 屏蔽了测试要断言的 info 审计事件。修复将许可限定为 `127.0.0.1/32` 和各自的 echo 端口，并在需要断言审计日志的三个用例中显式设置 `RUST_LOG=info`；生产默认规则未改。复验以外部 `RUST_LOG=warn`、Xray 26.9.9 和基于同一代码的 release 服务端运行 VLESS、四种 XHTTP 用例（5/5 通过），并以诊断 feature 构建运行两个 HY2 Brutal trace（2/2 通过，包括用户态 UDP 丢包）。完整命令和基线见 `examples/xray-compatible/README.md` 的 2026-12-05 复验记录。
- 2026-12-25 UTC 在 `2b5f07f` 复现同类问题。TLS Vision 的正确 UUID 用例漏放行两个本地回显端口。对照实验中只允许正确的 TCP 目标端口即可回显，改错端口后再次失败。改用逐例生成并固定指纹的证书，限定测试出站的回环地址与实际端口。设置 `XRAY_BIN` 后执行 `cargo test --locked -p chimera_server_app --test xray_client_proxy_e2e tls_vision -- --ignored --test-threads=1`，Xray 26.12.22 与 26.7.28 均通过正向、错误 UUID 和截断恢复用例。
- 是否提议升级为强制规则：否；通过显式测试配置即可避免。

### LESSON-20261016-001: 自动合并策略范围误设为所有同仓 PR
- 发现日期（UTC）：2026-10-16
- 分类：Workflow
- 严重度：Medium
- 状态：Mitigated locally; corrective CI pending
- 证据：[过宽策略提交 4bbe716](https://github.com/MFSGA/Chimera_Server/commit/4bbe71611aaf332fda0d93d7044e2d6fa0c90c98)；用户澄清目标仅为 Dependabot 依赖更新；检查时所有 13 个打开 PR 均为 Dependabot，且均无已启用的 Auto-merge 请求。
- 影响范围：自动合并候选资格；若非 Dependabot PR 触发工作流，过宽策略可能为它们请求或完成合并。
- 观察到的失败：实现把“依赖更新自动合并”扩大成“同仓目标为 master 的所有 PR 自动合并”；尚未观察到非 Dependabot PR 被启用或合并。
- 根本原因：将自动合并范围从 PR 的来源/类别误推断为所有满足 CI 和分支规则的 PR。
- 修复措施：仅允许 `dependabot[bot]` 的同仓 `master` Cargo 依赖 PR，变更必须只包含 `Cargo.toml`/`Cargo.lock`，并排除 L3 治理、工作流、发布、参考源码和 vendor 路径；普通 PR 在调用合并 API 前即跳过。只在所有门禁已满足时用固定 head SHA 同步合并，不创建可延迟完成的原生 Auto-merge 请求。
- 预防措施：CI 自测明确验证 Cargo 依赖 PR 可合并、普通 PR/非 Cargo 文件/L3 路径不可合并、base 或文件清单复查变化时跳过、门禁未满足时不调用合并 API；工作流文档同步明确范围。
- 回归验证：`python3 .github/scripts/auto_merge_after_ci.py --self-test`、`python3 -m py_compile .github/scripts/auto_merge_after_ci.py`、`git diff --check`；纠正提交推送后的 CI 待验证。
- 重复事件：LESSON-20261015-001 是不同问题（GitHub jobs 响应解析）。
- 是否提议升级为强制规则：否；针对该范围的候选资格自测已加入 CI。

### LESSON-20261015-001: 自动合并预检误读 GitHub Actions jobs 响应
- 发现日期（UTC）：2026-10-15
- 分类：Workflow
- 严重度：Medium
- 状态：Mitigated（修复已推送；远端验证待完成）
- 证据：[失败的 Auto-merge run 38738346030](https://github.com/MFSGA/Chimera_Server/actions/runs/38738346030)；关联 CI run 38737272211 成功，GitHub jobs 接口返回 12 个 job。
- 影响范围：`auto-merge.yml` 的 `workflow_run` 预检路径；符合现有分支保护规则的 PR（包括 Dependabot 更新）在 CI 成功后无法进入自动合并预检。
- 观察到的失败：预期从成功 CI run 读取全部 job；实际报 `GitHub API returned an unexpected list response` 并安全退出。
- 根本原因：脚本将 `GET /actions/runs/{run_id}/jobs` 当成裸数组解析；GitHub 实际返回 `{ "total_count": ..., "jobs": [...] }` 分页对象。issue events 和 PR files 接口仍返回裸数组，不能统一假定所有列表端点具有相同外层结构。
- 修复措施：`get_all` 可按显式 `collection_key` 读取包装列表，CI jobs 使用 `jobs` 键；原有裸数组读取保持不变。
- 预防措施：CI 中的 auto-merge policy self-test 覆盖包装分页、`Link` 翻页、现有裸数组和缺失 `jobs` 字段时 fail closed。
- 回归验证：`python3 .github/scripts/auto_merge_after_ci.py --self-test`、`python3 -m py_compile .github/scripts/auto_merge_after_ci.py`、`git diff --check` 均通过；修复后远端 Actions 验证尚未执行。
- 重复事件：无已知关联事件。
- 是否提议升级为强制规则：否；现有 CI 自测足以覆盖这一具体 API 响应契约。

### LESSON-20261218-001: 乱序统计快照回退了 reset 基线
- 发现日期（UTC）：2026-12-18
- 分类：Runtime / Stats
- 严重度：Medium
- 状态：Verified
- 证据：统计服务先读取完整 traffic snapshot，再逐项更新 reset baseline；复现时累计值从 100 reset 到 150 后应用旧快照 100，后续读数又返回 50。新增回归覆盖 `100 -> 150 -> stale 100`，期望返回 `100, 50, 0` 且基线保持 150。
- 影响范围：并发的 Xray Stats `QueryStats`、`GetStats` 和用户统计 reset/read 可返回负数或重新暴露已清零流量。
- 根本原因：快照采集与 reset map 写入分开，旧快照可能晚于更新值提交；原实现无条件替换基线。
- 修复措施：reset 基线只增不减，先用原基线计算并截断非负 delta，再发布 `max(old, snapshot)`。
- 预防措施：累计计数器的 reset 必须考虑查询快照乱序；覆盖旧快照 reset 和普通 read 的非负行为。
- 回归验证：`cargo test --locked -p chimera_server_lib --lib`（1,358 passed, 4 ignored）；`cargo test --locked -p chimera_traffic`（16 passed, 1 ignored）。首次实现因先更新基线再计算 delta 而被单测发现，顺序修正后整套库测试通过。
- 重复事件：无已知关联事件。
- 是否提议升级为强制规则：否；按计数器语义补单测即可防止回退。

### LESSON-20261218-002: Freedom 路由对成功 DNS 结果再次查询
- 发现日期（UTC）：2026-12-18
- 分类：Runtime / Routing
- 严重度：Medium
- 状态：Verified
- 证据：使用只允许第一次解析成功的 resolver 和 `IpIfNonMatch`，路由第一次获得 `203.0.113.9:443` 后，旧 Freedom 目标表达式仍执行第二次解析并返回测试错误；新增用例要求解析一次并复用该地址。
- 影响范围：`IpIfNonMatch` / `IpOnDemand` 为路由解析域名后，Freedom 连接还会重复 DNS；第二次失败会丢掉首次有效结果并拒绝连接。
- 根本原因：`Option::unwrap_or` 的参数会先求值，传入其中的 async DNS 查询即使已有地址也会执行。
- 修复措施：改为显式分支，只有没有已解析地址时才运行记录 DNS 失败的 fallback 查询。
- 预防措施：带副作用或异步操作的默认分支使用惰性控制流；用 first-success-then-fail resolver 验证调用次数和结果。
- 回归验证：`cargo test --locked -p chimera_server_lib --lib`（1,358 passed, 4 ignored），包含 `ip_if_non_match_reuses_dns_result_for_freedom_dial_target`。
- 重复事件：无已知关联事件。
- 是否提议升级为强制规则：否；目标 DNS 复用测试覆盖该路径。

### LESSON-20261218-003: XHTTP 关闭后 TTL 等待任务继续存活
- 发现日期（UTC）：2026-12-18
- 分类：Runtime / Lifecycle
- 严重度：Medium
- 状态：Verified
- 证据：XHTTP session 的 TTL task 只等待 TTL 或 server shutdown；连接 cleanup 已关闭 session，但 task 仍保留 session 引用到 30 秒 TTL。新增 30 秒 TTL 用例关闭已连接 session，并要求 tracked task 数立刻回到 0。
- 影响范围：大量短生命周期 split XHTTP session 会让已完成的 cleanup task 暂时保留状态，并可能拖慢服务 drain。
- 根本原因：TTL timer 没有观察 `XhttpSession.closed` cancellation token。
- 修复措施：TTL waiter 同时监听 session close 并在取消时退出。
- 预防措施：会话 cleanup timer 应同时绑定会话关闭、服务 shutdown 和超时；生命周期测试检查 task owner 登记数。
- 回归验证：`cargo test --locked -p chimera_server_lib --lib`（1,358 passed, 4 ignored），包含 `closed_xhttp_session_releases_ttl_cleanup_task_immediately`。
- 重复事件：无已知关联事件。
- 是否提议升级为强制规则：否；跟踪任务的关闭测试覆盖该生命周期。

### LESSON-20261218-004: HY2 UDP 分片未完成时创建出站资源
- 发现日期（UTC）：2026-12-18
- 分类：Runtime / Hysteria2 UDP
- 严重度：Medium
- 状态：Verified
- 证据：旧分派器在分片重组前解析目标、绑定 UDP socket、启动接收任务并登记连接；新的 pending-session 用例验证这些资源初始均不存在，Xray HY2 TCP/UDP 端到端用例（含 4 KiB UDP payload）通过。
- 影响范围：不完整或重复分片可触发不必要的 DNS、socket、后台任务和 online-session 计数，增加资源压力。
- 根本原因：把每个新 Hysteria session ID 直接建成 active outbound session，资源创建早于完整数据报和路由决策。
- 修复措施：先创建只含有界分片缓存的 pending session；完整 payload 经过域名策略、DNS 和路由之后，再创建 UDP socket、响应 task 与连接 guard。session drop 仍 abort 响应 task。
- 预防措施：新会话只持有分片状态；转发资源在完整、获准的请求上按需初始化，并保留取消 owner。
- 回归验证：`cargo test --locked -p chimera_server_lib --lib`（1,358 passed, 4 ignored）；`XRAY_BIN="$PWD/xray" cargo test --locked -p chimera_server_app --test xray_client_proxy_e2e --all-features -- --ignored --exact xray_client_can_proxy_tcp_and_udp_through_chimera_hysteria2_with_xray_defaults --nocapture`（1 passed，Xray 26.9.9 Custom）。
- 重复事件：无已知关联事件。
- 是否提议升级为强制规则：否；pending/active 资源生命周期测试及 Xray 互通用例覆盖该路径。

### LESSON-20261225-001: 本地旧工具链漏检了格式和 Clippy 问题
- 发现日期（UTC）：2026-12-25
- 分类：CI / Rust
- 严重度：Medium
- 状态：已在 Linux 使用 Rust 1.101.0 复现并验证修复。
- 证据：[CI 51688691518](https://github.com/MFSGA/Chimera_Server/actions/runs/51688691518/job/159781511757) 在 Format 步骤失败。相同代码在本地 1.98.0 格式检查通过，1.101.0 报告 gRPC 测试的闭包换行差异。修正格式后，本地严格 Clippy 检查又报告测试模块位置和 8 处 UDP 定时器分配问题。
- 影响范围：Required checks 失败。远端该次运行未执行到 Clippy。
- 根本原因：CI 使用 stable，本地默认版本较旧，两者对行尾注释的格式处理及启用的 lint 有差异。
- 修复措施：移除过时的类型注释并格式化闭包，移至文件末尾的 XHTTP 测试保持原样，UDP 定时器使用局部固定，保留原超时和重置逻辑。
- 预防措施：排查 Lint 失败时核对 runner 的工具链版本，并在修复首个失败步骤后继续检查后续步骤。
- 回归验证：`cargo +1.101.0 fmt --all -- --check` 和 `cargo +1.101.0 clippy --workspace --all-targets --all-features --locked -- -D warnings`。
- 重复事件：无已知关联事件。
- 是否提议升级为强制规则：否。

### LESSON-20261225-002 互通测试需核实客户端配置与实际传输

- 发现日期为 2026-12-25 UTC，基线为 `2b5f07f`。测试配置修复已在 Linux 回环环境验证。
- Xray 26.12.22 拒绝 VLESS 和 VMess 的嵌套 `settings.vnext`。4 项反向代理用例因客户端没有启动而等待监听超时。相同目标和用户使用扁平 `settings` 后全部通过。两种协议的扁平配置也通过了 26.7.28 的 `xray run -test`。
- Chimera Bridge 到 Xray Portal 的 H3 用例原先探测 TCP 端口，双方 ALPN 都写成了 `h2`。改为 UDP 和 `h3` 后从 Portal 日志确认 QUIC 监听。强杀 Portal 后要等 QUIC 检测空闲，测试端协商 5 秒超时，保留 12 秒就绪断言。默认配置的单独探针恢复时间约 32 秒。
- 复测时显式设置 `XRAY_BIN`，核对进程启动和传输日志，避免把缺少客户端时提前返回视为互通成功。执行 `cargo test --locked -p chimera_server_app --test vless_reverse_xray_e2e -- h3 --test-threads=1` 可复现 H3 组，7 项通过。当次 H2 方向有 3 项就绪超时，后续修复详见[兼容性记录](examples/xray-compatible/README.md#reverse-xhttp-retest-on-2026-12-25)。
- 2026-12-29 在 `6c154a57` 加本地 XHTTP 修复的基线上，Xray 26.12.22 拒绝 Trojan 和 Shadowsocks 的 `settings.servers`，5 项测试在客户端启动阶段超时。改用扁平配置后，扩展组仍有 8 项被默认私网规则阻断。仅放行测试回显服务的协议、回环地址和端口，保留策略拒绝断言。设置 `XRAY_BIN` 后运行 `cargo test --locked -p chimera_server_app --test xray_client_proxy_e2e -- --ignored --test-threads=2 xray_client_can_proxy_tcp_through_chimera_trojan shadowsocks xray_client_trojan_domain_access_policy`，基线和清理后的服务端均通过 11 项。

### LESSON-20261226-001 反向代理的上传启动与双向背压

- 在 `2b5f07f` 上使用 Xray 26.12.22 作为 Portal，HTTP/2 `stream-up` 的普通、混淆和来源转发三项都超过了 12 秒就绪时限。固定 `scStreamUpServerSecs` 为 20 秒时，旧实现发出 POST 请求头约 20 秒后才发第一帧 DATA。
- Xray 的 `transport/internet/splithttp/hub.go` 可以在首次写入填充时才把响应头发到网络。旧 Bridge 等待上传响应后才把流交给 VLESS，首包因此依赖填充定时器。参考同目录 `client.go` 的 `OpenStream`，提交 POST 后立即允许写入，后台校验响应并持续读取填充。拒绝、复位或丢弃流时，连接和请求体任务一起退出。
- 单独检查持续回显时还发现，Bridge 在目标写入阻塞时停止读取回包。四字节双工缓冲可以脱离网络复现旧实现的超时。参照 Xray 的 `proxy/freedom/freedom.go`，两个方向在同一个会话任务内并发推进，保留有界队列和半关闭语义。终止任务时只回收属于本会话的路由。
- 运行 `cargo test --locked -p chimera_server_lib --lib -- bridge_worker::tests:: outbound::xhttp_transport::` 可检查调度、错误和清理，31 项通过。让 `XRAY_BIN` 指向对应版本的官方程序后，运行 `cargo test --locked -p chimera_server_app --test vless_reverse_xray_e2e -- --test-threads=1` 可复测完整矩阵。本次先分四组执行全部 37 项，再直接用 Cargo 配合 `--test-threads=3` 运行整个目标，两次均通过 37 项。验证启动时应同时核对请求头、首帧 DATA 和响应头的先后顺序，持续传输另测双向背压。

### LESSON-20261226-002 输入别名必须验证到转发和认证结果

- 在 `ebb0086` 上用 Go Xray 26.12.22（`cb0b20e`）对照，同一条 Freedom `firewall` 拒绝规则下，Chimera 仍向回环目标转发了 TCP 和 UDP 数据。只写 `users` 的 VLESS 配置通过检查，实际登录却失败。无效 `decryption` 字符串在启动和检查错误中可见。
- 原编译器只读取 `finalRules` 和 `clients`，还把省略的网络限制成 TCP。字段验证直接拼接了配置值。修复时保留缺失、空值与空列表的区别，按 Go 的优先级选取单个列表。检查已知字段的大小写变体和冲突，用户索引与配置校验共用 UUID 解析，错误只报告位置和约束。
- 本地验证通过。运行 `cargo test --locked -p chimera_server_lib --lib -- freedom vless_users_alias vless_invalid_ compiled_user_index`。将 `XRAY_BIN` 指向已核验的官方二进制后，运行 `cargo test --locked -p chimera_server_app --test xray_client_proxy_e2e -- --ignored --test-threads=1 xray_client_vless_freedom xray_client_vless_users`。用合成错误值分别检查启动和 `--check` 的两个输出流，确认字段名和入站标签可见、错误值不可见。策略测试应同时核对目标端是否收包，避免把启动失败当成拒绝成功。

### LESSON-20261226-003 校验必须覆盖实际发包和运行中的用户发布

- 在 `34de33f` 上，明确拒绝的 HY2 与 TUIC UDP 数据仍到达回环目标。两条路径只读取 Freedom 的标签。复用会话只能缓存解析结果，必须对每个完整数据报检查当前出口和全部候选地址，再把批准的地址交给发送端。IPv4 映射地址按 IPv4 判定，分片按关联及包号分组。
- 同一版本的 HandlerService 接受不支持的 VLESS 解密参数和无效长 ID。原适配器的 protobuf 字段及独立用户转换遗漏了静态配置的约束。共享编译步骤，区分文件和旧面板的缺省值，在初始注册和在线更新时都检查 Vision 所需的传输能力。失败后核对用户快照、监听任务和错误中是否含原始输入。
- 复现检查可运行 `cargo test --locked -p chimera_server_lib --lib -- quic_udp packet_ids_are_scoped handler_vless vless_unsupported_security`。设置已校验的 `XRAY_BIN`，运行 `cargo test --locked -p chimera_server_app --test xray_client_proxy_e2e -- --ignored --test-threads=1 hysteria2_with_xray_defaults`。先放行再拒绝，验证目标端未收包，最后再验证放行。

### LESSON-20261226-004 并行准备服务时日志器只能安装一次

- 同一份无计量库测试二进制，单线程运行 `tests::prepare_server_runtime_` 12 次均通过，四线程运行 12 次有 10 次报告已设置全局 trace dispatcher。全库偶尔通过会漏掉这个问题。
- 两个初始化调用都可能在 reload 句柄发布前进入首次安装。用同一把状态锁串行执行安装和重启，安装成功后才记录配置。正常写日志和转发不获取这把锁。
- 用 `cargo test --locked -p chimera_server_lib --lib --no-default-features --features protocols -- tests::prepare_server_runtime_ --test-threads=4` 重复启动新进程。再单独运行 `cargo test --locked -p chimera_server_lib --lib log::tests::concurrent_logger_installation_and_restart -- --exact`，避免已安装的全局订阅器掩盖首次注册竞争。

### LESSON-20261226-005 Release 必须执行 mKCP 数据入队

- 用官方 Xray 26.12.22 检查 VLESS/mKCP，旧标准版和仅协议版 Release 都是 0/24 次回显成功，调试构建通过 24/24。原有分段单测在 Release 下实际生成 0 段，预期 3 段。
- `debug_assert!` 包含了有副作用的 `push_payload`。移除调试断言时也移除了入队操作。修复后先执行操作，只对返回值做调试断言。
- 运行 `cargo test --locked --release -p chimera_mkcp --features runtime --lib`，17 项通过。再用真实客户端验证两个修复版本各 24/24 次回显成功。

### LESSON-20261226-006 Shadowsocks 2022 响应头需要一起提交

- 本机 SS2022 AES-128-GCM 的 24 项时序用例中，旧标准版和仅协议版均只通过 11 项，Go Xray 26.12.22 服务端通过 24 项。目标已收到数据，客户端却看到 EOF。
- Xray 的 `proxy/shadowsocks_2022/stream.go` 中 `ReadTCPResponse` 一次读取盐和固定头。原实现将盐、头和标签拆成多次写入。首响应改为预留头部后原位组帧，再一次提交，保持认证与后续流处理不变。TCP 仍可能发生短读。
- 运行 `cargo test --locked -p chimera_server_lib --lib first_response_is_submitted_as_one_frame` 验证空、最小、普通和最大载荷；两个修复版 Release 对同一客户端各通过 24/24 次时序测试。

### LESSON-20261229-001 吞吐量计时必须校验实际回传

- 本地复现，Linux，`6c154a57`。给 `bench/throughput.py` 的 `measure_throughput` 输入确认字节、2 字节数据和 EOF，请求大小为 1,024 字节，旧实现仍用 1,024 字节计算下载速率。确认字节和数据合并到达时，部分下载还会发生在计时开始前。
- 两套 Python 压测共享完整读与回显校验。回显端等下载指令后再发送，接收端按约定长度计时，内容不符或提前断开都让该轮失败。旧版数据不能直接作为新版的回归基线。
- 验证命令为 `python3 -m unittest discover -s bench -p test_proxy_io.py`。本地 SOCKS、VLESS、VLESS REALITY 各通过三轮双向 32 MiB 回环校验，后两项使用工作流固定的 Xray 26.7.28。

### LESSON-20261230-001 受管会话回归

- 2026-12-29 UTC，Linux 本地隔离网络。旧节点管理链路按在线地址清理连接。A 与 B 共用地址、各有两条 VLESS 长连接时，手动断开 A 返回成功，实际四条旧流全部退出。新建连接仍然可用。共享地址无法证明连接归属。
- `e56992e` 及前置提交将已认证身份绑定到入站代次和授权代次，按逻辑流发信号，以最后一个持有者退出作为完成条件。调用端也必须停用按地址回退。单独更新服务端仍无法阻止旧管理端按地址断开连接。
- 预防和验证可运行 `cargo test --locked -p chimera_server_lib --lib session::control` 和 `cargo test --locked -p chimera_server_lib --lib vless_reverse`。配合新版 rnode 和 Backend，用 Xray 26.12.22 与本地客户端保持同地址的四条流，检查 A 的已选流退出、B 的原流继续收发，再验证 A 可重连。另测同一 HTTP/2 连接复用、移出一个入站及换密。以上均已在本地通过。

### LESSON-20261230-002 保留授权与对照版本

- `10210cc` 前，Shadowsocks 别名用入站解析器能成功启动，但 gRPC 查询返回的算法编号是 0，预期为 5。节点据此可能将保留用户误判为换密。查询现已复用入站解析器。回归用例为 `cargo test --locked -p chimera_server_lib --lib shadowsocks_query_preserves_accepted_method_aliases`。
- 旧对照把 Xray 绑定失败保留标签、移除入站后保留旧隧道视为固定行为。用自行编译的 v26.12.22 实测两项失败，核对上游 `2e4c13d8` 和 `760df396` 后，`38dda7c` 按版本严格断言两处变化，独立保留 Chimera 对非受管隧道的断言。设置 `XRAY_BIN` 后运行 `cargo test --locked -p chimera_server_app --test grpc_xray_compat_e2e -- --include-ignored --test-threads=1`，8 项通过。

### LESSON-20261230-003 已认证的 VLESS 会话必须随账号撤销

- 在 `227b2613` 上，普通 VLESS 用户被删除后新连接失败，旧 TCP、原生 UDP 和 XUDP 仍能回显。移除整个入站也会遗留旧 TCP 流。Xray 26.12.22 在相同操作后停止转发。
- 只替换认证表不会通知已经持有认证结果的会话。按账号实例撤销，入站单独持有监听代次。已发布的旧快照、可重连的 UDP 后台任务和正在等待绑定的请求都需要覆盖。
- 验证时设置 `XRAY_BIN`，运行 `cargo test --locked -p chimera_server_app --test grpc_xray_compat_e2e -- --include-ignored --test-threads=1 vless_revocation::`。同时运行 `cargo test --locked -p chimera_server_lib --lib -- global_xudp::lifetime_tests inbound::identity::vless_store_tests`。检查另一账号可继续回显、同名重加不会恢复旧流及目标端不再收到数据。

- 复查时用只有 1 字节容量的双工流复现了 Reverse 套接字滞留，另用两账号复现 XUDP 冲突后缺少 END。物理驱动的取消必须覆盖阻塞写、关闭和路由队列。解码器已经登记的 NEW 即使还没有后台任务，也要回送 END 释放编号。可运行 `cargo test --locked -p chimera_server_lib --lib -- dropping_lease_releases cross_account_global_id`，修复前两项均超时。

### LESSON-20261230-004 加密握手的时间边界和会话票据

- 第一个候选能完成串行连接。并发复用票据及 1 秒认证超时搭配 1.3 秒握手填充时，出现断流，Go 服务器在相同用例中正常转发。
- 票据要在第一个响应字节可见之前发布。加密协商和后续 VLESS 认证各自计时，并限制执行握手的并发数。
- 在临时目录生成测试凭据，设置 `XRAY_BIN` 并运行 `cargo test --locked -p chimera_server_app --test xray_client_proxy_e2e -- --ignored --test-threads=1 xray_client_vless_encryption`，另运行 `cargo test --locked -p chimera_vless_wire --features encryption`。验收包含并发连接和失败后的状态回收。

### LESSON-20261230-005 路由条件缺省、空列表和零值必须分开

- 默认拒绝出口配合 `inboundTag` 和 `vlessRoute` 放行时，数字 `0` 或逆序区间 `"43982-43981"` 曾让目标收到连接。Go 26.12.22 与 `cfae0322` 的目标均未被访问。
- 共享端口解析器翻转了区间，gRPC 又把显式空列表折叠成缺省。保留字段存在性，按 Xray 的 16 位路由字处理数字和范围。使用字符串 `"0"` 才能精确指定零。
- 运行 `cargo test --locked -p chimera_server_lib --lib routing_vless_route_empty_proto`，设置 `XRAY_BIN` 后运行 `cargo test --locked -p chimera_server_app --test xray_client_proxy_e2e -- --ignored xray_client_vless_route_explicit_zero_and_billing`，核对目的端接收次数和同一账号两次请求的流量增量。

### LESSON-20261230-006 回落验证需要观测实际接收端

- 旧逻辑等待 17 字节导致短首包超时，TLS 按规则打分会漏掉继承路径，REALITY 使用空域名导致未知用户错误进入默认回落。Xray 26.12.22 和主线的指定目标都能收到请求。
- 认证前只看有限前缀，按域名、ALPN、路径分层选择。传入认证成功的 REALITY 握手域名。外层认证失败仍由 REALITY 自己处理。
- 设置 `XRAY_BIN` 后执行 `cargo test --locked -p chimera_server_app --test xray_client_proxy_e2e -- --ignored --test-threads=1 reaches_vless`。校验目标、默认目标和被禁止目的地的连接次数以及实际收到的头部和负载。

- 复核时又复现了启用 HTTP 嗅探后回落偏离固定目标、管理查询把域名解析为 IP、三段请求提前选默认路径。固定目标保留路由安全检查，管理查询保留字面域名，分片共用绝对截止时间。执行 `cargo test --locked -p chimera_server_lib --lib -- handler_vless_fallback_roundtrip fragmented_fallback_path` 和上述实进程检查。

### LESSON-20261230-007 反向隧道的出口归属与计费

- 旧实现按配置或标签发布和撤下出口。真实 Xray 的两个账号可以共享一个出口，删除其中一个只关闭该账号的会话。另一个对照中，6 字节保活帧在 Go 上记为 6 字节，原服务端记为 0。
- 每个实际使用过该出口的账号持有一份注册。撤销时同时校验出口实例，按实际读写统计解码后的 Mux 字节，排除外层握手。
- 设置 `XRAY_BIN` 后运行 `cargo test --locked -p chimera_server_app --test grpc_xray_compat_e2e -- --include-ignored --test-threads=1 shared_reverse_holders` 和 `cargo test --locked -p chimera_server_app --test vless_reverse_xray_e2e -- --ignored --test-threads=1 remove_one_xray_bridge_account`。验证存量流、剩余账号、新建同名出口和上下行计数。

### LESSON-20261230-008 默认出口和 Reverse 控制帧

- 删除默认黑洞后，旧实现将下一个普通出口提升为默认。实际直连目标收到 VLESS 连接，Go 对照未连接。用独立状态保存默认出口，刷新规则或删除最后一个反向出口不得重置这个状态。
- 容量为 2 字节的 Vision 连接上，首个 ACTIVE 包因发送任务等下一帧才刷新而超时。每帧刷新并保留外层取消语义。
- 执行 `cargo test --locked -p chimera_server_lib --lib -- removed_default_is_sticky reverse_vision_flushes_active reverse_link_stops_on_eof`。设置 `XRAY_BIN` 后执行 `cargo test --locked -p chimera_server_app --test grpc_xray_compat_e2e -- --include-ignored removed_default` 检查目标接入次数。

### LESSON-20261230-009 动态入站需要验证实际数据路径

- 官方 CLI 的 28 组下发和转发用例，旧接收器仅通过 3 组。即使类型已能识别，只在管理机存在的证书路径仍会造成启动失败。另一个用例中，TLS 在 PROXY 头之前读取导致 WSS 断开。两个 Go 参考版本都能完成这两条路径。
- 动态证书优先采用随消息发送的内容。PROXY 头由物理连接读取一次。回读时保留透明代理模式及规范化的嗅探排除规则，避免一个带空格的网段让所有入站列表查询失败。
- 设置 `XRAY_BIN` 后运行 `cargo test --locked -p chimera_server_app --test xray_client_proxy_e2e -- --ignored --test-threads=1 vless_dynamic::xray_api`。运行 `cargo test --locked -p chimera_server_lib --lib received_vless` 复查列表和拒绝分支。

### LESSON-20261230-010 前置代理和回落地址

- 固定版本的 Go 参考实现将代理声明的源地址和目的地址传给回落目标。只取源地址会把物理监听地址写成目的地址。旧解析器还接受超过 4096 字节的 v2 负载。最小 VLESS 构建少了原本由 WebSocket 间接带入的解析能力。
- 物理连接负责读取一次头部、核验长度并交接两端地址。依赖由调用方直接声明，分别验证最小和默认构建。
- 设置 `XRAY_BIN` 后执行 `cargo test --locked -p chimera_server_app --test xray_client_proxy_e2e -- --ignored --test-threads=1 vless_dynamic::xray_api_vless_proxy` 对照回落头和长度边界。执行 `cargo check --locked -p chimera_server_app --no-default-features --features minimal-vless-core`。

### LESSON-20261230-011 入站端口组必须完整生效

- 旧管理入口只读端口列表的首项。真实 Xray CLI 下发两个端口时可能得到成功，第二个端口却没有监听。只验证 RPC 状态会漏掉这个问题。
- 文件与管理入口共用集合检查。所有端口归属同一代入站，先完成全组绑定，再启动任务和注册统计身份。任一端口失败都保留重试能力。
- 设置 `XRAY_BIN` 后执行 `cargo test --locked -p chimera_server_app --test xray_client_proxy_e2e -- --ignored --test-threads=1 port_group`。逐个检查端口的真实转发，验证失败回滚、重试、删除、重建和旧连接关闭。

### LESSON-20261230-012 公开 TCP 接口也需要完整生命周期

- 单独调用 `start_tcp_server` 时，中止监听后握手中和已认证的连接仍存活。改为任务持有各端口的监听循环，并在退出时清理私有管理器中的对应入站。两种连接关闭后，标准监听器在 Linux 立即重绑仍报 EADDRINUSE。
- 观察 Linux TCP 状态，端口只余 TIME_WAIT。三轮对照中，旧套接字不设置 SO_REUSEADDR 时标准监听器均无法重绑，设置后均可重绑。仅在 Unix 的 TCP 监听路径启用该选项。
- 执行 `cargo test --locked -p chimera_server_lib --lib standalone_tcp_listener_shutdown` 和 `cargo test --locked -p chimera_socket --lib`，覆盖单端口及双端口退出、连接终止与 Unix 立即重绑。

### LESSON-20261230-013 IPv6 回环与客户端身份必须可验证

- 独立网络命名空间中可绑定 `::1`，但 `getent ahosts localhost` 仅返回 `127.0.0.1`，服务端日志记录了访问 localhost 被拒绝。REALITY + Vision 的 IPv6 监听器收不到请求。改用服务端静态 DNS 记录，分别验证 IPv4 域名、IPv6 字面地址及域名。
- Hub Overlay 矩阵中 `allowed-ws-client.json` 和 `denied-xhttp-auto-client.json` 的 SOCKS 端口同为 39683，拒绝探针收到了回显。该次运行无法证明请求经过了被拒绝的客户端。生成配置时同时保留各端口的 TCP 和 UDP 套接字直至启动进程前，避免重复使用临时端口。
- 在具备 IPv6 回环的环境中指定 `XRAY_BIN`、`CHIMERA_BIN` 和 `REQUIRE_VLESS_IPV6=1`，分别运行 `cargo test --locked -p chimera_server_app --test xray_client_proxy_e2e -- --ignored xray_client_can_proxy_tcp_through_chimera_reality_vision` 与 `REQUIRE_HUB_IPV6_OVERLAY=1 cargo test --locked -p chimera_server_app --test vless_reverse_xray_e2e -- --include-ignored xray_clients_are_isolated_by_hub_overlay_access_rules_before_edge_dispatch`。

### LESSON-20261230-014 区分隧道退出和服务器取消

- 全功能测试中，恢复连接的 TUN UDP 用例在释放 Portal 租约后仍断言必须强制取消一个任务。连续 16 次均已自然退出。释放租约会关闭对应的 worker。
- 分开构造保留两端的强制取消和仅撤销 Portal 的主动退出，分别验证取消 1 个与 0 个任务，两者都须归零。`cargo test --locked --workspace --all-features --lib -- tun_reverse_udp_without_worker dropping_reverse_portal_drains`。

### LESSON-20261230-015 Reverse REALITY 对照应在离线环境可重复

- 在仅开启回环的命名空间中，Go Bridge 到 Go Portal 的 REALITY Vision 测试连接重置，目标收到零字节。两个 Reverse 方向的旧配置均指定了公网 TLS 目标，依赖外部 DNS 和互联网连通性。
- 仅替换目标为共享的本地 TLS 监听器，保留双方 REALITY 参数及身份验证。Go 双端和两种交叉方向均已通过。同步用例持有运行时直至客户端与服务端退出。
- 指定 `XRAY_BIN`，在仅有回环的网络中运行 `cargo test --locked -p chimera_server_app --test vless_reverse_xray_e2e -- --include-ignored --test-threads=1 xray_bridge_vision_to_reference_portal_over_reality xray_bridge_vision_to_chimera_portal_over_reality chimera_bridge_round_trips_xray_portal_over_reality_vless_reverse`。

### LESSON-20261230-016 默认出口由位置决定，匿名出口不能按名称删除

- 使用相同的 VLESS JSON，只有省略 Freedom 的 `tag` 时两个 Go 版本通过检查、Chimera 拒绝。写空字符串时三者都能启动。原管理接口又拒绝追加匿名出口。
- 文件缺省、null 和空字符串均解析为匿名出口。允许多个匿名项，不允许按空标签查找和删除。保持具名标签的唯一性，以及匿名出口上的入站与用户计费。默认出口按选定位置保留。
- 直接构造的 gRPC 请求省略了发送配置，未覆盖真实 `xray api ado`。两个版本都携带有类型的空 SenderConfig，修复前普通新增请求被拒。接受该默认值，验证列表先返回匿名项及默认发送设置，拒绝未实现的非空发送参数。
- 指定 `XRAY_BIN` 并运行 `cargo test --locked -p chimera_server_app --all-features --test grpc_xray_compat_e2e -- --include-ignored --test-threads=1 vless_untagged_default`。真实连接上验证 Reverse 注册和撤销、已有连接及新建连接回显、重复匿名添加和错误删除。

### LESSON-20270101-001 精简特性测试应先通过无关的输入校验

- 2027-01-01 在 Linux 复测 `1c8b525`。仅启用 Tsubasa 和流量统计时，配置脱敏用例用了未编译的 VLESS，解析在协议名处停止。增加 VLESS 后，未编译 mKCP 的调度用例给 VLESS 配置了端口 0，构造监听计划时就失败。两项都没有检查到预期行为。
- 配置用例使用各特性组合都能识别的 XHTTP。监听计划用例指定有效的非零端口，仍要求在绑定前拒绝未编译的传输。保留原有脱敏和拒绝断言，不改运行时校验。
- 回归运行 `cargo test --locked -p chimera_server_lib --no-default-features --features tsubasa,traffic --lib`，再将特性改为 `tsubasa,traffic,vless` 复测。两组均通过，未将忽略项计入通过数。

### LESSON-20270101-002 集中建流要测首包和交接队列

- 2027-01-01 在 Linux 回环复测 `d0960b1`，传输库为 `0e2eaef`。将 512 条 UDP 流分到 32 个会话中，同时发起并逐流检查首包回显。总数低于 1,024 的并发上限，仍会收到重置。监听驱动和接收端共用一个任务，驱动连续读取时能填满 256 个交接槽。另用 4 个会话复测，独立数据报先于 Streams 令牌到达时，原来的 32 条暂存上限会导致部分流收不到首包。
- 在传输层跨会话累计交接数，每 32 条让出执行权。服务端先取走已就绪的流，再轮询驱动。对提前到达的小报文同时限制条数和字节数，保留令牌、流号和 OPEN 校验。队满仍拒绝，UDP 仍可能丢包。
- 回归运行 `cargo test --locked -p chimera_server_lib --no-default-features --features tsubasa,traffic --lib tsubasa_udp_burst_exceeding`，核对 512 条流被接管、跨批次双向数据及停止后重绑。另用 Go 和 Rust 客户端检查 32 和 4 个会话中所有流的首次及后续回显。建流成功率应与稳态吞吐分开记录。

### LESSON-20270102-001 单工作线程下要同时测吞吐和排队长尾

- 2027-01-02 在 Linux 回环复测 `a82426c`，传输库为 `e6a38c2`。将服务端限制为一个工作线程，64 个会话共用 1,024 条已预热的 UDP 流。每流一次只等待一个 128 字节回显，每轮共 65,536 次。Go 314.72 和 Rust 客户端各做 8 轮，P99 中位数分别为 118.9 和 122.7 ms。只看吞吐和 P50 会漏掉一部分流长期得不到执行机会的问题。
- Tokio 1.55.1 的多线程执行器把本地就绪队列溢出的任务移入全局队列。持续就绪的流反复填充本地队列，唯一的工作线程较少优先取全局任务。对照中只改变检查间隔，同时记录队列深度和每条流的完成时间。每两次调度优先检查一次能进一步降低 P99，但在其他物理核持续复制数据时有明显的吞吐损失。
- 内置多线程运行时在启动配置含 Tsubasa 且只有一个工作线程时，改为每 24 次调度优先检查一次。上述 P99 降至 64.4 和 64.9 ms，P50 分别由 1.86 和 1.75 ms 升到 2.05 和 1.99 ms。该选择影响此运行时的其他入站。多工作线程、显式单线程执行器和外部运行时保留原有选择。
- 本地回归通过。运行 `cargo test --locked -p chimera_server_lib --no-default-features --features tsubasa,traffic --lib tsubasa_queue_interval_respects_worker_override_and_other_inbounds` 核对选择条件。升级调度器后，按 [tsubasa-rs 的单核示例](https://github.com/MFSGA/tsubasa-rs/blob/6b61195a0db638be181b45f6c258329982d229ff/interop/udp-forward/README.md)对照两版，保持客户端和服务端 CPU 分离，检查 512 流、1,024 流和固定发送速率。该示例使用 Go `c3939fd`。另测额外内存访问和同一运行时的低频 TCP 请求。以上数值是本机观测。

#### 单入站自动选择执行器的复测

- 对照 `8e2c764`，按[固定的压测工具](https://github.com/MFSGA/tsubasa-rs/blob/6b61195a0db638be181b45f6c258329982d229ff/interop/udp-forward/README.md)运行单核、明细计量、8 轮，每轮 65,536 次有效回显。使用 Go `c3939fd` 与 Rust 客户端，分别测 peak、many、small、large。CLI 对单个 Tsubasa 入站自动选用当前线程执行器，持续繁忙时每 128 次调度轮询 I/O。
- 1,024 流下两种客户端的 P99 分别从 64.08、64.06 ms 降至 12.07、10.41 ms。代价为 P50 从约 2 ms 增到约 9 ms，吞吐分别从 116.82、116.60 降到 110.61、112.91 Mbps。512 流吞吐升至 128.64、129.89 Mbps。八个组合按吞吐比取几何平均为 +0.22%，差值很小。
- 另用计数器复测 Rust 客户端。1,024 流下每轮服务端 epoll_wait 约从 3,114 次降至 2,058 次。常规构建从进程 stime 估计的八组内核 CPU 时间综合上升约 1%，时钟分辨率仅为 10 ms。轮询次数减少不能证明内核总耗时下降。
- 回归时同时检查忙碌和空闲时的退出、重绑以及同会话 TCP/UDP。库调用方显式指定 `MultiThread` 可以保持原调度。CLI 回退该提交即可恢复之前的自动选择。混合入站在启动时维持原调度，热更新不重建运行时。

### Tsubasa 单核转发中的目标空读

- 上版 `544f609` 在单条回复之后立即探读下一条。每流只有一个未完成请求时，成功读取后通常紧跟一次 EAGAIN。只删掉探读会把空读推迟到下一次等待。未经检查直接清除就绪状态则可能搁置后续回复。
- Linux 使用已有发送期间同时在途的回复，最多按 32 个套接字进行一次零超时检查。确认空闲才清除旧通知，保留新到报文和错误。已有突发直接限量读取。单工作线程自动选择的当前线程执行器同时从每 128 次调度改为每 96 次检查 I/O。以下结果包含两项改动，无法单独归因。
- 按 [UDP 转发压测入口](https://github.com/MFSGA/tsubasa-rs/blob/6b61195a0db638be181b45f6c258329982d229ff/interop/udp-forward/README.md) 对比相同 release 特性和明细统计，服务端单核，每组 8 轮，每轮 65,536 次回显。按 Go、Rust 客户端顺序，1,024 流吞吐从 117.83、117.73 升至 126.23、125.93 Mbps，P50 从 8.75、8.80 降至 8.13、8.22 ms，P99 从 11.74、10.02 降至 11.30、9.35 ms。Go 客户端的 P99.9 从 14.25 升至 14.74 ms。八组负载的吞吐比几何平均提高 6.03%，服务端进程 CPU 每回显降低 6.50%。
- 另在 Rust 客户端下运行三轮独立计数，1,024 流时服务进程的 recv 和无源地址 recvfrom 共计 196,608 次成功读取，EAGAIN 从 196,608 降至 4,109 次，新增 6,141 次零超时 poll。等长突发没有触发跨套接字检查。
- 回归运行 `cargo test --locked -p chimera_server_lib --no-default-features --features tsubasa,traffic --lib session::tsubasa::udp`。检查迟到通知、零字节回复、锁忙回退、取消、ICMP 和写背压。另在隔离回环对比 peak、many、small、large 和同流突发。将探读计数和常规测速分开，按服务端内核时间核实实际成本。空读减少的比例不能直接换算为 CPU 收益。
- 延长至每轮 524,288 次回显后，1,024 流下四轮中位吞吐仍提升 3.67% 和 5.83%，P50 降低 3.73% 和 5.18%，进程内核时间降低 2.63% 和 2.37%。Go 客户端的 P99 从 9.71 升到 9.97 ms，Rust 客户端从 9.55 降至 9.23 ms。保留长测对照，不能从短测推断所有负载的尾延迟都降低。
