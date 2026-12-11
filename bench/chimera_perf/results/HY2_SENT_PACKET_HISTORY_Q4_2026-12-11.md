# HY2 sent-packet history Q4 A/B (2026-12-11)

## Goal and scope

Measure whether replacing Quinn's sent-packet `BTreeMap` with a compact sorted history improves local HY2 forwarding. This is a Server-only comparison: one fixed Chimera Client, one fixed Hysteria 2 over QUIC/TLS workload, one fixed target and API probe, and only the Server binary changes. The change is a vendor-level Quinn patch (risk L3); it does not alter protocol configuration or wire behavior.

The baseline is Server `master` at `811ff0db45f55df0a318e1ab63751381a737e605`. The candidate is that exact source plus the sent-packet history patch. The patch stores sorted packet slots in a `VecDeque`, uses an append fast path for increasing packet numbers, leaves bounded tombstones for ACK/loss removals, and compacts or shrinks storage at bounded thresholds. It preserves lookup, range, and iteration behavior and avoids moving remaining `SentPacket` values for every removal.

## Method and fixed variables

- Environment: Linux x86_64, AMD Ryzen 7 5800, kernel 6.18.35. Client, Server, and target ran on the same host; all benchmark processes were pinned to CPUs 0–7 and used Linux loopback.
- Historical dataset Client: the same Chimera Client release binary for all cells, SHA-256 `c0542e5a342784788523b92d9fa4462321ead1ba44138f8ce7219f60269a0000`. The contemporaneous Client benchmark record associates it with source commit `ffb23ac6cc1d90360f417b5c2c3342dfb74dc677`; the Server summary itself stores only the binary hash, so that source-to-binary association is not independently recoverable from these JSON files.
- Server: same HY2 configuration and build profile; only the baseline or candidate binary changed. Baseline SHA-256 `39de18f093be85fbd0df3f21131095594308b178052062340064f3a363d766c0`; candidate SHA-256 `588713bd65073e2159d8f55a7cf6bc6eff6e7ada7a6f90d8c03ca4b5033db87e`.
- Protocol and workload: Hysteria 2 over QUIC/TLS, Client Q4, eight concurrent upload flows plus eight concurrent download flows, 64 MiB per flow and direction, with a 90-second measurement window. Both directions ran concurrently.
- Foreground probe: HTTP/1.1 through the Client SOCKS5 listener at a fixed 40 requests/s, 64 workers, and a 256-byte response. Each cell measured a 10-second idle baseline and a 90-second loaded interval.
- Correctness: before each timed cell, all 16 flows transferred and fully verified 1 MiB in each direction. Timed throughput samples did not hash every byte; the generator checked completed-flow and exact delivered-byte totals. All 30 prechecks passed.
- Sampling: three separately started five-pair blocks, each using the order baseline/candidate, candidate/baseline, baseline/candidate, candidate/baseline, baseline/candidate. The reusable result validator checked that every block contained 10 cells, five per Server, all prechecks passed, API results were complete with zero errors, and both Server hashes were recorded.
- The normal Quinn GSO/GRO runtime path was left unchanged. No interface offload setting was forced or disabled.

The historical Client, generator, and target binary SHA-256 values were respectively `c0542e5a342784788523b92d9fa4462321ead1ba44138f8ce7219f60269a0000`, `85aa66b893b4fcebe9bf802772728632bc1211d01a520cfb3eeb2dced141aa97`, and `60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b`. The candidate Server source diff SHA-256 is `c4e826d5a55cf8c487b26985d5973912b3ff53436e8bd171596c403858c43f45`.

## Results with the earlier Client build

Each Server has 15 timed samples. Throughput and CPU/GiB rows show per-Server medians; paired deltas compare corresponding baseline/candidate cells.

| Metric | Baseline | Candidate | Candidate change |
|---|---:|---:|---:|
| Combined upload + download goodput | 13.798 Gbit/s | 13.930 Gbit/s | +0.96% by arm medians; paired median +0.96% |
| Upload goodput | 6.632 Gbit/s | 6.706 Gbit/s | +1.11% by arm medians; paired median +0.61% |
| Download goodput | 7.158 Gbit/s | 7.231 Gbit/s | +1.02% by arm medians; paired median +1.02% |
| API p95 under load | 33.493 ms | 32.246 ms | −3.7% descriptive median |
| API p99 under load | 56.717 ms | 52.692 ms | −7.1% descriptive median |
| Server CPU time per 90-second cell | 229.42 s | 226.82 s | −1.13% by arm medians; lower in 14/15 pairs |
| Server CPU per delivered GiB | 1.712 s/GiB | 1.675 s/GiB | −2.12% by arm medians; paired median −2.65% |
| Maximum observed Server HWM | 369.6 MiB | 356.9 MiB | Candidate lower by 12.7 MiB |
| Maximum observed Client HWM | 122.1 MiB | 126.6 MiB | Candidate higher by 4.5 MiB |
| Loaded API errors | 0 / 54,273 | 0 / 54,324 | No errors in either arm |

Paired combined-goodput changes by five-pair run were:

| Run | Candidate change for each paired cell |
|---|---|
| 1 | +0.90%, −1.43%, +5.68%, +4.16%, +0.96% |
| 2 | +1.65%, +0.85%, +1.63%, −0.68%, +2.26% |
| 3 | +0.79%, +3.24%, +2.79%, −0.67%, −2.70% |

| Five-pair block | Baseline median | Candidate median | Paired goodput median | Paired Server CPU median |
|---|---:|---:|---:|---:|
| 1 | 13.798 Gbit/s | 13.929 Gbit/s | +0.96% | −0.97% |
| 2 | 13.710 Gbit/s | 13.983 Gbit/s | +1.63% | −1.56% |
| 3 | 13.836 Gbit/s | 13.909 Gbit/s | +0.79% | −1.25% |

The candidate had higher combined goodput in 11/15 pairs. The paired median gain is 0.96%; the exact two-sided sign test is p=0.118 and the distribution-free order-statistic interval (coverage at least 95%) for the paired median is −0.67% to +2.79%. The t-based 95% interval for the paired mean is +0.09% to +2.50%, but it is sensitive to several larger positive pairs. Treat the throughput result as a small positive trend, not a confirmed throughput increase.

Server CPU time was lower in 14/15 pairs (paired median −1.37%; nominal exact two-sided sign test p=0.001). The paired Server CPU median was lower in all three five-pair blocks. Normalized CPU per delivered GiB was also lower in 14/15 pairs. This is the clearest measured benefit: the candidate delivered similar throughput with less Server CPU. API latency medians were lower in the candidate arm, but paired API changes were noisy and do not establish a latency improvement.

The statistical checks treat paired cells as independent; because all blocks share one host and one workload, temporal correlation may make the nominal p-values optimistic. The three block medians and per-pair values are included so the direction and spread can be inspected directly.

## Recheck with the latest Client code

To avoid basing the Server decision on an older Client implementation, the same Server A/B was repeated with the latest performance-relevant Client code at commit `3c710b8079cffb32ce8a7e40f20b525a801b2f78` (binary SHA-256 `b702c22265aa7721ee6b327fa404516156ad9a2854e445dd17a8c49100926f67`). This is a separate five-pair ABBA block and is not pooled with the earlier Client results. The Server binaries, generator, target, network, Q4 pool and workload were unchanged. All five warm-ups passed; all ten timed cells delivered their expected flow and byte totals; the API probe completed every scheduled request with zero errors.

| Metric | Baseline Server median | Candidate Server median | Candidate change |
|---|---:|---:|---:|
| Combined upload + download goodput | 13.683 Gbit/s | 13.889 Gbit/s | +1.50% by arm medians; paired median +0.46% |
| Upload goodput | 6.602 Gbit/s | 6.703 Gbit/s | +1.53% by arm medians; paired median +1.54% |
| Download goodput | 7.271 Gbit/s | 7.220 Gbit/s | −0.70% by arm medians; paired median −0.51% |
| Server CPU time per 90-second cell | 230.95 s | 227.31 s | −1.58% by arm medians; paired median −1.19%, lower in 4/5 pairs |
| API p95 under load | 34.206 ms | 33.654 ms | −1.61% descriptive arm medians; lower in 3/5 pairs |
| API p99 under load | 58.911 ms | 54.140 ms | −8.10% descriptive arm medians; lower in 3/5 pairs |
| Maximum observed Server HWM | 313.2 MiB | 337.2 MiB | Candidate higher by 24.0 MiB |
| Loaded API errors | 0 / 18,116 | 0 / 18,095 | No errors in either arm |

Paired combined-goodput deltas were −1.13%, +2.32%, +0.46%, +1.68%, and −2.69%; the candidate won 3/5 pairs. Paired Server CPU deltas were −0.46%, −3.00%, −1.19%, −1.58%, and +0.14%. Individual upload and download rates sometimes moved in opposite directions while combined goodput stayed close, so the headline comparison uses their sum. With only five pairs and visible within-pair variation, this recheck supports a small CPU-efficiency trend but does not establish a reproducible throughput or API-latency gain. The higher observed Server memory high-water mark is a cost to monitor in follow-up runs.

The same validation script accepted this latest-Client summary and rejected its incomplete/error-injected regression fixtures. The summary records the fixed binary hashes, sample order, workload settings, warm-up checks and all ten timed cells.

## Decision and limits

The bounded sent-packet history change is worth retaining as a Server CPU-efficiency optimization. The evidence supports about 1–3% less Server CPU per unit of delivered traffic in this local workload. It does **not** establish a material maximum-throughput increase: the paired median goodput gain is below 1% and its distribution-free interval includes zero. The tested runs had combined-goodput arm medians of 13.8–13.9 Gbit/s; one baseline cell reached 14.185 Gbit/s. These values describe this workload and do not establish a hard host ceiling.

This result applies only to the tested Chimera Client/Chimera Server Q4 loopback combination. It is not a comparison with the official Go Hysteria Server, does not establish WAN or Bsy performance, and does not show the same gain at other connection counts, RTTs, loss rates, or Client implementations. The current-Client recheck retained the normal Quinn GSO/GRO path; no GSO/GRO ablation was performed.

One earlier temporary run was excluded: its script described five repetitions but actually produced only one baseline and one candidate cell. The new validator rejects that two-cell summary before analysis.

## Verification

- Isolated Quinn crate tests: 307 unit tests passed and 3 documentation tests passed, including the bounded pinned-packet and high-water capacity-shrink regressions.
- Server library: `cargo test -p chimera_server_lib --lib` — 1352 passed, 4 ignored.
- Workspace lint: `cargo clippy --workspace --all-targets --all-features -- -D warnings` — passed.
- Release binary: `cargo build -p chimera_hysteria2_server --release` — passed.
- Summary checker: `python3 -m py_compile bench/chimera_perf/validate_paired_q4.py`, `python3 bench/chimera_perf/validate_paired_q4.py --self-test`, and validation of the three historical plus one latest-Client 10-cell summaries — passed.
- Independent review: separate-context review passed. It inspected the Quinn diff, validator, four valid summaries, rejected two-cell summary, and arithmetic; the reviewer did not rerun Rust tests or Clippy. The report identifies the historical Client source commit as contemporaneous benchmark-record provenance because the Server JSON records only its binary hash.
- GitHub CI for commit `6d5b8a4dc1fe89606dc2854691b9dfc543b4d373`: [run 48709922099](https://github.com/MFSGA/Chimera_Server/actions/runs/48709922099) completed successfully. Format, Clippy, feature compatibility, Linux GNU/musl and Windows MSVC release builds, Ubuntu and Windows workspace tests, and the `Required checks` job all passed. The initial push reported that the required status check was still expected and was bypassed; the workflow completed green afterward.
