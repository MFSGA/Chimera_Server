# HY2 product Client Q4/Q8 comparison at 1,000 flows (2026-12-11)

## Goal and scope

Measure whether increasing the product Chimera Client's Hysteria 2 QUIC connection pool from Q4 to Q8 improves the 1,000-flow loopback workload, while keeping the candidate Server fixed. The only Client configuration change was `quic-connections: 4` versus `quic-connections: 8`. The two configurations were byte-for-byte identical after normalizing that value.

The Client binary was the same release build from commit `3c710b8079cffb32ce8a7e40f20b525a801b2f78` in all cells. The Server was the sent-packet-history candidate, the baseline Server source `811ff0db45f55df0a318e1ab63751381a737e605` plus that patch. The Hysteria 2 protocol, TLS, target, request probe, CPU affinity, and network path were fixed.

## Method

- Host: Linux x86_64, AMD Ryzen 7 5800, kernel 6.18.35. Processes pinned to CPUs 0–7; all Client, Server, and target traffic used loopback.
- Client SHA-256: `b702c22265aa7721ee6b327fa404516156ad9a2854e445dd17a8c49100926f67`.
- Server SHA-256: `588713bd65073e2159d8f55a7cf6bc6eff6e7ada7a6f90d8c03ca4b5033db87e`.
- Generator SHA-256: `85aa66b893b4fcebe9bf802772728632bc1211d01a520cfb3eeb2dced141aa97`.
- Target SHA-256: `60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b`.
- Each cell ran 500 concurrent upload streams and 500 concurrent download streams. Each direction completed exactly two batches of 500 streams at 64 MiB per stream, for 67,108,864,000 bytes (62.5 GiB) per direction. Each precheck fully verified 1 MiB per stream in both directions.
- A fixed-arrival HTTP/1.1 probe sent 40 requests/s through the Client SOCKS5 listener with 64 workers and a 256-byte response. The loaded probe ran until both transfer generators finished. Loaded cell windows ranged from 119.1 to 144.6 seconds.
- Five paired cells used Q4/Q8, Q8/Q4, Q4/Q8, Q8/Q4, Q4/Q8 order. The normal Quinn GSO/GRO path remained unchanged.
- The aggregate goodput is total successful upload and download bytes divided by the shared API probe wall-clock interval. Per-direction rates use each direction's own completion time and are not additive aggregate throughput. As in the fixed-work Server comparison, one direction can finish before the other; this is a completed-work measure, not continuous full-duplex capacity.

All 10 prechecks, exact transfer byte counts, and scheduled API result counts matched. Q4 had no API errors. Q8 had one `TimeoutError` in 25,773 scheduled requests; that request is included in the API latency percentiles.

## Results

| Metric | Q4 median | Q8 median | Q8 change |
|---|---:|---:|---:|
| Aggregate goodput over the complete cell window | 8.547 Gbit/s | 8.841 Gbit/s | +3.4% by arm medians |
| Upload rate over its completed batches | 4.406 Gbit/s | 4.422 Gbit/s | +0.4% |
| Download rate over its completed batches | 5.531 Gbit/s | 5.756 Gbit/s | +4.1% |
| API p95, including failures | 693.5 ms | 1,045.1 ms | +50.6% |
| API p99, including failures | 1,421.7 ms | 2,624.7 ms | +84.6% |
| API errors | 0 / 25,789 | 1 / 25,773 | One Q8 timeout |
| Server CPU time per cell | 284.50 s | 312.85 s | +9.9% |
| Server CPU per delivered GiB | 2.2760 s/GiB | 2.5028 s/GiB | +10.0% |
| Server RSS high-water median | 277.2 MiB | 456.3 MiB | +64.6% |
| Client CPU time per cell | 307.43 s | 325.74 s | +6.0% |
| Client RSS high-water median | 322.9 MiB | 532.2 MiB | +64.8% |

Paired Q8 aggregate-goodput changes were +1.09%, +3.45%, +2.03%, −6.92%, and +1.73%. Q8 won 4/5 pairs; the paired median gain was +1.73%. The measured timeout occurred in the second Q8 cell. The Q8 p95 and p99 include that failed request's elapsed time.

## Interpretation and limits

Q8 gives a modest aggregate-goodput increase in this local workload, but the increase is not stable across every pair. It comes with markedly higher API tails, one timeout, about 10% more Server CPU per delivered GiB, and roughly 65% higher Server and Client memory high-water marks. For mixed bulk-transfer plus interactive API use, this is not enough benefit to justify changing the product default from Q4. Q8 remains a possible bulk-only tuning choice when the additional resource use and API tail are acceptable; this test does not establish that it is preferable on WAN links, under RTT/loss, or with other traffic patterns.

The earlier minimum-duration pilot is not pooled with this fixed-work result. The denominator and workload method are documented in [the sent-packet-history Server comparison](HY2_SENT_PACKET_HISTORY_Q4_2026-12-11.md). GSO/GRO were not varied, so this Q4/Q8 comparison does not measure their effect.

## Execution and validation

- The temporary runner completed all 10 cells and preserved exact cell data. Its post-loop zero-error assertion returned exit status 1 because Q8 recorded one API timeout; the nonzero status does not mean a transfer cell was missing.
- `python3 -m py_compile /tmp/chimera-hy2-product-client-q4-q8-c1000-retry2-20261211.py` passed. Runner SHA-256: `ab5686f66c20d23d59e1cc003713af888834d4b3999bf1845a1803cedc427e06`.
- The independent offline analyzer checked all 10 cells, five per pool, candidate Server fixed, exact bytes per direction, full-verification prechecks, and all scheduled API outcomes. It retained the Q8 timeout as a measured result and completed successfully. Analyzer SHA-256: `05e817192ba54e77cb7bfbc1b2e69c6934696874e1a76cc5910227cf152cf57c`.
- The Q4/Q8 config files were compared after replacing the pool value with a common placeholder; the normalized files were identical.
- No Rust source or GSO/GRO setting changed. The temporary raw records remain in a private local result directory and are not part of this report.
