# HY2 Q4/Q8 loopback comparison at 1,000 flows

## Goal and scope

This run extends the local HY2 throughput ceiling check from 512 to 1,000 concurrent TCP streams. It changes only the minimal Client's QUIC connection pool between Q4 and Q8. It does not change source code or a product default.

The benchmark uses the production HY2 Server handler and a protocol-core Client with its loopback SOCKS5 bridge. It measures download-only bulk goodput over TLS/H3 to a local TLS payload target.

## Fixed conditions

| Item | Value |
| --- | --- |
| Date and OS | 2026-12-09; Linux 6.18.35 |
| CPU | AMD Ryzen 7 5800, 8 logical CPUs pinned for Server, Client, target, and generator |
| Network | Local loopback; TLS/H3 between Client and Server; TLS from Server to the payload target |
| Server checkout | fad8ab8; HY2 runtime code matches 7ebe671 |
| Server release binary SHA-256 | 3f9d3faccd587b6832b62154fab50c4e42b62c1e82c17b573b941e89e13b6730 |
| Client source and binary | Chimera_Client master 155b379; a9dfcc34f355d6e9a605e140ae52cba9cb00495c3da85693aa35bcb12c25a468 |
| Client crypto feature | aws-lc-rs |
| Payload target SHA-256 | 60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b |
| Generator SHA-256 | a873f66b94465c0b61a0a8aa5babdbd047113ded4cff599dccbfb8b63f878b25 |

The only per-cell Client setting that changed was `quic-connections`: 4 or 8. Two balanced blocks each used the order Q4, Q8, Q8, Q4. Every cell ran one warmup and two measured downloads. Each run opened 1,000 SOCKS5 TCP streams and downloaded 8 MiB per stream, or 8,000 MiB (7.8125 GiB) total; upload payload was zero. Each cell therefore transferred 7.8125 GiB during warmup and 15.625 GiB during measurement, for 23.4375 GiB total. The two blocks provide eight measured rate samples and four cell medians per pool size. Generator and target worker counts were eight, inner TLS and TCP_NODELAY were enabled. No GSO/GRO overrides were applied; active socket options were not read back in this run.

Before measurement, both Q4 and Q8 passed a 1,000-stream full-verification smoke with 1 MiB uploaded and downloaded per stream. Each smoke delivered exactly 1,000 MiB in each direction and completed all 1,000 connections.

For the download-only cells, the temporary test config allowed only TCP to 127.0.0.1:52080 through the Freedom outbound. The benchmark did not disable the Server's private-target protection globally.

## Results

The sample list contains all eight measured download rates per pool. CV is the sample coefficient of variation across those rates. “Cell median” is the median of the four two-run cell medians, which gives each independently restarted cell equal weight. CPU/GiB is process CPU time divided by the warmup-plus-measured download bytes; its timing window also includes the two-second post-run cooldown. CPU and HWM figures are medians across four cells per pool.

| Client pool | Samples (Gbit/s) | Run-rate median | Cell median | Range | CV | Server CPU/GiB | Client CPU/GiB | Server HWM | Client HWM |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Q4 | 5.120, 5.341, 5.574, 5.612, 5.627, 5.707, 5.887, 6.065 | 5.619 Gbit/s | 5.708 Gbit/s | 5.120–6.065 | 5.24% | 3.245 s | 2.747 s | 155.2 MiB | 252.9 MiB |
| Q8 | 5.544, 5.696, 5.799, 5.833, 6.025, 6.050, 6.160, 6.238 | 5.929 Gbit/s | 5.948 Gbit/s | 5.544–6.238 | 4.04% | 3.497 s | 2.748 s | 206.1 MiB | 243.5 MiB |

At 1,000 concurrent streams, Q8's pooled run-rate median was 5.51% above Q4; comparing the four cell medians gives a 4.20% advantage. The rerun's Q8 advantage was smaller than in the first block, so this is a modest throughput signal rather than a decisive win. The Server used 7.75% more CPU per GiB and about 50.9 MiB more peak memory with Q8. Client CPU per GiB was effectively unchanged. All measured cells completed 2,000 connections and delivered the exact expected 16,777,216,000 download bytes. In the rerun, the TLS payload target consumed a median 0.63–0.65 CPU-seconds per GiB; these measurements do not indicate that its CPU was saturated.

For context, the separate 512-stream Q4 run recorded 6.617 Gbit/s using the same Server, Client, target, and generator binaries, with two warmups and five measured runs. Against the pooled 1,000-stream rates here, Q4 is 15.1% lower and Q8 is 10.4% lower. This is a comparison of different concurrency levels, not evidence that Q8 restores the 512-stream result.

### Persistent HTTP probe during 1,000-stream downloads

Two additional Q4/Q8/Q8/Q4 blocks kept the same binaries and bulk workload, and added four persistent SOCKS5-to-HTTP/1.1 connections to a local fixture returning a 256-byte body. Each probe worker waited 100 ms after a completed response before its next request. That produced 400 requests in each 10-second no-download baseline (about 40 requests/s). The same workers stayed active through one bulk warmup and two measured downloads. A separate temporary Server rule allowed only the two loopback TCP ports used by the payload and API fixtures.

Each row below reports the median of four download-rate samples and the median of two cell-level API percentiles. The first block kept aggregate API percentiles only; the second block retained the per-request arrays and its p95/p99 can be independently recalculated with the nearest-rank method.

| API block | Client pool | Download goodput median | API baseline p95/p99 | API-under-download p95/p99 | Loaded requests / errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1, aggregate only | Q4 | 5.787 Gbit/s | 0.794 / 0.854 ms | 388 / 761 ms | 1,982 / 0 |
| 1, aggregate only | Q8 | 6.086 Gbit/s | 0.824 / 0.945 ms | 468 / 897 ms | 1,858 / 0 |
| 2, samples retained | Q4 | 5.936 Gbit/s | 0.762 / 0.861 ms | 448 / 705 ms | 1,754 / 0 |
| 2, samples retained | Q8 | 5.994 Gbit/s | 0.777 / 0.847 ms | 436 / 828 ms | 1,842 / 1 |

The API p99 was higher with Q8 in both blocks: +17.9% in block 1 and +17.4% in block 2. The p95 direction did not repeat: Q8 was 20.8% higher in block 1 and 2.6% lower in block 2. Block 2's single Q8 error was a request `TimeoutError` at the probe's configured socket timeout; the retained per-request record does not include the timeout threshold. All other cells had zero API errors. The API tail rose into the hundreds of milliseconds for both pool sizes while the 1,000-stream download ran. Across both blocks' eight download-rate samples per setting, Q4's median was 5.909 Gbit/s and Q8's was 6.086 Gbit/s (+3.0%); API-block throughput was less repeatable than the download-only result.

This probe is closed-loop: each worker has one request in flight and waits 100 ms after a response, so a slow response reduces the next request's start rate. It measures response latency for requests actually sent, but it does not maintain a strict open-loop 40 requests/s or count time queued before a request starts. Do not pool p95/p99 across the two blocks: block 1 has no retained per-request samples, while block 2 does. These are diagnostic observations; the fixed-arrival-rate capacity probe is reported separately below. The HTTP fixture is local and plain HTTP; it is not a browser page or a production API.

### Fixed-arrival API probe during 1,000-stream downloads

A third balanced Q4/Q8/Q8/Q4 block used the same Server, Client, payload target, generator binaries, 1,000-flow download, and loopback ports. It added 64 persistent SOCKS5-to-HTTP/1.1 sessions to the same local 256-byte response fixture. A scheduler offered one API request every 25 ms (40 requests/s), independent of response completion. For each request, the measured latency starts at its scheduled arrival and ends after the full response body arrives; it therefore includes producer lateness and any wait for a probe worker. The probe used a 10-second socket timeout. Each cell first ran a 10-second no-download baseline with exactly 400 scheduled requests, then kept the fixed-rate scheduler active until the bulk generator finished its one warmup and two measured runs.

The producer maintained the 40 requests/s schedule in all four loaded cells: observed offered rates were 40.001–40.019 requests/s, with p99 scheduler lateness at or below 3.305 ms. All 1,600 baseline requests and all 6,295 loaded requests completed without errors. The table reports percentiles separately per cell using the nearest-rank method. “Bulk goodput” is the median of that cell's two measured download rates. API latency includes time waiting to be dispatched; the queue-wait columns show that part separately.

| Cell | Pool | Bulk goodput median | Baseline API p95/p99 | Loaded API p95/p99 | Loaded queue wait p95/p99 | Loaded requests / errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | Q4 | 5.740 Gbit/s | 0.575 / 0.667 ms | 597 / 905 ms | 1.560 / 2.793 ms | 1,708 / 0 |
| 2 | Q8 | 6.124 Gbit/s | 0.668 / 0.745 ms | 643 / 1,031 ms | 2.052 / 4.889 ms | 1,539 / 0 |
| 3 | Q8 | 6.071 Gbit/s | 0.592 / 0.735 ms | 556 / 970 ms | 1.971 / 3.995 ms | 1,510 / 0 |
| 4 | Q4 | 5.893 Gbit/s | 0.683 / 0.801 ms | 514 / 880 ms | 1.639 / 3.478 ms | 1,538 / 0 |

Taking the median of the two cell medians gives Q4/Q8 goodput of 5.816/6.098 Gbit/s (+4.8% for Q8); the median across all four run rates per pool is 5.822/6.071 Gbit/s (+4.3%). The median of the cell-level API p95 values was 556 ms for Q4 and 600 ms for Q8 (+7.9%); p99 was 892 ms and 1,001 ms (+12.2%). Baseline p95/p99 was effectively the same for both settings (Q4 0.629/0.734 ms; Q8 0.630/0.740 ms). The loaded p99 queue wait was only 3.136 ms for Q4 and 4.442 ms for Q8, while the response p99 was 880–1,031 ms. This shows that the measured tail is mostly spent after worker dispatch, but it does not isolate whether that time comes from proxy scheduling, the transport path, or local target/runtime contention.

This fixed-arrival run confirms the earlier direction that Q8 has a modest bulk-throughput advantage and somewhat higher API tails in this synthetic local workload. It does not identify a hot function or establish that the pool size caused the difference. The fixture serves a tiny static response and is not browser traffic or a production API; this result is not sufficient to choose the product default.

### Direct API control under the same HY2 download load

To check whether the large API tail came from general host/fixture contention, a fourth balanced Q4/Q8/Q8/Q4 block kept the same 1,000-stream HY2 download workload but sent the 40 requests/s API probe directly to the same local HTTP fixture, bypassing SOCKS5, the Client, QUIC, and the Server. The API schedule, 64 persistent HTTP/1.1 sessions, 10-second no-download baseline, fixture response, CPU affinity, bulk payload, and binaries were otherwise unchanged. This is a path control: it isolates the end-to-end proxy route as a contributor, but it does not distinguish the Client, QUIC runtime, Server, or their interaction.

| Pool | HY2-routed API p95/p99 | Direct API p95/p99 | Routed/direct tail ratio | Direct loaded requests / errors |
| --- | ---: | ---: | ---: | ---: |
| Q4 | 556 / 892 ms | 2.429 / 4.682 ms | 229x / 191x | 3,229 / 0 |
| Q8 | 600 / 1,001 ms | 3.292 / 6.708 ms | 182x / 149x | 3,171 / 0 |

Each routed/direct p95 and p99 entry is the median of the two cell-level nearest-rank percentiles for that pool; the ratio divides those medians and is not computed from requests pooled across cells. The direct API baseline p95/p99 was 0.519/0.671 ms for Q4 and 0.460/0.572 ms for Q8. All 6,400 direct loaded requests completed without errors at 40.002–40.011 requests/s. The large latency increase therefore does not appear when the same host and fixture handle the same scheduled request rate during bulk load, but it does appear when those API requests traverse the HY2 proxy path. This narrows the investigation to the proxy path; it is not proof of a specific code bottleneck. The bulk rates in this control block were 5.872 Gbit/s for Q4 and 5.975 Gbit/s for Q8 by the median-of-two-cell-medians estimator.

### Commands and validation scope

- `python3 -m py_compile /tmp/run_hy2_qpool_c1000_openloop_20261209.py` passed.
- `python3 /tmp/run_hy2_qpool_c1000_openloop_20261209.py` passed four routed-API cells in Q4/Q8/Q8/Q4 order.
- `python3 -m py_compile /tmp/run_hy2_qpool_c1000_direct_api_20261209.py` passed.
- `python3 /tmp/run_hy2_qpool_c1000_direct_api_20261209.py` passed four direct-control cells in Q4/Q8/Q8/Q4 order.
- Each cell generated a fresh random local HY2 password and short-lived CA/server certificate, and `chimera_hysteria2_server --config <temporary-config> --check` passed before startup. The temporary configs, generated keys, and logs were removed after each cell.
- The sanitizer and independent verifier checked both fixed-arrival blocks' JSONL/API files against the aggregate SHA-256 entries, confirmed exact bulk byte totals, recomputed API nearest-rank percentiles from every request record, and found zero request errors in those two blocks. The earlier closed-loop block 2 still records the single Q8 `TimeoutError` described above. No Rust source changed, so no Cargo tests were run.

The two one-off Python runners used local `/tmp` paths and were not committed. Sanitized results are retained locally under `/tmp/chimera-hy2-1000-api-openloop-20261209` and `/tmp/chimera-hy2-1000-api-direct-openloop-20261209`; each aggregate lists hashes for all four per-cell JSONL and API sample files.

## Source trace and attribution limits

The minimal Client assigns each accepted SOCKS stream to a QUIC connection by round robin in `bench/minimal_transport_clients/hy2_protocol_client/src/main.rs::serve`, then opens a bidirectional QUIC stream in `crates/hysteria2-core/src/lib.rs::HysteriaClient::open_tcp_stream`. The measured path does not include `clash-lib`'s production outbound dispatcher or its Hysteria pool-checkout mutex in `clash-lib/src/proxy/hysteria2/mod.rs`.

On the Server, `process_hysteria2_connection` creates one H3 driver per accepted QUIC connection. `drive_tcp_streams` accepts H3 bidirectional streams and starts a `JoinSet` task per stream; `proxy_tcp` runs the QUIC-to-TCP owned-chunk relay and TCP-to-H3 copy concurrently. This identifies where the tested streams meet, but it does not identify the hot symbol or prove that the pool size caused the API tail difference. The closed-loop API probe and the product Client path still need separate validation before changing runtime code.

## Decision and limits

For this 1,000-stream loopback workload, Q8 has a small median throughput advantage. Both the closed-loop and fixed-arrival synthetic API probes show higher Q8 p99; the fixed-arrival result also shows higher Q8 p95. The direct control shows that the hundreds-of-milliseconds tails arise on the HY2-routed path under this workload, not on direct requests to the same local fixture. This still does not identify whether the Client, QUIC runtime, or Server is responsible. Q4 uses less Server memory in the pure-download run. These results are not enough to select a product default: the API fixture is synthetic, the measured bulk cells have no upload, there is no process-attributed UDP-drop measurement, and there is no RTT/loss shaping or Bsy/WAN run. The benchmark also uses the minimal protocol-core Client rather than the full application dispatcher.

Per-cell credentials, generated CA/server private keys, temporary configs, and service logs for these runs were deleted. Sanitized per-cell JSONL from the second pure-throughput block, API block 2, and both fixed-arrival blocks (HY2-routed and direct control) remain under `/tmp` with their aggregates; both fixed-arrival blocks retain every scheduled API request sample for independent percentile recalculation. API block 2's per-request latency arrays and the Q4/Q8 full-verification smoke JSONL remain local as well. The first pure-throughput block's per-cell JSONL and API block 1's per-request latency arrays were deleted after aggregation. Retained JSONL records have hostnames, PIDs, full kernel build strings, and exact timestamps removed. This report includes workload details, CPU/kernel version, loopback ports, aggregate rates, resource use, and binary hashes. It contains no credentials, private keys, hostnames, user-specific absolute paths, PIDs, or per-flow data.
