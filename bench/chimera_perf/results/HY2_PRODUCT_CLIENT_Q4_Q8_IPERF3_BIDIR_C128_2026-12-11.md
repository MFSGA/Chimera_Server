# HY2 product Client Q4/Q8 fixed-work bidirectional loopback test (2026-12-11)

## Goal and scope

Measure sustained local bidirectional throughput through the product Chimera Hysteria 2 Client and the same Chimera Server binary, with a fixed number of TCP business flows and a small API probe. A direct TCP loopback run provides a host-stack reference. This is local loopback evidence; it does not predict Bsy/WAN throughput.

The tested Client binary SHA-256 is `b702c22265aa7721ee6b327fa404516156ad9a2854e445dd17a8c49100926f67`, from Client source commit `3c710b8079cffb32ce8a7e40f20b525a801b2f78`. Current Client master `7d50feb6` adds documentation only after that code. The fixed Server binary SHA-256 is `588713bd65073e2159d8f55a7cf6bc6eff6e7ada7a6f90d8c03ca4b5033db87e`, from Server source commit `6d5b8a4dc1fe89606dc2854691b9dfc543b4d373`. Current Server master `b5be55a` adds documentation only after that code. Q4/Q8 is the sole Client setting varied; the Server and target were held fixed.

## Method

- Host: Linux x86_64, AMD Ryzen 7 5800, kernel 6.18.35. Client, Server, iperf3, and target processes were pinned to CPUs 0–7. The HY2 path and raw TCP control both used loopback.
- HY2: `iperf3 3.20 --bidir -P 128 -t 90`, meaning up to 128 TCP streams in each direction through the Client SOCKS5 endpoint and HY2 tunnel. Each cell also offered 40 HTTP API requests/s through the Client, using 64 workers and a 256-byte response. Receiver-side byte counts from both directions were divided by the shared measured interval.
- The HY2 run used five interleaved pairs: Q4/Q8, Q8/Q4, Q4/Q8, Q8/Q4, Q4/Q8. There were 256 iperf stream records per cell (128 per direction). The Server, target, Client binary, CPU affinity, API workload, network path, TLS and offload behavior were unchanged.
- The raw TCP control used the same 128 streams per direction and CPU affinity, with no proxy, QUIC, TLS or API workload. Although `iperf3` recorded a requested duration of 90 seconds, its receiver interval was 280.053 seconds. The reason for this duration discrepancy was not established; the control is therefore a descriptive long-window reference, not a duration-matched A/B.
- GSO/GRO were left on the normal Quinn/OS capability path and were not varied. The Quinn transport default enables GSO when supported; see [`transport.rs`](../../../vendor/quinn-proto/src/config/transport.rs). Separate controlled loopback ABBA runs in the [minimal HY2 baseline](../MINIMAL_HYSTERIA_LOCAL_BASELINE_2026-11-28.md) found that disabling Server GSO reduced download goodput about 55.5% and disabling UDP GRO reduced upload goodput about 52%. Those results are from separate runs, not this test.

## Results

| Metric | Q4 median | Q8 median | Q8 change |
|---|---:|---:|---:|
| HY2 aggregate receiver goodput | 10.083 Gbit/s | 10.258 Gbit/s | +1.74% by arm medians |
| Paired aggregate change | — | +1.937% median | Q8 won 5/5 pairs |
| Upload receiver goodput | 4.594 Gbit/s | 4.423 Gbit/s | −3.72% |
| Download receiver goodput | 5.489 Gbit/s | 5.835 Gbit/s | +6.30% |
| API p95 under load | 230.967 ms | 555.392 ms | +140.46% |
| API p99 under load | 397.112 ms | 1,700.613 ms | +328.25% |
| API errors | 0 / 18,116 | 1 / 18,125 | One Q8 timeout |
| Server CPU time per cell | 231.59 s | 257.96 s | +11.39% |
| Client CPU time per cell | 254.71 s | 273.29 s | +7.29% |
| Server RSS high-water | 180.4 MiB | 295.8 MiB | +63.97% |
| Client RSS high-water | 189.4 MiB | 352.8 MiB | +86.27% |

The paired Q8 aggregate-goodput changes were +2.380%, +3.066%, +0.939%, +1.937%, and +1.878%. Q8 consistently increased aggregate goodput by a small amount, mostly by increasing download while reducing upload. The gain came with much higher API tail latency, one timeout, more CPU, and substantially higher peak RSS. For interactive traffic mixed with bulk transfers, Q4 remains the better setting. Q8 is only a candidate for a bulk-download profile where the measured download gain outweighs these costs.

The pure TCP loopback control received 1,339,576,811,520 upload bytes and 1,329,696,997,376 download bytes over 280.053 seconds: 38.266 Gbit/s upload, 37.984 Gbit/s download, and 76.251 Gbit/s combined. The Q4 and Q8 HY2 aggregate medians are about 13.22% and 13.45% of this direct-TCP reference. This gap identifies substantial headroom in the end-to-end HY2 path, but it does not assign the cost to the Client, Server, QUIC, TLS, proxying, or the API probe. The test did not profile those components.

## Interpretation

- The tested Client/Server path delivered about 10.1–10.3 Gbit/s of simultaneous loopback business traffic at 128 streams per direction.
- Raising the Client pool from Q4 to Q8 is not a general throughput fix. It improves this aggregate metric by about 2%, but degrades the API under the same load and costs more CPU and memory.
- The direct-TCP reference is useful as an upper bound for this host and workload shape only. Its actual 280-second interval differs from the configured 90 seconds, so do not treat its ratio to HY2 as an exact protocol overhead measurement.
- The result does not establish a WAN, Bsy, GSO/GRO ablation, or other-client comparison. No product source changed.

## Commands and verification

- HY2 runner: `python3 /tmp/chimera-hy2-iperf3-bidir-q4-q8-128-final-20261211.py`; completed all 10 cells. SHA-256: `c51ce8dd82f1e01324d5cf5a3f8be8e80d83f71fe02af0b38e674296952c7b96`.
- Independent raw-result validator: `python3 /tmp/chimera-hy2-iperf3-bidir-q4-q8-128-validate-20261211.py`; passed all 10 cells, five Q4/Q8 pairs, 256 stream records/cell, receiver-byte arithmetic, actual intervals, API accounting, source hashes and binary hashes. Validator SHA-256: `4a3600b8b88bfb7489d26cc2498b1a4e74ccbf7ef7224890d946cfc85c92d03c`.
- Direct TCP control: `taskset -c 0-7 iperf3 -c 127.0.0.1 -p 5201 --bidir -P 128 -t 90 --json`; receiver JSON and Bash wall-clock timing both showed approximately 280 seconds, with all 256 stream records present.
- A duration sanity run with `--bidir -P 8 -t 10` reported 10.0035 seconds, so the 128-stream duration discrepancy remains unexplained and is explicitly retained as a limitation.
- No Cargo tests were run; this report records benchmark results only. No independent reviewer inspected this report. Result accounting was independently recomputed by the validator.
