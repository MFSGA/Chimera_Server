# HY2 product Client Q4/Q8 under concurrent mixed-direction loopback load (2026-12-11)

## Goal and scope

Compare the product Chimera Client's Hysteria 2 QUIC connection pool at Q4 and Q8 while the Server remains fixed. This follow-up increases the download payload to keep independent upload and download stream groups active together for more of each cell. It is a concurrent mixed-direction workload with an API probe, not a measurement of steady full-duplex capacity.

The measured Client binary SHA-256 is `b702c22265aa7721ee6b327fa404516156ad9a2854e445dd17a8c49100926f67`, built from Client source commit `3c710b8079cffb32ce8a7e40f20b525a801b2f78`. The Client's remote master later advanced to `7d50feb6`; the intervening commits changed documentation only, so the tested binary remains code-equivalent to that master. The fixed Server binary SHA-256 is `588713bd65073e2159d8f55a7cf6bc6eff6e7ada7a6f90d8c03ca4b5033db87e`, built from Server commit `6d5b8a4dc1fe89606dc2854691b9dfc543b4d373`. The Server's current master `b5be55a` contains documentation-only commits after that code. The only Client setting changed between arms was `quic-connections: 4` versus `quic-connections: 8`; normalized configuration files were otherwise identical.

## Method

- Host: Linux x86_64, AMD Ryzen 7 5800, kernel 6.18.35. Processes were pinned to CPUs 0–7. All traffic used loopback.
- Each cell ran 1,000 business flows: 500 upload streams and 500 download streams launched concurrently. Each direction used two batches of 500 streams.
- Upload work was exactly 64 MiB per stream per batch: 67,108,864,000 bytes (62.5 GiB) per cell. Download work was exactly 120 MiB per stream per batch: 125,829,120,000 bytes (117.1875 GiB) per cell. These directional byte counts were identical in Q4 and Q8.
- Each cell first ran a full-content verification precheck of 1 MiB per flow in both directions. All 10 prechecks and all timed byte totals passed.
- A fixed-arrival HTTP/1.1 probe sent 40 requests/s through the Client SOCKS5 listener, with 64 workers and a 256-byte response. Latency percentiles include failed requests; timeouts remain counted as errors.
- Five paired cells used Q4/Q8, Q8/Q4, Q4/Q8, Q8/Q4, Q4/Q8 order. The Server, target, Client binary, TLS, CPU affinity, API workload and network path remained fixed.
- Aggregate completed-work goodput is successful upload plus download bytes divided by the shared API probe wall-clock interval. Directional rates use each direction's own elapsed time and are not additive. The approximate direction-overlap ratio is `min(upload_elapsed, download_elapsed) / max(upload_elapsed, download_elapsed)`; it does not account for small process-start skew or brief gaps between batches.
- GSO/GRO remained on their normal runtime-capability path and were not varied in this comparison.

## Results

| Metric | Q4 median | Q8 median | Q8 change |
|---|---:|---:|---:|
| Aggregate completed-work goodput | 8.267 Gbit/s | 8.049 Gbit/s | −2.6% by arm medians |
| Upload rate | 2.877 Gbit/s | 2.801 Gbit/s | −2.6% |
| Download rate | 6.696 Gbit/s | 7.040 Gbit/s | +5.1% |
| Approximate direction overlap | 79.6% | 74.2% | −5.4 percentage points |
| API p95 under load | 599.5 ms | 850.8 ms | +41.9% |
| API p99 under load | 1,402.0 ms | 2,516.7 ms | +79.5% |
| API errors | 0 / 37,847 | 7 / 37,926 | Seven Q8 timeouts |
| Server CPU time per cell | 404.65 s | 448.03 s | +10.7% |
| Server CPU per delivered GiB | 2.252 s/GiB | 2.493 s/GiB | +10.7% |
| Client CPU time per cell | 430.42 s | 454.80 s | +5.7% |
| Server RSS high-water | 287.5 MiB | 411.6 MiB | +43.2% |
| Client RSS high-water | 322.1 MiB | 574.1 MiB | +78.2% |

The paired Q8 aggregate-goodput changes were +2.045%, +0.222%, −1.763%, −4.705%, and +3.312%. Q8 won 3/5 pairs; the paired median change was +0.222%. The arm medians and paired median point in different directions, and neither shows a stable throughput improvement. Q8 raised download rate in these samples but did not improve aggregate completed work consistently. Its loaded API p95/p99, CPU and memory were worse, and it recorded seven timeouts.

The overlap ratio shows that a meaningful part of the cell still ran with only one direction active. This result therefore characterizes Q4/Q8 under the same concurrent mixed-direction batch workload, not a symmetric link's maximum sustained full-duplex capacity. The 120/64 MiB ratio was selected from short calibration cells; those calibration cells were excluded from the five-pair result. A fixed-window benchmark that continuously reads and writes until a common deadline is still needed for a true steady full-duplex limit.

For interactive traffic mixed with bulk transfers, keep Q4 as the product setting. The Q8 download-rate increase is not enough to offset its API-tail, timeout, CPU and memory costs. This is a loopback result and does not establish WAN or Bsy behavior.

## Execution and validation

- Benchmark runner: `python3 /tmp/chimera-hy2-product-client-q4-q8-balanced120-duplex-20261211.py`; it completed 10/10 cells. Runner SHA-256: `27f1fb8e444dc6734639003dd5af1812c682d61f6eb107631fb19402489a1a81`.
- Independent result validator: `python3 -m py_compile /tmp/chimera-hy2-q4q8-balanced120-validate-20261211.py` and `python3 /tmp/chimera-hy2-q4q8-balanced120-validate-20261211.py` passed. It re-read every per-direction JSONL record, checked 10 cells and five pairs, exact bytes, full-verify prechecks, API accounting, common-window arithmetic and overlap calculations. Validator SHA-256: `39c446845b5dd56a63152bd7ae4bfe50b83411a178217b0d902dc93f1dc63138`.
- The Q8 API timeouts are included in the reported error count and latency percentiles; they did not prevent summary generation.
- No Server or Client product source changed. No Cargo tests were run for this documentation-only result. No GSO/GRO ablation was part of this run.
- No independent reviewer inspected this new report. The raw-data accounting was separately recomputed by the offline validator.
