# HY2 Q1/Q4 server scaling and CPU profile (2026-12-09)

## Scope

This local Linux loopback experiment measures how the same minimal Chimera HY2
client and Chimera Server behave when the client distributes TCP streams across
one or four authenticated QUIC connections. The client keeps one shared Quinn
Endpoint and UDP socket in both modes. Only `--quic-connections` changes.

This is a 512-stream download-capacity result, not a production default
recommendation or a WAN claim. No Server or Client product code changed in this
experiment.

## Fixed inputs and correctness

| Component | Revision or SHA-256 |
| --- | --- |
| Server source | `7ebe671` (Server code matches parent `2995751`) |
| Server release binary | `3f9d3faccd587b6832b62154fab50c4e42b62c1e82c17b573b941e89e13b6730` |
| Client source | `155b379` (`Chimera_Client` master) |
| Minimal HY2 protocol Client release binary (`aws-lc-rs`) | `a9dfcc34f355d6e9a605e140ae52cba9cb00495c3da85693aa35bcb12c25a468` |
| Streaming target | `60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b` |
| Generator | `a873f66b94465c0b61a0a8aa5babdbd047113ded4cff599dccbfb8b63f878b25` |
| Rust toolchain | `rustc 1.98.0 (88d9e12ae 2026-08-18)` |

Both pool settings first passed a one-run full-verification smoke with eight TCP
streams, 1 MiB upload and 1 MiB download per stream. Each configuration
completed all eight streams with full content verification.

The throughput matrix used TLS/H3 to the local HY2 Server, a TLS streaming
target, TCP_NODELAY, and the same eight logical CPUs for Server, Client, target,
and generator. It ran Q1, Q4, Q4, Q1. Each cell had two warmups and five measured
runs; each run used 512 concurrent SOCKS TCP streams and downloaded 8 MiB per
stream. Every cell completed 2,560/2,560 measured streams. Throughput runs did
not enable per-byte full verification. Each cell delivered 20 GiB of measured
payload plus 8 GiB in warmups.

## Q1 versus Q4 results

The combined median and population coefficient of variation (CV) use the ten
measured run rates for each setting. Server CPU/GiB uses the Server process
CPU-time delta across both cells divided by all 56 GiB transferred, including
warmups and the 2-second cell cooldown. The exact ten rates, source-file SHA-256
values, CPU deltas, and derived formulas are preserved in the sanitized
[measurement record](HY2_SERVER_QPOOL_Q1Q4_SANITIZED_2026-12-09.json). It omits
host, target address, and local path fields from the original local-only JSONL.

| Client QUIC connections | Cell medians | Combined median goodput | CV | Server CPU/GiB |
| ---: | --- | ---: | ---: | ---: |
| 1 | 1.187, 1.153 Gbit/s | 1.173 Gbit/s | 1.73% | 27.36 s/GiB |
| 4 | 6.613, 6.679 Gbit/s | 6.617 Gbit/s | 1.10% | 3.30 s/GiB |

At this workload, Q4 delivered 5.64 times Q1's median goodput (+464.32%) and
used 87.93% less Server CPU per GiB. The difference repeated in both cells. This
shows that one shared QUIC connection is a substantial throughput limit at 512
simultaneous TCP streams on loopback. It does not prove that Server lock
contention is the cause; the test changes Client stream distribution and the
Server handles the resulting connection topology.

The result does not justify changing the Client's default pool size. It does
not cover one/few streams, upload, API latency, memory cost, socket drops,
lossy/WAN paths, or the full App dispatcher. The Client pool plan's Q1 default
remains the safe choice until those workloads are measured; Q4 is a useful
high-concurrency diagnostic setting.

### Separate `product-chunks` measurements

A separate local `product-chunks` series uses labels such as
`product-chunks-q1-c512-*` and `product-chunks-q4-c512-*`. Those records use
16 MiB per connection, one measurement per file, no warmup, and no cooldown.
Across its two batches, Q1 ranges from 1.404 to 1.518 Gbit/s (8 single-run
records) and Q4 from 9.755 to 10.154 Gbit/s (9 records). The four
`q1-cell*` / `q4-cell*` sources above are a different series: 8 MiB per
connection, five measured runs per cell, and two warmups. These datasets are
not mixed. The different ranges are material and unexplained; artifact identity
and execution settings must be aligned before attributing them to a code change.

## Current-main Server CPU profile

For attribution, the same Q4 workload was sampled against the current Server
source using a release build with debug symbols and frame pointers. The
diagnostic binary SHA-256 was
`d2384f79b1d2cf3e3f6e85cdb39e8a9bd63f9027341c062cb6e78b0540497dae`.
`perf 7.3.8` recorded 10,520 user-space CPU-cycle samples with zero lost
samples. The raw profile basename, size, and SHA-256 are in the sanitized
measurement record. The profile remains local and was not committed. `perf` was not on PATH; the
independent reviewer used Nix-store `perf 7.3.8` to verify the top-symbol shares
from the raw profile. The `perf report` header rounds its sample count to 10K,
so the exact 10,520 count was not independently recounted. The profiled run
completed 20 GiB measured download in 31.174 seconds;
its 6.757 Gbit/s median is affected by the profiler and diagnostic binary and
must not be compared with the unprofiled Q1/Q4 table above.

| Server self-sample share | Symbol |
| ---: | --- |
| 17.22% | `__memmove_avx_unaligned_erms` |
| 10.12% | Ring AES-GCM encryption (`aes_gcm_enc_update_vaes_avx2`) |
| 7.54% | Quinn `Connection::populate_packet` |
| 3.97% | H3 `RecvStream::poll_data` |
| 3.46% | Quinn `PacketBuilder::finish_and_track` |
| 3.33% | Ring `aes_gcm::seal` |
| 2.43% | Quinn `SendStream::poll_write` |
| 2.42% | Quinn `Connection::poll_transmit` |
| 2.33% | Contended standard mutex lock |
| 2.23% | Quinn sent-packet `BTreeMap::remove` |

The `memmove` call chains include Quinn packet transmission and the H3 send
adapter. This is consistent with copies in packet construction and the byte
stream adapter, but a large copy share alone does not predict an end-to-end
gain. The separately measured Server owned-chunk experiment on the same
release baseline changed goodput by −0.08% and increased peak HWM by 2.75%, so
that implementation was not retained.

Quinn's transport configuration already enables GSO by default, and
`quinn-udp` opportunistically enables UDP GRO on Linux/Android while falling
back when unavailable. This experiment did not change either setting. The
separate [GSO segment-cap comparison](MINIMAL_HYSTERIA_QUINN_GSO_CAP_2026-11-30.md)
supports keeping the tested cap at 16 for this loopback workload; it does not
establish WAN or loss-recovery behavior.

## Next validation

Before changing the Client's pool policy, compare Q1/Q2/Q4 at one, eight, 64,
and 512 streams, with download, upload, bidirectional/API load, Server and
Client CPU/GiB, p95/p99 latency, RSS, UDP drops, and full verification. Keep the
same binaries and change one setting at a time. Re-test the complete product
path before treating a minimal protocol-client result as an App performance
claim.
