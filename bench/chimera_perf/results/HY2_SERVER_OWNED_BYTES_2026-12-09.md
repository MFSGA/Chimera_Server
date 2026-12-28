# HY2 TCP-to-QUIC owned chunk experiment

## Scope

This experiment evaluated a Chimera Server change that transfers large owned
`Bytes` chunks from the destination TCP stream into Quinn's H3 send queue. It
targets one avoidable payload copy in the server-to-client data path. Reads of
24 KiB or more used the owned path; smaller reads kept the reusable-buffer
path. The final candidate used a single `Bytes` state per stream and retained
at most one 32 KiB read while Quinn accepted it. No wire format, TLS,
congestion-control, GSO, or GRO setting changed.

The final baseline is `origin/master` commit `2995751` (release binary SHA-256
`3f9d3faccd587b6832b62154fab50c4e42b62c1e82c17b573b941e89e13b6730`). The
candidate was built from that commit plus the owned-chunk change (release
binary SHA-256
`818590b738ed125bcdbe4dfa2fe3ec47a50479bf2b09885023581ea7f2607ed9`). Both
used `memchr 2.8.4` from the same locked dependency set. The same minimal
Chimera HY2 client with four QUIC connections was used (SHA-256
`4258b157c04042f486256b517369d47040f61d7990bc44bc124ad19182c4c24d`). The
streaming target and generator SHA-256 values were
`60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b` and
`a873f66b94465c0b61a0a8aa5babdbd047113ded4cff599dccbfb8b63f878b25`.

This is a single-host loopback result, not a WAN or lossy-network result. The
same eight logical CPUs were assigned to the Server, Client, target, and
generator. The target connection used TLS. The final-code A/B used 512
concurrent SOCKS5 TCP flows, two warmups, five measured runs per cell, and
8 MiB downloaded per flow; upload bytes were zero. Full payload verification
was disabled for the throughput runs. Test order was B-C-C-B. Raw JSON and
logs remain local because they contain host metadata; this report contains
only aggregated results and binary hashes.

## Results

Download rates are median delivered business throughput across ten measured
runs per version. The two cells per version were B: 10.024 and 10.159 Gbit/s,
and C: 10.100 and 10.155 Gbit/s. CPU/GiB uses the Server process CPU delta
divided by all transferred bytes, including the two warmup runs. HWM is the
median of the two per-cell peak `VmHWM` readings.

| Metric | Baseline | Owned chunks | Change |
| --- | ---: | ---: | ---: |
| Download goodput, median | 10.119 Gbit/s | 10.111 Gbit/s | −0.08% |
| Download goodput CV | 7.60% | 1.22% | Lower candidate spread |
| Server CPU | 2.205 s/GiB | 2.193 s/GiB | −0.53% |
| Server peak HWM | 131.26 MiB | 134.88 MiB | +2.75% |

The candidate was faster in the first paired cell and effectively equal in the
second. Baseline spread was high, and the overall median throughput was
unchanged. The small CPU reduction is within the uncertainty of this run; peak
HWM rose by about 3.6 MiB. This A/B does not establish a useful throughput
gain.

## Copy-profile evidence

A frame-pointer profile of an earlier owned-chunk candidate used a 128 KiB
queue bound, before the final implementation was reduced to one `Bytes` state.
In that diagnostic profile, `memmove` accounted for 18.33% of samples; the
largest remaining `memmove` call chains went through Quinn `poll_transmit`
(9.12%) and `drive_recv` (4.34%). An earlier Server profile identified the
direct `H3SendStreamWriter::poll_write` / Quinn `poll_send(&[u8])` copy as one
source of `memmove` samples. The candidate calls Quinn's owned
`write_chunks(Bytes)` path. These profiles support that the copy path was
removed, but they were not collected as a same-session profile A/B and do not
establish an end-to-end throughput effect size for the final binary.

The initial 128 KiB queue experiment showed no reliable throughput gain and
higher measured HWM, so it was reduced before the final test. Neither owned
chunk implementation is accepted as a production throughput optimization.

## Correctness and validation

- The candidate's 512-flow full-verification smoke completed 1 MiB upload and
  download per flow without content mismatches.
- Xray `26.9.9` passed the ignored HY2 TCP/UDP end-to-end test:
  `xray_client_can_proxy_tcp_and_udp_through_chimera_hysteria2_with_xray_defaults`.
- `cargo fmt --all -- --check` and `git diff --check` passed.
- `cargo test --locked -p chimera_server_lib --lib`: 1,356 passed, 4 ignored.
- `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` passed.
- `cargo build --locked --release -p chimera_hysteria2_server` passed, and the
  candidate config check passed.
- `cargo build --locked --release --manifest-path bench/chimera_perf/Cargo.toml
  --bin target --bin generator` passed.
- Toolchain: `rustc 1.98.0 (88d9e12ae 2026-08-18)`.

The Xray test covers the recorded HY2 TCP/UDP case; it does not establish the
full Xray compatibility matrix. No WAN, packet-loss, API-under-load, or
cross-platform performance run was performed.

## Decision

Do not merge the owned-chunk code as a performance change. It removes a copy
visible in profiling, but the exact latest-code A/B showed no repeatable
download goodput increase, only a CPU change below the measurement precision,
and slightly higher HWM. The vendored Quinn/H3 adapter change is too large for
the evidence. Use the remaining profile to select the next measured hotspot;
this result does not justify a Go-vs-Rust or WAN performance claim.
