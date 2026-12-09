# HY2 1,000-flow CPU profile and Server relay-buffer A/B

## Goal and scope

This iteration profiled the current minimal HY2 Client and Server under the same 1,000-flow loopback download workload, then tested one Server-side change selected from the profile: increasing the TCP-to-H3 relay read buffer from 32 KiB to 64 KiB.

The profile locates CPU work; its measured throughput is not compared with ordinary release throughput. The buffer A/B used normal optimized release binaries. Only the temporary candidate build changed the buffer constant. The repository source was restored to 32 KiB afterward, so this iteration retains no Server or Client code change.

## Fixed versions and environment

| Component | Version or SHA-256 |
|---|---|
| Server source under test | `def712c36689d7ba4a57c3a1c1bd346aaa87d244` (`origin/master` at run start) |
| Client source | `155b3797103ed42b4adde2bb07538f9c0e550916` (`origin/master` at run start) |
| Profile Server binary | `e3a70a0375d32862a93b544547aa142ad1df5e547b1752545b0d18cf5a90bbf8` |
| Profile protocol-core Client binary (`aws-lc-rs`) | `3a1f4f163c7191d39f87aee19435af19f4a482b4590bed885be716cfddce623b` |
| 32 KiB Server A/B binary | `3f9d3faccd587b6832b62154fab50c4e42b62c1e82c17b573b941e89e13b6730` |
| 64 KiB Server candidate | `c175548a8887a77b1ebe1e236ecd4438ed735785f0fd06b6064e63ce2e9bf793` |
| A/B protocol-core Client | `a9dfcc34f355d6e9a605e140ae52cba9cb00495c3da85693aa35bcb12c25a468` |
| Target / generator | `60f3248d5502b17a73ac4c686acc83f0b85752b0ab519c8b52dd8554f871c11b` / `a873f66b94465c0b61a0a8aa5babdbd047113ded4cff599dccbfb8b63f878b25` |
| Environment / toolchain | Same local Linux loopback host as the [1,000-flow Q4/Q8 result](HY2_SERVER_QPOOL_C1000_Q4_Q8_2026-12-09.md); workload processes pinned to CPU set 0–7; `rustc 1.98.0 (88d9e12ae 2026-08-18)`. This report omits the host model and kernel release. |

The 32 KiB binary was rebuilt from the current `def712c` checkout after the A/B. Its SHA-256 exactly matched the original baseline binary, confirming that the benchmark baseline and the current 32 KiB source produce the same executable. The candidate differs only in `HY2_TCP_TO_QUIC_COPY_BUFFER_SIZE` in [`tcp_stream.rs`](../../../chimera_server_lib/src/handler/hysteria2/connection/tcp_stream.rs).

## CPU profile

The profile build retained DWARF symbols and frame pointers. `perf 7.3.8` sampled user-space `cycles:u` at 99 Hz with an eight-page ring buffer. The workload order was Q4/Q8/Q8/Q4; each cell used 1,000 concurrent SOCKS5 TCP flows, one warmup and two measured 8 MiB downloads per flow, plus a fixed 40-request/s API probe. All eight profiles reported zero lost samples; `perf report` showed rounded sample headers of approximately 8K or 9K per process/cell.

Median self-sample shares across the four cells:

| Process | Symbol | Median share | Per-cell range |
|---|---|---:|---:|
| Client | `__memmove_avx_unaligned_erms` | 19.99% | 19.05–20.15% |
| Client | AES-GCM GHASH (`_aesni_ctr32_ghash_6x`) | 13.59% | 13.44–14.36% |
| Client | AWS-LC AES hardware encrypt | 3.09% | 2.91–3.32% |
| Client | Quinn `Connection::process_payload` | 2.93% | 2.63–2.99% |
| Server | `__memmove_avx_unaligned_erms` | 18.50% | 18.08–19.70% |
| Server | Ring AES-GCM encryption | 10.12% | 9.28–10.40% |
| Server | Quinn `Connection::populate_packet` | 7.71% | 6.89–8.63% |
| Server | H3 Quinn `RecvStream::poll_data` | 4.20% | 3.61–4.79% |
| Server | Quinn `PacketBuilder::finish_and_track` | 3.50% | 3.40–3.67% |

Call graphs narrow the largest copy costs:

- In the minimal Client benchmark, 9.93% of Q4 samples followed `tokio::io::copy_bidirectional_with_sizes` → `Hy2TcpStream::poll_read` → Quinn `RecvStream::poll_read` → `memmove`. Other copy samples came from Quinn receive-buffer processing. This profile does not include the full Chimera Client dispatcher; the product relay has a separate owned-chunk path.
- On the Server, 11.13% of Q4 samples followed Quinn `Connection::poll_transmit` to `memmove`. Quinn builds a contiguous protected packet from retained stream-send data; [`quinn-proto` packet assembly](../../../vendor/quinn-proto/src/connection/streams/state.rs) copies those slices into the packet buffer with `buf.put_slice(data)`. The direct Server relay path `copy_tcp_to_h3` → `H3SendStreamWriter::poll_write` → H3 Quinn `poll_send(&[u8])` accounted for another 3.17% of Q4 samples.

The profile therefore shows a broad Client-side receive/copy and crypto cost, plus Server-side QUIC packet assembly, encryption, and a smaller H3 relay-copy cost. These percentages describe where sampled CPU cycles landed; they are not estimates of achievable end-to-end throughput gains.

## Server 32 KiB versus 64 KiB A/B

The A/B held Server, Client, protocol, connection pool, target, and workload constant. Test order was 32 KiB, 64 KiB, 64 KiB, 32 KiB. Every cell first passed an 8-flow full-verification smoke with 1 MiB uploaded and downloaded per flow. The measured workload then completed 2,000 connections and delivered exactly 16,777,216,000 download bytes in each cell. Each cell also had a 10-second fixed-arrival baseline of 400 API requests, followed by a 40-request/s fixed-arrival API probe during the bulk workload. No API request failed.

| Server relay buffer | Cell medians (Gbit/s) | Median of cell medians | Run range | Loaded API p95/p99 | Server CPU median | Server HWM median | Client HWM median |
|---|---|---:|---:|---:|---:|---:|---:|
| 32 KiB | 5.859, 6.018 | 5.939 Gbit/s | 5.815–6.064 Gbit/s | 535 / 879 ms | 75.26 s | 162.6 MiB | 255.6 MiB |
| 64 KiB | 5.842, 5.920 | 5.881 Gbit/s | 5.606–6.079 Gbit/s | 616 / 1,071 ms | 74.93 s | 199.5 MiB | 260.2 MiB |

The reported throughput is a median per cell; the group estimator gives the two independently restarted cells equal weight. API p95 and p99 are likewise the medians of the two cell-level nearest-rank percentiles, not percentiles over pooled requests. The 64 KiB candidate changed the equal-cell throughput median by **−0.96%**, Server CPU by **−0.44%**, loaded API p95 by **+15.08%**, loaded API p99 by **+21.86%**, and Server HWM by **+22.75%** (about 37 MiB). The run-rate ranges overlap, so the throughput result does not establish that 64 KiB is slower; it does show no stable gain in this small A/B. The API tail and Server memory both moved consistently in the wrong direction.

### Decision

Keep the 32 KiB Server relay buffer. The profile hotspot is mostly inside Quinn packet assembly and crypto; doubling the application relay buffer did not reduce the measured CPU enough to improve throughput and increased memory and API tail latency. Do not retain the 64 KiB candidate as a production optimization.

A dependency-level Quinn packet-assembly change would affect retransmission storage and packet protection and needs its own design review and interop/performance evidence. Before pursuing that higher-risk boundary, the next useful comparison is the full Client product relay path against the minimal protocol Client, followed by an official Hysteria 2 Server control under the same local workload.

## Reproduction and verification

- Profile builds used the following commands with isolated temporary Cargo target directories omitted. The profile flags add symbols and frame pointers, so these builds are not used for A/B throughput comparisons:

  ```sh
  CARGO_PROFILE_RELEASE_DEBUG=2 CARGO_PROFILE_RELEASE_STRIP=none \
  RUSTFLAGS='-C force-frame-pointers=yes' \
    cargo build --locked --release -p chimera_hysteria2_server

  CARGO_PROFILE_RELEASE_DEBUG=2 CARGO_PROFILE_RELEASE_STRIP=none \
  RUSTFLAGS='-C force-frame-pointers=yes' \
    cargo build --locked --release -p chimera-hy2-protocol-perf-client --features aws-lc-rs
  ```

- Profile workload: the local one-off runner `run_hy2_qpool_c1000_profile_20261209.py` was syntax-checked with `python3 -m py_compile` and executed with Python. The runner was not committed.
- The 64 KiB candidate was compiled with only `HY2_TCP_TO_QUIC_COPY_BUFFER_SIZE` temporarily changed to `64 * 1024`. Builds used isolated temporary Cargo target directories; their local paths are omitted:

  ```sh
  cargo build --locked --release -p chimera_hysteria2_server
  python3 -m py_compile <local A/B runner>
  python3 <local A/B runner>
  ```

- Latest-source 32 KiB rebuild: with the source restored to `32 * 1024`, ran `cargo build --locked --release -p chimera_hysteria2_server` in a separate temporary target directory. The output SHA matched the baseline binary.
- Each A/B cell passed `chimera_hysteria2_server --config <temporary-config> --check`, its full-verification smoke, and exact bulk byte-count checks. Each cell offered approximately 40 API requests/s and recorded zero API errors.
- The raw profiles, temporary configs, keys, service logs, and per-request arrays remain in local temporary storage and were not committed. The committed [sanitized result record](HY2_SERVER_C1000_PROFILE_BUFFER_AB_2026-12-09.json) contains aggregate evidence, hashes, symbol summaries, and per-cell metrics without credentials, hostnames, PIDs, or user-specific paths.
- `cargo fmt`, Clippy, and Rust tests were not run: no Rust change is retained. The final documentation and JSON artifact were checked with `git diff --check`, JSON parsing, and link/path validation.

This result covers one Linux loopback machine, TLS/H3, Q4, 1,000 download flows, and a synthetic local HTTP fixture. It does not establish Bsy/WAN behavior, upload performance, packet-loss recovery, a full-App Client profile, or a production default for other workloads.
