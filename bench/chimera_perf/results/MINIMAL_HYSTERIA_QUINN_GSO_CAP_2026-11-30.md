# Quinn GSO transmit segment cap: 10 vs 16

## Scope

This is a local loopback result for a candidate change to the vendored Quinn 0.11.9
`MAX_TRANSMIT_SEGMENTS` constant. It does not establish performance on a remote or
lossy path.

The test used the official Hysteria 2 v2.6.1 client, a Chimera Server built from
`ae3d1e326bb0a7051c263343937d8e0292ef299d`, eight parallel downloads, 32 MiB per
connection, full content verification, and a concurrent HTTPS API probe. Both
Server builds used the same 128 KiB QUIC-to-TCP and 32 KiB TCP-to-QUIC relay
buffers. Test order was ABBA followed by ABBA/BAAB repetitions, for six cells at
each cap. All other binaries, payloads, and request settings were held constant.

## Results

| Metric | Cap 10 | Cap 16 | Change |
| --- | ---: | ---: | ---: |
| Verified download goodput, median | 3.968 Gbit/s | 4.388 Gbit/s | +10.6% |
| Goodput coefficient of variation | 0.98% | 0.49% | lower spread |
| Combined Client and Server CPU | 7.1322 s/GiB | 6.5553 s/GiB | −8.1% |
| HTTPS API p95, median | 37.10 ms | 33.92 ms | −8.6% |
| HTTPS API p99, median | 43.85 ms | 45.59 ms | +4.0% |
| Server process peak RSS, median | 35,300 KiB | 36,580 KiB | +1,280 KiB |

All 12 transfer cells completed all eight connections and passed full content
verification. The API probe reported zero errors in every cell. Client and
Server UDP socket drop counters were zero in every cell.

## Follow-up: cap 16 vs 20

A separate eight-cell ABBA/BAAB comparison used the same workload and Server
build except for the Quinn segment cap. The cap 16 and cap 20 builds each ran
four cells.

| Metric | Cap 16 | Cap 20 | Change for cap 20 |
| --- | ---: | ---: | ---: |
| Verified download goodput, median | 4.458 Gbit/s | 4.450 Gbit/s | −0.2% |
| Goodput coefficient of variation | 0.34% | 0.99% | higher spread |
| Combined Client and Server CPU | 6.469 s/GiB | 6.428 s/GiB | −0.6% |
| HTTPS API p95, median | 33.57 ms | 34.24 ms | +2.0% |
| HTTPS API p99, median | 43.91 ms | 44.85 ms | +2.1% |
| Server process peak RSS, median | 35,770 KiB | 37,258 KiB | +1,488 KiB |

All eight cells passed full content verification and had zero API errors and
zero socket drops. One additional cap 20 cell recorded 2,406 client UDP receive
buffer errors and 4.163 Gbit/s goodput, although the payload still verified;
one subsequent single-cell cap 20 run had no drops and reached 4.579 Gbit/s.
The error was not reproduced in the eight-cell comparison. Since cap 20 did not
improve median goodput there and slightly worsened API p95/p99 and peak RSS,
keep the production candidate at 16.

## Interpretation and limits

On this workload, cap 16 delivered a repeatable local goodput increase and used
less CPU per GiB. API p95 improved, while p99 and peak RSS increased slightly.
This supports cap 16 as a local throughput optimization for further evaluation.

The cap is in Quinn's shared transmit path, so it can affect other Quinn-based
protocols and platforms whose UDP socket reports support for more than one
transmit segment. This run covered only the official Hysteria client, Linux
loopback, eight concurrent downloads, and the recorded API probe. It did not
test WAN behavior, upload-heavy traffic, many-client fairness, TUIC, XHTTP/3, or
non-Linux execution. Those results must be measured before claiming a general
or remote-network gain. Re-evaluate the local patch whenever Quinn is upgraded.

## Validation notes

- The isolated `minimal-hysteria` Server release build using the vendored Quinn
  source succeeded, and the official Hysteria client completed all candidate
  transfer cells.
- The Hysteria/traffic library test suite ran 819 tests: 816 passed, 2 were
  ignored, and one unrelated safe-config-path assertion failed. The same exact
  test failed on the unmodified Server baseline with the same assertion and
  diagnostic path; the failure therefore predates this Quinn change.
- The cap change alters a batching limit only; it does not change QUIC wire
  format, negotiation, or Hysteria configuration.
