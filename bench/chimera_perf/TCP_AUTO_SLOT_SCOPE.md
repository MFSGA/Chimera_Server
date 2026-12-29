# TCP auto splice slots

## TCP auto splice slot-scope probe

This probe validates the production `auto` relay slot-scope change with a mixed connection lifecycle instead of an atomic-only microbenchmark.

`tcp_auto_slot_scope_probe` is derived from the production-shaped short-flow relay probe. It creates 64 already-established TCP flows, uses 256 KiB per flow (where the existing probe has repeatedly measured downlink splice as cheaper than userspace copy), limits concurrent splice-downlink relays to eight, and marks eight connections as slow handoff-prelude sessions for 20 ms.

Two benchmark-only modes model the policy boundary:

- `auto-before-prelude`: the eight slow-prelude sessions reserve all eight splice slots before their delay, matching the old production scope.
- `auto-after-prelude`: a connection competes for a slot only after its prelude delay, matching the current production scope.

The benchmark records effective splice hits and copy fallbacks as well as CPU, wall time, throughput, and context switches. The synthetic prelude delay is outside protocol semantics; its purpose is to keep otherwise idle prelude sessions alive long enough to test whether they consume scarce splice capacity.

On the September 2026 Linux host, release builds pinned to CPUs 0-7 with eight Tokio workers were run as ten independent-process pairs with alternating execution order. Each process used one warmup and one measured run, `--verify`, 64 connections, 256 KiB/flow, eight slots, eight slow-prelude connections, and a 20 ms prelude delay.

Results:

- old-scope mode: splice hits were exactly 8/64 in all 10 runs; copy fallbacks were exactly 56/64.
- current-scope mode: median copy fallbacks fell to 42.5/64; splice hits varied with scheduler timing because freed slots can be reused by later contenders, but were always above the old fixed eight in the paired sample.
- median CPU cost was about 329.6 us/flow for old scope versus 292.1 us/flow for current scope.
- the paired current/old CPU ratio had a 0.875x median; current scope used less CPU in 10/10 pairs. The observed ratio range was about 0.595x-0.970x.
- median paired throughput ratio was about 1.016x. Wall time remains sensitive to scheduler timing and is not the primary basis for the conclusion.

This supports the production change that reserves `CHIMERA_TCP_AUTO_MAX_CONNECTIONS` capacity only after both sides become raw-TCP ready: slow protocol-prelude sessions should not evict raw-ready flows from a relay backend that is already measurably cheaper at this payload size. It does not support raising the default slot limit or adding a more complex adaptive capacity algorithm; those require separate profiling.

## TCP auto splice slot-limit probe

This follow-up isolates the `CHIMERA_TCP_AUTO_MAX_CONNECTIONS` capacity decision from Tokio scheduling effects.

The existing `tcp_auto_slot_scope_probe` lets raw-ready flows race directly into their relay path. That is useful for lifecycle tests, but it is a poor way to calibrate the capacity limit because a fast splice relay can finish and release its slot before another task reaches the reservation point. A run configured with eight slots can therefore report far more than eight total splice hits.

The probe now accepts `--synchronize-ready`. In auto modes it uses a reusable Tokio barrier twice: once immediately before slot reservation, and once immediately after every flow has either reserved a slot or selected copy fallback. This makes the initial raw-ready contention deterministic without changing the measured relay implementation. With 64 simultaneous flows, the measured splice-hit count is therefore exactly the configured slot limit.

### September 2026 Linux measurements

Release builds used 64 established loopback TCP flows, eight Tokio workers, a 128 KiB splice pipe request, a 32 KiB userspace copy buffer, no artificial slow prelude, and one warmup per independent process. Slot-limit comparisons used alternating execution order.

For 256 KiB/flow, ten independent 8-slot versus 32-slot pairs produced:

- median CPU: about 211.9 us/flow at 8 slots versus 183.9 us/flow at 32 slots;
- median paired 32/8 CPU ratio: 0.853x;
- 32 slots used less CPU in 10/10 pairs; observed paired ratio range was about 0.769x-0.980x;
- median aggregate throughput: about 48.1 Gbit/s at 8 slots versus 54.9 Gbit/s at 32 slots;
- synchronized effective-path counts were exactly 8 splice / 56 copy at the eight-slot limit and 32 splice / 32 copy at the 32-slot limit.

Payload-size checks show where the capacity increase matters:

- 64 KiB/flow, eight pairs: median paired 32/8 CPU ratio about 0.999x, 4/8 pairs favored 32 slots. This is effectively neutral at the noise floor.
- 128 KiB/flow, six pairs: median paired ratio about 0.983x, 4/6 pairs favored 32 slots. No stable improvement or regression was established.
- 192 KiB/flow, six pairs: median paired ratio about 0.798x, and 32 slots won 6/6 pairs.
- 256 KiB/flow, ten pairs: median paired ratio about 0.853x, and 32 slots won 10/10 pairs.

The mechanism is consistent with earlier short-flow relay measurements: at payload sizes where downlink splice is already cheaper than userspace copy, an eight-connection cap forces too many simultaneously raw-ready flows onto the more expensive path. Raising the default to 32 preserves the existing configurable safety valve while allowing more of the proven 192-256 KiB crossover region to use splice. The benchmark does not justify removing the cap, adding adaptive capacity logic, or raising it beyond 32.

## TCP auto splice slot contention follow-up

This note extends the `CHIMERA_TCP_AUTO_MAX_CONNECTIONS` capacity work after the default was raised from 8 to 32. The goal is to determine whether the same evidence supports increasing the limit again, not to assume that more splice concurrency is always better.

### Hypothesis

At 192-256 KiB per flow, downlink splice is cheaper in CPU than the userspace-copy fallback, so a larger auto slot budget can reduce CPU. However, each simultaneously selected splice flow also creates an `AsyncFd` pipe and adds splice/epoll work. Past pacing probes already showed that Linux pipe accounting and high-concurrency scheduling can become limiting resources. A higher slot limit is therefore useful only if the CPU reduction does not come with a material throughput or wakeup regression.

### Controlled raw-ready sweep

The existing `tcp_auto_slot_scope_probe` was run with `--synchronize-ready` so all 128 flows reach the reservation point before any flow begins moving payload. This makes the selected splice count equal to the requested slot limit instead of allowing completed flows to recycle slots during the same sample.

Common parameters:

```text
CPU affinity: 0-7
connections: 128
Tokio workers: 8
payload: 256 KiB/flow
copy buffer: 64 KiB
splice pipe: 128 KiB
slow prelude connections: 0
verify payload: enabled
10 independent paired rounds, alternating slot order
```

Median results:

| auto slots | splice hits | CPU us/flow | throughput Gbit/s | context switches |
| ---: | ---: | ---: | ---: | ---: |
| 8 | 8 | 364.2 | 28.56 | 61.0 |
| 32 | 32 | 344.1 | 21.53 | 62.5 |
| 64 | 64 | 307.7 | 14.88 | 56.5 |

Paired CPU ratios were 0.934x for 32/8 (8/10 favorable), 0.880x for 64/32 (10/10 favorable), and 0.856x for 64/8 (10/10 favorable). The CPU result alone would encourage a larger limit, but wall throughput moves sharply in the opposite direction: the 64-slot median is only about 69% of the 32-slot throughput in this synchronized high-contention workload.

The synchronized barrier intentionally amplifies simultaneous contention and is not a production traffic model, so the absolute throughput values are not defaults guidance. The important signal is that the next capacity step is no longer a one-dimensional CPU win.

### Syscall attribution

A focused `strace -f -c` run used the same c128/256 KiB workload. Moving from 32 to 64 slots doubled the expected splice-side setup and transfer work:

| syscall / metric | 32 slots | 64 slots |
| --- | ---: | ---: |
| `pipe2` | 32 | 64 |
| `splice` | 224 | 448 |
| `fcntl` | 130 | 258 |
| `epoll_ctl` | 898 | 1026 |
| `epoll_wait` | 509 | 512 |
| measured throughput | 10.08 Gbit/s | 8.51 Gbit/s |
| measured context switches under strace | 8718 | 9113 |

`epoll_wait` call count is essentially flat while its cumulative time rises from about 169.5 ms to 218.4 ms. The 64-slot case therefore does not reveal a missed userspace readiness optimization; it simply places twice as many flows on the splice/pipe path at once, with more pipe setup and kernel scheduling work. `strace` perturbs absolute timings heavily, so only the syscall-count mechanism is used for attribution.

### Decision

Do **not** raise the production default above 32 from this evidence. The 64-slot candidate reliably lowers userspace CPU per flow in the synthetic contention case, but it also produces a large and repeatable wall-throughput tradeoff and doubles splice/pipe work. That is not a safe production optimization without representative mixed relay + Brutal2 pacing data showing that the extra CPU saving matters more than the concurrency penalty.

Keep 32 as the current default and retain `CHIMERA_TCP_AUTO_MAX_CONNECTIONS` for deployments that can benchmark a different balance. The next useful experiment should combine paced Brutal2 bulk traffic with auto-splice relay contention and observe CPU/GiB, relay completion tail, pipe capacity shortfalls, context switches, and pacing `WouldBlock`/readiness behavior in the same run. If that mixed workload remains stable at 32, move hotspot work away from slot-count tuning rather than continuing toward 64/128 by default.
