# Tsubasa Streams inbound

Use this optional Chimera extension to receive TCP and UDP flows on a
single authenticated UDP listener. The wire protocol follows the
[upstream Go relay](https://github.com/AFK-in-RL/tsubasa/tree/c3939fd228dc0a5829086b379cc5e8ffddf6b4f8).
For a local test use a Streams client. The stand-alone `tsubasa-client`
command relays fixed-target UDP in a separate application mode.

## Start a local listener

Replace the public password in the [example](../examples/tsubasa.json) and
in the client. Run a TCP or UDP test service on `127.0.0.1:9000`.
The example listens on `127.0.0.1:15300`. Its Freedom rules allow only that
one target and block all others.

```sh
cargo build --release --locked -p chimera_server_app --no-default-features --features tsubasa,traffic
target/release/chimera_server_app --check -c examples/tsubasa.json
target/release/chimera_server_app -c examples/tsubasa.json
```

In Chimera Client or Mihomo, set the proxy type to `tsubasa`, specify the
listener IP and port, enable `udp` and set the matching password. Use the
[client object](https://github.com/MFSGA/tsubasa-rs/blob/e6a38c25e82c70c536d9621391e284e7f21e68ec/examples/profiles/client.json)
as a starting point. The client chooses a target for each flow.

## Configuration

Validate each entry in `inbounds` with the [JSON Schema](../schemas/tsubasa-inbound.schema.json).
It references the [settings schema](../schemas/tsubasa-settings.schema.json)
by relative path. Keep the files together. The outer envelope follows
Chimera conventions. The inner settings track the native subset of
[Mihomo's listener](https://github.com/MetaCubeX/mihomo/blob/b461ca187cddd6420d7a36da48a974db03155c73/listener/inbound/tsubasa.go).

| Field | Meaning |
| --- | --- |
| `protocol`, `tag` | Use `tsubasa` and a nonempty inbound tag. |
| `listen`, `port` | One explicit IP literal and a single UDP port from 1 to 65535. |
| `settings.users` | Map each account name to a different nonempty password. Names select routes and level 0 counters. |
| `settings.password` | Optional shared password for an unnamed account. It has no per-user label. |
| `settings.idle` | Wire session idle time, 120 seconds by default. Individual flows use Chimera's level 0 timeouts. |
| `settings.mtu`, `window`, `policy`, `cc` | Native sizing, automatic policy and datagram mode. Match the peer settings. |

Provide 1–64 unique credentials across the two authentication fields.
Derivation runs sequentially on blocking workers before the socket is
published. Account changes require restarting this inbound. A listener
accepts up to 128 wire sessions. It resets excess requests beyond 1,024
concurrent logical flows. Stopping the listener cancels its pending flows.

The listener hands off new flows in groups of up to 32 across sessions.
Chimera prioritizes flows waiting in the 256-slot accept queue when
it polls the queue and the socket driver together.
A full queue or exhausted flow limit still triggers a reset.

When the startup configuration includes a Tsubasa listener and Tokio's
multi-thread runtime has just one worker, Chimera checks the global
ready queue first every 24 scheduling ticks. This gives flows that
overflow the local queue more frequent turns under sustained UDP load.
Shorter intervals reduced tail latency further in loopback tests but
lost throughput when another core copied data continuously. Busy flows
can see higher median latency as waiting flows catch up. The setting
applies to all tasks sharing this runtime, including other inbounds.
It is chosen at startup and does not change on a live configuration
update. `TOKIO_WORKER_THREADS` still takes precedence over the available
CPU count. Runtimes with multiple workers, the single-thread executor
and runtimes provided by an embedding application keep their own policy.

UDP packets can arrive before the first Streams packet. Each pending
session can retain 32 early packets of any supported size, or up to 256
when their combined size fits in 256 KiB. The transport validates the
token and stream ID and waits for OPEN before handing data to a flow.
UDP delivery remains best effort.

The implementation rejects `streamSettings`, `allocate`, `sniffing` and
unsupported native settings. TUN and live user management are out of scope.

TCP uses the existing dispatcher with half-close and traffic accounting.
The relay allocates the TCP forwarding state only for a TCP flow. This
keeps that state out of the task allocated for each UDP flow.
Each UDP flow resolves one destination and checks current routing and
Freedom rules on every send and reply. Rules on the bound IP and port
apply to both transports. UDP supports direct Freedom and Blackhole
decisions. A connected socket filters unsolicited senders.
After accounting for a packet, the next route lookup can reuse the
storage for the previous tag if the newly selected Freedom tag matches.
It still reads current policy and final rules for every packet. A write
in progress keeps its own tag until the accepted bytes are counted.

On Linux with UDP GRO, the listener can read up to eight groups per
system call. It preserves each sender and each datagram boundary. After
32 wire packets, it finishes the current group and defers any remaining
groups to the next turn. If the kernel rejects batch reads, the listener
continues with single reads. Other platforms use single reads.

When a writer holds the session lock, the listener can defer up to 32
wire packets for that peer within a receive turn. It processes them in
arrival order before checking for expiry or replacing the session.
A turn that wakes eight or more UDP readers yields to other tasks.

Each UDP flow has a separate receive queue. It holds up to 64 messages
and drops the oldest on overflow. A clean end drains the queue.
Resetting the flow or closing its session stops delivery immediately.

The relay processes up to 16 ready messages per turn without waiting for
a full batch. If both directions are ready, it gives the next turn to the
other direction. A sole ready direction continues immediately. The idle
timer is checked first, even when traffic is continuous.

On Linux, uploads to the same destination and outbound tag can share
one `UDP_SEGMENT` write. Messages in a write have equal lengths except
that the final message may be shorter. Empty messages always use their
own write. The relay checks the total byte count without padding the
last message. Unsupported sockets and other platforms use individual
writes. Each decision applies to one queued message. If segmentation
fails, a fallback send keeps that decision even if policy changes while
the socket is blocked. The relay never retries a short write.

On Linux, single replies from separate flows on one authenticated
session can share a socket write in packet mode. When the session tracks
four or more flows, the sender can yield once and group up to 16 ready
replies of at most 1,200 bytes each. There is no timer or minimum batch
size. The relay lends the flow's receive buffer to the queue until
the send completes or the task is cancelled. The transport reuses a
receipt per active sender and returns the buffer before accounting.
Framing still writes the payload into a separate packet buffer.
On a single path, Linux can send up to eight equal-sized reply
data frames of 128 to 999 bytes on the wire in one segmentation request.
Each reply keeps its flow ID, routing decision and accounting tag.
Cancelling a queued reply removes it. If another task already sent it,
cancellation still records the accepted bytes. A failed socket write
during individual fallback affects only the flow that owns that packet.

Each successful send is counted once under its own outbound tag. Downstream
counters measure local transport acceptance. A path MTU signal can still
prevent delivery. A reply exceeding the protocol size limit is skipped
without closing the flow or charging its bytes.

The feature includes `freedom-protection`, so private destinations require
explicit permission. Enable `traffic` and the relevant statistics policy
to collect counters. A shared password is never a statistics identifier.

## Verification and licensing

This protocol extends Chimera's Xray-shaped envelope. Xray at `701af607`
does not supply the wire reference. Linux loopback trials covered TCP
and UDP with Go, Rust, Mihomo and Chimera Client. Run the focused tests
with `cargo test --locked -p chimera_server_lib --no-default-features --features tsubasa,traffic --lib tsubasa`.
They cover malformed targets, failed authentication, bind rollback, routing
changes, mixed-size batches, segmentation fallback, application byte
counts, half-close and listener shutdown.

The application forwards `tsubasa` to the library. Existing presets omit
the feature. A build without it rejects the inbound. To roll back, remove
the inbound and omit `tsubasa`. The optional dependency is included by
`--all-features`. When distributing a build with it, include the transport's
[PolyForm Noncommercial 1.0.0 license](https://github.com/MFSGA/tsubasa-rs/blob/e6a38c25e82c70c536d9621391e284e7f21e68ec/LICENSE)
and [notice](https://github.com/MFSGA/tsubasa-rs/blob/e6a38c25e82c70c536d9621391e284e7f21e68ec/NOTICE).

The native settings schema is copied from the same transport revision.
See the [original license terms](https://polyformproject.org/licenses/noncommercial/1.0.0).

Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)
