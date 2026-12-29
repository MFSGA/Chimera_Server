# Managed user sessions on Linux

An operator can disconnect a user's current sessions while allowing a new login.
Removing a credential instead invalidates that grant and interrupts its old sessions.
Both actions work on the authenticated identity, including when two users share a
source address or an HTTP/2 transport. This is a private extension to Chimera.

## Check the binary before enabling sessions

Run `chimera_server_app --capabilities-json` by itself. It prints a single line
such as `{"schema":1,"sessionService":true}` and exits before resolving a config
source, creating a runtime or opening listeners. The flag conflicts with server
and validation arguments. Only Linux binaries whose linked server library
includes `api` report true. Cargo may unify library features across packages.

A nonzero exit, malformed reply, unknown schema or false flag cannot justify
injecting either session setting. Leave both absent when session control is
disabled. If it is required, refuse the change until a compatible build is
available. Check the proposed plan with `--check` and verify the instance and
inbound scopes with `GetCapabilities` after startup. A build report alone
cannot confirm runtime coverage.

Legacy Linux builds v26.10.26, v26.12.4 and v26.12.28 accepted a synthetic
VLESS plan with both `HandlerService` and `SessionService` in `--check`.
In local isolated tests the running servers returned gRPC `UNIMPLEMENTED`
for `GetCapabilities`. The standalone flag also exited with status 2 on
those builds. Do not infer support from a version number.

## Enablement

Use one runtime per panel, a dedicated service account and the `api` feature.
Use a Linux abstract Unix API endpoint. The listener checks the peer UID on
**all** management services when session control is enabled. Only root or the
server UID is accepted. Consider every process with that UID a trusted manager.
Do not expose the socket through an unauthenticated proxy.

For a plan with a private tunnel listener routed to `api` and two data inbounds,
the relevant fragment is

```json
{
  "api": {
    "tag": "api",
    "services": ["HandlerService", "SessionService"],
    "sessionInbounds": ["primary", "secondary"]
  }
}
```

The list must contain distinct existing data tags. Omitting both additions leaves
management unchanged. A missing list, ambiguous tags or a TCP management
endpoint fails validation when opting in. Downstream Rust code constructing
`ApiConfig` directly must supply `session_inbounds` (empty by default).
No third-party dependencies or Xray RPC fields were added.

Each panel account must have an unambiguous credential and an `email` label
equal to its canonical decimal database ID (1 through 9007199254740991).
Do not mix unmanaged accounts into these listeners. Explicitly inspect
`GetCapabilities` v1. An empty scope means unsupported. Retiring a managed
inbound cancels the old generation. Relaunch from a validated plan after a
listener replacement. A recycled tag cannot inherit authority.

## What exits

| Inbound | Cancellation unit | Isolated Linux evidence |
| --- | --- | --- |
| VLESS | Authenticated stream and its forwarding children | TCP, REALITY/Vision, XHTTP modes including shared HTTP/2 |
| Trojan | Authenticated stream | TCP over TLS |
| Shadowsocks | Authenticated TCP stream | Multi-user TCP, old credentials denied |
| Hysteria2 | One authenticated QUIC connection with its child streams and datagrams | Xray-style users, TCP and UDP |

Standalone Shadowsocks UDP, VLESS reverse-login accounts, ambiguous identities,
HY2 accounts without Xray-style routing, and other unlisted inbound protocols
have no verified coverage here. A supported outbound path does not imply a
supported inbound. No transport-wide disconnect of an HTTP/2 peer is required.

```mermaid
flowchart TD
    A[Scope handshake] --> B[Protocol authentication]
    B --> C{Grant still valid}
    C -->|yes| D[Register lease in user index]
    C -->|no| E[Reject old handshake]
    F[DropUsers] --> G[Snapshot current leases]
    H[Published removal] --> I[Revoke just the old grant]
    G --> J[Interrupt selected owners]
    I --> J
    D --> K[Relay and owned children]
    J --> K
    K --> L[Final lease dropped]
    L --> M[Report confirmed exits]
```

The registration check and removal use the same index lock. A removal that
wins the race prevents old handshakes from registering, even after re-adding
identical credentials. A manual snapshot does not invalidate authentication.
Closed counts mean the local owner has released its last lease. Remote time to
observe EOF and a new failed authentication attempt can be longer.

Managed VLESS XUDP stays with its authenticated carrier. Cross-carrier GlobalID
reattachment is disabled there. Fixed-target relays keep up to eight active
destinations per logical ID and keep up to 64 previous target workers per carrier.
Reverse **outbound** forwarding reserves room for a logical END. A blocked
bridge can look ahead up to 32 frames for a matching error END before applying
backpressure. A graceful END drains prior data. A physical EOF follows earlier
complete frames. These paths have focused Rust tests, not full peer coverage.

## Private API and retries

[Protocol](../chimera_server_proto/proto/app/session/command/command.proto)
uses `GetCapabilities`, `DropUsers` and `GetOperation`. Bind each request to
the returned instance. Supply up to 256 user IDs, `issued_at_ms` and a matching
`<unix-ms>-<32 lowercase hex>` identifier. A new command expires after 60 s,
allows 5 s future skew and cannot predate the control instance. A large
backward clock correction changes the instance. Duplicate commands observe
only the original set. Never retry an ambiguous result with a new ID.

Manual cancellation waits up to 1 s for exits. Query the same instance and ID
for late exits. Check unsupported tags, unmatched IDs and counts separately.
The history keeps results for 300 s within 1,024 operations and 65,536 session
signals. Overload rejects a new manual command. Revocation still runs if history
is full and marks its receipt `retained=false`. A lost instance is unknown.

A successful managed HandlerService removal may carry a binary `Operation`
in `chimera-session-bin` after up to 25 ms of waiting. Missing metadata cannot
prove zero matches. Credential state and session exit are separate outcomes.

## Verification and rollback

Linux, debug profile, Rust 1.101.0. Run `cargo fmt --all -- --check`,
`cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`,
`cargo test --locked -p chimera_server_lib --lib` and set `XRAY_BIN` for
`cargo test --locked -p chimera_server_app --test xhttp_half_close_e2e`.
At `38dda7c` the library passed 1,418 tests with four manual performance
probes ignored. The XHTTP suite passed four using Xray v26.12.22 built
from source. The `grpc_all_interfaces_e2e` and `grpc_external_integration`
targets passed 29 and 3 tests respectively. Run the additional comparison
with `cargo test --locked -p chimera_server_app --test grpc_xray_compat_e2e -- --include-ignored --test-threads=1`
and the same `XRAY_BIN`. All eight tests passed. Its internal comparison
report includes two skipped and two informational rows.

Retained Shadowsocks methods use the same alias parser as the inbound.
Otherwise an unchanged grant can appear to have a different cipher and
be removed on refresh. The Xray comparison distinguishes failed listener
publication since v26.11.9 and accepted SOCKS tunnel teardown since
v26.12.22. Chimera rolls back a failed bind and keeps an already accepted
unmanaged SOCKS tunnel alive after listener removal. The managed grant
rules above remain separate. No reference pin, production or WAN changes.

Before downgrading, stop new commands and remove both settings from the
generator. Keep the node's user-by-address fallback disabled. A full core
restart disrupts all active connections and loses in-memory receipts.
