# Xray-compatible examples

This directory is the authoritative materialized config matrix for Chimera Server examples that intentionally use xray-core-shaped JSON/JSON5 fields such as `inbounds`, `outbounds`, `settings`, and `streamSettings`.

The optional **[Tsubasa Streams inbound](../../docs/tsubasa.md)** is a Chimera extension
outside the Xray matrix. [Its example](../tsubasa.json) uses a native UDP listener.
TCP and UDP loopback verification used the Go relay, Rust, Mihomo and Chimera Client.
The [inbound schema](../../schemas/tsubasa-inbound.schema.json) covers the server envelope.

The repository pins `ref/xray-core` to `v26.10.10`
(`701af60772cda123492f86e383e1fdba066614a9`).
The [VLESS server checks on 2026-12-30](VLESS_ALIGNMENT_20261230.md)
use the separate official 26.12.22 binary and upstream source `cfae0322`.
See that report for tested combinations, upgrade checks and known differences.

The release-prep real-client checks recorded below were run on 2026-09-10 with two Xray client builds:

```text
repository fixture: Xray 26.2.6 / 12ee51e / go1.25.7 linux/amd64
fixed reference used then: Xray 26.7.28 source at 5ca6f4b7d4dc20a881d4330e498892697627ec0c, built with go1.26.5 linux/amd64
```

The source baseline was subsequently advanced to Xray-core `v26.9.9`. The historical
release-prep results below retain the exact Xray source and client versions used when each
test ran; they are not retroactively relabeled as `v26.9.9` verification.

## 2026-09-20 verification refresh

The repository-local Linux client was rebuilt from `ref/xray-core` commit
`52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` with the Nix development shell's Go `1.27rc2`:

```text
Xray 26.9.9 Custom (go1.27rc2 linux/amd64)
sha256: 3626389b26d5b5b97663ca6ee60960d2075c0d4a442c8c0165f64e7c9e9624bc
```

Rust formatting, Nix flake evaluation, workspace locked tests, all-feature workspace build and
Clippy passed. The ordinary XHTTP and example matrices also passed. After constraining Xray
compatible Hysteria2 response frames to Xray's fixed 1200-byte UDP reader limit, all 47 ignored
`xray_client_proxy_e2e` cases passed with this client. The REALITY+Vision test explicitly skipped
only its IPv6 localhost subcase because this machine has no IPv6 localhost bind capability; its
IPv4, TLS and REALITY checks passed. Xray's direct config checks now accept all 25 materialized
examples. The examples use the Xray 26.9.9 UDP/Hysteria syntax and the project certificate paths
`cert/cert.pem` and `cert/key.pem`; TLS checks still require those local certificate fixtures.

The mKCP interoperability refresh on 2026-09-13 additionally used the then-newest published Xray pre-release and the latest non-pre-release GitHub release:

```text
latest published:   Xray 26.9.9 / 52a412d / go1.27.1 linux/amd64 (pre-release)
latest stable:      Xray 26.3.27 / d2758a0 / go1.26.1 linux/amd64
```

The official release archives used for that mKCP refresh were checksum-verified before execution. The older repository fixture remains useful for compatibility coverage, but its Hysteria UDP writer has a client-side 4096-byte serialization-buffer limit described in the Hysteria evidence section below. Fixed-reference release claims use the second build where that distinction matters.

## 2026-12-05 targeted release-prep recheck

On Linux, the server runtime at `217fd55` and the corrected test fixtures in this
change were checked with Xray 26.9.9 Custom (go1.27rc2, SHA-256
`3626389b26d5b5b97663ca6ee60960d2075c0d4a442c8c0165f64e7c9e9624bc`). The
checked-out `ref/xray-core` source is `701af60772cda123492f86e383e1fdba066614a9`;
the client binary was built from the separate `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`
reference recorded above.

With the normal release server binary, VLESS TCP and XHTTP over TCP, TLS,
HTTP/3 TLS and REALITY passed the selected domain allow/reject checks (5/5).
The TCP, HTTP/3 and REALITY cases also checked direct-IP forwarding and its
unknown-target audit event. A debug server built with diagnostic features passed
both HY2 `force-brutal` TCP trace tests (2/2), including the user-space UDP
loss proxy. These runs use local loopback fixtures and do not establish WAN
throughput, fairness, IPv6, or general protocol compatibility.

The checks used `RUST_LOG=warn` in the parent environment to verify that tests
asserting the info-level audit event select the necessary log level themselves:

```sh
export CARGO_TARGET_DIR=/tmp/chimera-tun-linux-target
export CARGO_BUILD_JOBS=4
export XRAY_BIN="$PWD/xray"
export RUST_LOG=warn
cargo build --release --locked --package chimera_server_app
CHIMERA_BIN="$CARGO_TARGET_DIR/release/chimera_server_app" cargo test --locked -p chimera_server_app --features brutal-ack-batch-trace,brutal-pacing-trace --test xray_client_proxy_e2e xray_client_xhttp_ -- --ignored --test-threads=1
CHIMERA_BIN="$CARGO_TARGET_DIR/release/chimera_server_app" cargo test --locked -p chimera_server_app --features brutal-ack-batch-trace,brutal-pacing-trace --test xray_client_proxy_e2e xray_client_domain_access_policy_allows_and_rejects_vless_target -- --ignored --exact
cargo test --locked -p chimera_server_app --features brutal-ack-batch-trace,brutal-pacing-trace --test xray_client_proxy_e2e xray_hysteria2_brutal_ -- --ignored --test-threads=1
```

The same release binary also passed HY2 TCP/UDP including a 4096-byte UDP
payload, HY2 invalid-auth rejection, VLESS REALITY/Vision TCP and VLESS XUDP
domain allow/reject (4/4). The REALITY test skipped its IPv6 localhost subcase
because this host could not bind an IPv6 loopback address:

```sh
export CHIMERA_BIN="$CARGO_TARGET_DIR/release/chimera_server_app"
for test_case in \
  xray_client_can_proxy_tcp_and_udp_through_chimera_hysteria2_with_xray_defaults \
  xray_client_rejects_invalid_hysteria2_auth_without_tunnel \
  xray_client_can_proxy_tcp_through_chimera_reality_vision \
  xray_client_xudp_domain_access_policy_allows_and_rejects_target; do
  cargo test --locked -p chimera_server_app --features brutal-ack-batch-trace,brutal-pacing-trace --test xray_client_proxy_e2e "$test_case" -- --ignored --exact
done
```

Two Linux user/network-namespace probes also passed against the same runtime
source. The Xray TUN probe exercised IPv4/IPv6 TCP/UDP, route-conflict rollback,
shutdown cleanup and a pinned Xray 26.9.9 XHTTP/3 path. The managed TUN Gateway
probe covered IPv4/IPv6 routing, TCP/UDP forwarding, occupied-table
preservation, startup rollback and graceful cleanup. These isolated-network
checks do not establish physical-network behavior or full Xray TUN parity.
Both scripts use the repository's default `target` directory:

```sh
env -u CARGO_TARGET_DIR CARGO_BUILD_JOBS=2 XRAY_BIN="$PWD/xray" bash scripts/test_xray_tun_routes_netns.sh
env -u CARGO_TARGET_DIR CARGO_BUILD_JOBS=2 bash scripts/test_tun_gateway_managed_routes_netns.sh
```

## Evidence levels

- **config-validated**: the materialized JSON5 file passes Chimera's public config validation path in `chimera_server_lib/tests/xray_compatible_examples.rs`.
- **runtime-covered**: focused unit/integration tests exercise the relevant runtime path, but this label alone is not a real Xray-client compatibility claim.
- **Xray-verified**: an ignored real-client test was explicitly executed against the client build named for that combination in this release-prep round.
- **release-blocked**: current real-client verification exposed a reproducible server-side or unresolved interoperability failure. A known limitation isolated to an older client fixture is documented separately rather than attributed to Chimera.

Config validation is necessary but is not protocol interoperability evidence. Tests marked `#[ignore]` are not executed by ordinary `cargo test` and must be run explicitly when they support a release claim.

The development launcher uses [VLESS TCP REALITY](vless-tcp-reality.json5).
It listens on all IPv4 interfaces on port 39444 with debug logging enabled and
sniffing disabled. The example credentials are public. Replace them before exposing the
listener. The [multi-inbound fixture](../../chimera_server_lib/tests/fixtures/all-combos.json5)
is for validation only.

## Materialized examples

| Example | Inbound | Transport | Security | Current evidence |
| --- | --- | --- | --- | --- |
| `socks-tcp-noauth.json5` | socks | tcp | none | config-validated |
| `socks-tcp-password.json5` | socks | tcp | none | config-validated |
| `socks-tcp-udp.json5` | socks | tcp + UDP associate | none | config-validated |
| `dokodemo-door-tcp.json5` | dokodemo-door | tcp | none | config-validated |
| `dokodemo-door-udp.json5` | dokodemo-door | udp | none | config-validated |
| `dokodemo-door-udp-routing-blackhole.json5` | dokodemo-door | udp | none | config-validated; routing example |
| `dns-hosts-dokodemo-tcp.json5` | dokodemo-door | tcp | none | config-validated; `dns.hosts` example |
| `http-tcp-password.json5` | http | tcp | none | config-validated; Xray-verified Basic-auth CONNECT with repository fixture |
| `vless-tcp-reality.json5` | vless | tcp | reality | config-validated |
| `vless-tcp-none.json5` | vless | tcp | none | config-validated |
| `vless-mkcp-none.json5` | vless | mkcp | none | config-validated; Xray-verified TCP stream interoperability with Xray 26.9.9 and 26.3.27 |
| `vless-ws-none.json5` | vless | websocket | none | config-validated |
| `vless-ws-tls.json5` | vless | websocket | tls | config-validated |
| `vless-tcp-tls-vision.json5` | vless | tcp | tls + vision | config-validated; Xray-verified TCP stream + inner TLS Vision with repository fixture |
| `vless-xhttp-none.json5` | vless | xhttp | none | config-validated; runtime-covered |
| `vless-xhttp-tls.json5` | vless | xhttp | tls | config-validated; Xray 26.9.9-verified TLS/H2 packet-up (including xPadding obfuscation, multi-request session reassembly and out-of-order sequence delivery), error-status parity, and stream-up profiles |
| `vless-xhttp-tls-h2-stream-one.json5` | vless | xhttp | tls + h2 + stream-one | config-validated; Xray 26.9.9-verified 1 MiB bidirectional echo, client-cancellation liveness, and raw HTTP/2 half-close parity. Xray 26.12.22 verified 128 KiB replies after clean END_STREAM before or during the reply, including a 1.2 s gap, uploads continuing after target FIN, and target teardown on subsequent RST_STREAM |
| `vmess-tcp-none.json5` | vmess | tcp | none | config-validated; runtime-covered |
| `vmess-ws-none.json5` | vmess | websocket | none | config-validated; runtime-covered |
| `vmess-ws-tls.json5` | vmess | websocket | tls | config-validated; runtime-covered |
| `trojan-tcp-none.json5` | trojan | tcp | none | config-validated; runtime-covered |
| `trojan-tcp-tls.json5` | trojan | tcp | tls | config-validated; runtime-covered |
| `trojan-ws-tls.json5` | trojan | websocket | tls | config-validated; runtime-covered |
| `hysteria-quic-tls.json5` | hysteria | hysteria (H3) | tls | current Xray syntax; filename retained for compatibility; legacy 26.2.6 client has a documented 4 KiB serialization limit |
| `shadowsocks-tcp-udp.json5` | shadowsocks | tcp + udp | none | config-validated; Xray-verified |
| `shadowsocks-2022-eih-tcp-udp.json5` | shadowsocks 2022 EIH | tcp + udp | none | config-validated; Xray-verified |
| `wireguard-inbound.json5` | wireguard | UDP + system TUN | WireGuard | config-validated; Linux runtime and live Xray UserManager Add/Remove/GetUsers/GetCount covered by unit tests; requires TUN/CAP_NET_ADMIN and host forwarding/NAT; Xray interoperability not yet verified |

The two Shadowsocks examples intentionally omit `streamSettings`: Chimera's combined Shadowsocks `network: "tcp,udp"` listener rejects `streamSettings` because the same inbound also owns a UDP listener.

VLESS, VMess, Trojan, and Hysteria2 inbound configurations may explicitly contain an empty
`clients` array. Chimera starts the listener with no authorized users, so authentication
fails until a user is added through the management API; this matches the checked-in Xray
server behavior and is covered by configuration-builder regression tests.

Ordinary VLESS HandlerService removal revokes accepted tunnels. User
removal targets one account generation. Removing a VLESS inbound also
closes connections still negotiating on that listener. In a Linux
comparison using Xray 26.12.22, deletion stopped established TCP, TLS
Vision, REALITY Vision, WebSocket, gRPC, HTTPUpgrade, XHTTP-TLS, native
UDP and XUDP traffic. The tracked tests in
`grpc_xray_compat_e2e::vless_revocation` exercise TCP and same-name reuse.
Same-ID XUDP resumption across distinct live account generations is
rejected. This isolation is intentional. An uninterrupted reconnect by the
original account still reuses its detached socket. Programmatically built
WebSocket listeners with several VLESS paths publish per-path account
lists together. Mixed-protocol listener edits can still require a restart.

For Chimera's `userDomainAccess` extension, a Shadowsocks user's configured `email` is the
authenticated routing identity and can be supplied as `protocolIdentity.shadowsocksEmail`.
This follows Xray's `MemoryUser.Email` convention; the Linux Xray 26.2.6 Shadowsocks TCP and
legacy UDP and 2022 EIH UDP domain-policy allow/reject tests pass, while EIH TCP and other
transports remain pending.

## VLESS fallback verification

On Linux, set `XRAY_BIN` to the official executable and run
`cargo test --locked -p chimera_server_app --test xray_client_proxy_e2e -- --ignored --test-threads=1 reaches_vless chimera_unix_fallback`.
The reference checks use Xray 26.12.22 and main `cfae0322`.

| Case | Observable result |
| --- | --- |
| Plain TCP, TLS with Vision users | Fixed target despite HTTP host override, short first flight, exact replay, default and inherited name, ALPN and path selection, PROXY v1/v2 |
| REALITY with valid outer auth and unknown VLESS ID | Only the negotiated SNI fallback received the connection |
| File Unix socket, abstract and padded abstract sockets | Byte-for-byte PROXY and payload checks. The after-EOF downlink test is Chimera-specific |
| HandlerService with official `api adi` and `api rmi` | Same TCP listener reused with path and PROXY v2, twice |

See [fallback configuration](../../chimera_server_lib/src/config/README.md#vless-fallbacks)
for deliberate differences in protected credentials, local destinations,
half-close and platform handling. No claim of parity for arbitrary socket types.

## Routing and DNS compatibility scope

| Area | Current evidence |
| --- | --- |
| VLESS `routing.rules[].vlessRoute` | Xray 26.12.22 and Go main `cfae0322` on Linux. TCP, native UDP, XUDP, TLS Vision and Multiplex use the transmitted UUID word while matching the configured user. Routes 0 and 43981 incremented the same uplink and downlink counters from 6 to 12 bytes. Different routes share one revocation signal. Configured accounts with colliding lookup keys are rejected. |
| Xray `routing.rules[].process` | Temporarily disabled in all presets. Nonempty conditions require the experimental Linux `process-routing` feature. File and RoutingService updates otherwise fail explicitly. Local socket lookup has known limitations with port reuse. See [configuration notes](../../chimera_server_lib/src/config/README.md#local-process-routing). |
| Xray `routing.rules` domain/user matching | Runtime-covered by native routing tests, including `AsIs`, `IpIfNonMatch` and `IpOnDemand` domainStrategy behavior plus route-only sniffed-domain/original-IP unit coverage; Xray 26.2.6 VLESS TCP `user + domain` and route-only HTTP `Host` allow/reject interoperability pass, while other protocol/transport combinations remain pending. |
| Chimera `userDomainAccess` known domains | Runtime-covered before outbound selection, including session-based XUDP domain preservation; local and real Xray-over-gRPC dynamic updates for new XUDP sessions pass; DNS failures are exposed separately from policy rejects; Xray 26.2.6 VLESS TCP/XUDP, Trojan TCP/UDP, Hysteria2 TCP/UDP, Socks5 TCP/UDP and VLESS XHTTP over TCP, plus Xray 26.9.9 XHTTP/3 TLS and XHTTP + REALITY allow/reject interoperability, pass. Xray 26.9.9 RAW/TCP verifies GlobalID reattachment after a forced client-to-Hub VLESS TCP disconnect using the same SOCKS UDP association, then verifies a second target and matching reply source. A separate Reverse case verifies no-worker rejection/Bridge attachment and same-association recovery after the default 60-second UDP worker idle timeout. For dynamic known-domain policy changes, other transports, idle expiry across policy mutation, and negative authentication remain pending; the local Reverse reattachment test separately checks reuse of the Edge UDP socket. |
| Unknown target domain access | Runtime-covered as allow + structured audit; direct IP, missing SNI/Host and unrecognized domains are not rejected by this policy. VLESS TCP direct-IP allow/audit interoperability passes with Xray 26.2.6. Recent events are queryable through Chimera's bounded `UserDomainAccessService/GetAuditEvents` extension. |
| Xray `dns.hosts` | Config-validated and runtime-covered for IP, `proxiedDomain` and response-code mappings (for example `"#3"`; `"#0"` is an empty response) using Xray custom host rules: default/`full:`, `domain:`, `keyword:`, `regexp:`, and `dotless:`; matching entries are combined, with case, trailing-dot and IDN normalization for literal domain patterns. `proxiedDomain` chains are bounded and fall through to the final alias resolver when no static alias is present. Geosite/ext rules remain unsupported. |
| Xray `dns.servers` and advanced DNS options | Plain UDP IP nameservers are config-validated and runtime-covered, including default port 53, explicit ports, A/AAAA queries, ordered server attempts and global `queryStrategy` family selection (`UseIP`, `UseIPv4`, `UseIPv6`, `UseSystem`), and top-level `disableFallback` / `disableFallbackIfMatch` fallback controls. String endpoints using `tcp://IP[:port]` are also runtime-covered with Xray's two-byte DNS-over-TCP framing; advanced object entries remain UDP-only. Basic nameserver objects with `address`, `port`, `clientIp`, `domains`, per-server `queryStrategy`, `timeoutMs`, `expectedIPs`/`expectIPs`, `unexpectedIPs`, `skipFallback` and `finalQuery` are also supported; top-level `clientIp` applies to plain UDP/TCP queries and a server object's value overrides it, emitting Xray-compatible EDNS Client Subnet (/24 IPv4, /96 IPv6). Matching nameservers are prioritized before the normal fallback order, per-server timeouts follow Xray's 4000ms default/zero semantics, and returned addresses are filtered according to the configured IP rules. `enableParallelQuery` is supported for the selected direct UDP/TCP nameservers: equivalent adjacent policies race, while lower-priority policy groups remain gated until higher-priority groups fail. Other fallback controls, URL schemes, remote dispatcher routing and DoH/DoT remain unsupported and are rejected explicitly. |

The current user-domain policy iteration targets VLESS, VLESS over XHTTP, Hysteria2, Socks5,
Trojan, and the verified Shadowsocks TCP/legacy UDP/2022 EIH UDP paths on Linux. Other inbound
protocols and unverified transport combinations are not claimed as supported; an active policy
emits a bounded `user_domain_access_unsupported_protocol` warning when one of them reaches the
policy check. Shadowsocks EIH TCP and other transports remain pending.

## Real Xray-client verification recorded on 2026-09-10 and 2026-09-13

### HTTP inbound Basic authentication: PASS

On 2026-09-13 the repository-local Xray 26.2.6 / `12ee51e` client was configured with a SOCKS inbound and an HTTP outbound pointing at Chimera's password-protected HTTP inbound. The positive CONNECT tunnel completed a TCP echo roundtrip, while a second Xray client using the wrong HTTP proxy password failed to establish the tunnel and left the Chimera listener running.

```sh
cargo test -p chimera_server_app --test xray_client_proxy_e2e \
  xray_client_can_proxy_tcp_through_chimera_http \
  -- --ignored --exact --nocapture
```

This refresh covers Xray HTTP-outbound interoperability for TCP CONNECT and Basic authentication success/failure. Chimera's separate `http_and_mixed_inbounds_proxy_tcp` test continues to cover direct absolute-form forwarding and `allowTransparent`; those paths were not exercised through the Xray HTTP outbound in this certification.

### VLESS TCP + TLS + Vision with generated test certificates

On 2026-12-25, the three cases below passed on Linux loopback with official Xray
26.12.22 (`cb0b20e`) and the smoke baseline 26.7.28 (`5ca6f4b`). Set `XRAY_BIN`
to the executable for each run. These tests generate a localhost certificate
per case and pin its SHA-256 fingerprint in Xray. The Freedom rules permit
only the specific TCP loopback echo ports. The example files retain their
own certificate paths.

The Rust integration tests now emit flat VLESS and VMess outbound settings
for Xray. Xray 26.12.22 rejects the legacy `settings.vnext` form. The local
REALITY destination used in the Vision matrices is a synthetic TLS 1.3
server with an X25519 key share. Those results cover this destination profile
and do not establish interoperability with a destination requiring a retry.

On 2026-09-14 the repository-local Xray 26.2.6 / `12ee51e` client was run as a SOCKS5 front end with a VLESS outbound using TCP, TLS and `xtls-rprx-vision`. Chimera used its repository certificate, and the Xray client pinned that certificate's SHA-256 fingerprint. The interoperability test completed a small TCP echo, deterministic 64 KiB and 1 MiB TCP echo roundtrips, and a real inner TLS application-data exchange through Vision direct mode.

```sh
cargo test -p chimera_server_app --test xray_client_proxy_e2e \
  xray_client_can_proxy_tcp_through_chimera_tls_vision \
  -- --ignored --exact --nocapture
```

A companion negative-authentication case runs the same TLS/Vision transport with a validly formed but unconfigured VLESS UUID and verifies that Xray cannot proxy the request, Chimera does not dial the requested target, and the Chimera listener remains running:

```sh
cargo test -p chimera_server_app --test xray_client_proxy_e2e \
  xray_client_with_wrong_uuid_cannot_proxy_through_chimera_tls_vision \
  -- --ignored --exact --nocapture
```

A third case uses plain TLS clients to send the correct VLESS version and UUID, then truncates the request at several authenticated header boundaries: before the addon-length byte, inside the Vision addon payload, before the command byte, and inside an IPv4 address. Every malformed connection must fail before target dial, leave Chimera running, and a subsequent real Xray TLS/Vision request must still succeed through the same listener:

```sh
cargo test -p chimera_server_app --test xray_client_proxy_e2e \
  truncated_vless_request_over_tls_vision_does_not_dial_target \
  -- --ignored --exact --nocapture
```

Together these cases cover successful VLESS authentication, rejection of an unknown UUID, and authenticated truncation across addon, command, and address parsing boundaries for this TCP/TLS/Vision combination. They do not by themselves certify every TLS option, fallback selection, every malformed VLESS value, half-close semantics, or other Xray client versions.

### VLESS over mKCP: PASS with current Xray clients

The main server app includes the mKCP runtime in all its build profiles. When
using `chimera_server_lib` directly with default features disabled, enable both
`vless` and `mkcp`; an uncompiled mKCP transport is rejected explicitly.

On 2026-09-13 the ignored mKCP fixture was run with Xray as a SOCKS5 client front end and Chimera as a VLESS-over-mKCP server. The path was `SOCKS5 -> Xray VLESS client -> mKCP -> Chimera -> local TCP echo`. Each run verifies a small request plus 64 KiB and 256 KiB deterministic payload roundtrips and checks that both client and server processes remain alive afterward.

```sh
XRAY_BIN=/path/to/xray cargo test -p chimera_server_app \
  --test xray_client_proxy_e2e \
  xray_client_can_proxy_tcp_through_chimera_vless_mkcp \
  -- --ignored --exact --nocapture
```

The fixture passed 3/3 runs with Xray 26.9.9 / `52a412d` / go1.27.1 linux/amd64, which was the newest published Xray build and marked pre-release at verification time. It also passed 1/1 with the latest non-pre-release GitHub release, Xray 26.3.27 / `d2758a0` / go1.26.1 linux/amd64.

A second ignored test places a deterministic UDP fault proxy between Xray and Chimera. In each direction it drops every 17th datagram and holds every 13th datagram until the next packet so the pair is delivered out of order. The test requires a 256 KiB TCP echo roundtrip and asserts that client-to-server and server-to-client loss and reordering were all actually exercised:

```sh
XRAY_BIN=/path/to/xray cargo test -p chimera_server_app \
  --test xray_client_proxy_e2e \
  xray_client_vless_mkcp_recovers_from_loss_and_reordering \
  -- --ignored --exact --nocapture
```

That recovery test passed 3/3 runs with Xray 26.9.9 / `52a412d` on 2026-09-13. It specifically exercises mKCP ACK/RTO retransmission and out-of-order receive behavior after successful UDP sends. Chimera's listener also mirrors Xray's `RetryableWriter` policy for local segment-write failures: one connection serializes each segment, makes at most five write attempts separated by 100 ms, and waits the final 100 ms before giving up, without stalling unrelated mKCP sessions. Focused injected-sender tests cover that local failure path; the real-client fault proxy still does not force kernel `send_to` failures. Arbitrary burst-loss distributions, every protocol/security combination, and masking modes remain outside this certification.

### September 2026 Shadowsocks candidate release goal: PASS

The strongest refreshed release-goal evidence in the 2026-09-10 preparation round was **Shadowsocks inbound Xray compatibility**. The following tests all passed against Xray 26.2.6 / `12ee51e`:

```sh
cargo test -p chimera_server_app --test xray_client_proxy_e2e \
  xray_client_can_proxy_tcp_through_chimera_shadowsocks \
  -- --ignored --exact --nocapture

cargo test -p chimera_server_app --test xray_client_proxy_e2e \
  xray_clients_can_use_multiple_legacy_shadowsocks_users \
  -- --ignored --exact --nocapture

cargo test -p chimera_server_app --test xray_client_proxy_e2e \
  xray_clients_can_use_shadowsocks_2022_eih_users \
  -- --ignored --exact --nocapture

cargo test -p chimera_server_app --test xray_client_proxy_e2e \
  xray_client_can_proxy_tcp_and_aes_udp_through_chimera_shadowsocks_2022 \
  -- --ignored --exact --nocapture
```

Coverage from those tests includes legacy AEAD methods, TCP and UDP relay, multiple legacy users with different methods on one inbound, Shadowsocks 2022 AES/ChaCha methods, and 2022 EIH multi-user TCP/UDP behavior. Dynamic UserManager semantics are additionally covered by focused runtime/gRPC tests, including `shadowsocks_user_mutations_match_xray_legacy_and_2022_semantics` and `handler_alter_shadowsocks_users_does_not_restart_listener`.

This was a candidate goal in the September 2026 release-prep audit. It does not assess the scope or release readiness of later `master` commits; the release-scope rules in `AGENTS.md` still apply.

### Hysteria2: fixed-reference TCP/UDP PASS; legacy fixture has a client-side 4 KiB limit

The initial release-prep run of the positive Hysteria2 test failed three times with the repository-local Xray 26.2.6 fixture when the test sent a 4096-byte UDP payload. Diagnosis showed that the first small UDP packet completed end to end, and payloads through 4000 bytes also completed. Payloads of 4095/4096 bytes were dropped before any Hysteria fragment reached Chimera.

The cause is in Xray 26.2.6 / `12ee51e`, not the Chimera server: that Xray revision allocates `MaxUDPSize` (4096 bytes) for the **complete** serialized Hysteria `UDPMessage`, including its protocol header. If payload plus header exceeds that buffer, `UDPWriter.sendMsg` treats the serialization failure as a silent drop before calling QUIC, so its `DatagramTooLargeError` fragmentation fallback cannot run. Xray commit `1d62941b` enlarged the writer buffer to the regular 8192-byte `buf.Size`; that commit is present before the first `v26.5.3` release and in the fixed `v26.7.28` reference.

The interoperability test now preserves both forms of evidence: clients at or after v26.5.3 must pass the original 4096-byte UDP case, while older clients use a 4000-byte large-payload case that stays within their own serialization buffer. The exact test is:

```sh
cargo test -p chimera_server_app --test xray_client_proxy_e2e \
  xray_client_can_proxy_tcp_and_udp_through_chimera_hysteria2_with_xray_defaults \
  -- --ignored --exact
```

It passed 3/3 repeated runs with the bundled Xray 26.2.6 client and 3/3 repeated runs with `XRAY_BIN` pointing to a build from fixed reference `5ca6f4b7d4dc20a881d4330e498892697627ec0c`. The fixed-reference runs exercised the full 4096-byte payload and therefore verify Chimera's Hysteria fragmentation path against the selected Xray baseline.

The following Hysteria2 TCP/auth checks also passed in the same release-prep round:

```text
xray_hysteria2_empty_user_auth_can_proxy_tcp                         PASS
xray_hysteria2_uuid_auth_routes_by_embedded_vless_route             PASS
xray_client_rejects_invalid_hysteria2_auth_without_tunnel           PASS
```

Hysteria2 is therefore **not currently release-blocked by the previously observed 4 KiB timeout**. The repository-local Xray 26.2.6 limitation remains documented so future failures at that exact boundary are not misattributed to the server.

## Runtime and control-plane coverage notes

| Area | Current status |
| --- | --- |
| Trojan UDP-over-stream framing | Partial: a Linux test using Xray 26.9.9 passed allowed/rejected domain traffic through Trojan over TCP without transport security, including a UDP echo. Chimera rejects a non-CRLF packet separator. The checked-in Xray `701af60772cda123492f86e383e1fdba066614a9` reader consumes the two bytes without checking their value. Source inspection also indicates Xray skips zero-length packets while Chimera's targeted UDP path sends empty payloads when policy allows; Xray's 8192-byte writer buffer includes framing, implying an IPv4 payload limit of 8181 bytes, while Chimera's encoder accepts 8192 payload bytes. These are existing differences; Chimera's separator rejection has a unit test, but these boundaries have not been compared against a running Xray server. |
| VLESS inbound users over TCP | Linux loopback with the official Xray 26.12.22 client and server (cb0b20e) verified `users`, `clients`, short IDs, wrong-user rejection and precedence. A non-null `clients` replaces `users`, even for `[]`. Plain inbounds specify `decryption: "none"`. Chimera rejects invalid values without echoing them during validation or startup. |
| VLESS HandlerService with reduced features | Partial: on Linux, an app built with `--no-default-features --features minimal-vless,chimera_server_lib/api` passed `grpc_vless_multi_user_compat_with_xray_core` against local Xray 26.9.9. Both sides successfully queried, added and removed users, with the expected user sets and counts changing 2→3→2. The feature graph contains `vless` and `api` without the full protocol set. This does not establish other management operations, traffic forwarding or platform coverage; current CI does not execute this reduced API combination. |
| 3x-ui metrics `/debug/vars` | Runtime-covered by the `3x-ui-default-api.json5` process e2e. The endpoint returns Xray-shaped traffic and outbound-observation data. Linux memory history uses process RSS/virtual-size approximations; Go heap/GC equivalence and the `metrics.tag` outbound path are not implemented. |
| VLESS + TCP + TLS or REALITY + Vision | Linux IPv4 loopback with official Xray 26.12.22 and main cfae0322 verified TCP and a 16-datagram non-443 XUDP sequence over each security layer. Vision Mux allows only UDP targets. An explicit Vision flow rejects native UDP. For an empty flow on a Vision account the first seven bytes must identify single XUDP. Chimera accepts fragmentation of this prefix within the handshake deadline, whereas Xray inspects its initial buffer. The client decides whether to send UDP/443. |
| VLESS TCP Multiplex | Linux IPv4 loopback verified concurrent streams through Xray `settings.multiplex.maxInnerConns`, sibling closure and reuse. Native frame tests exercise TCP and XUDP on one carrier and session ID replacement. Ordinary VLESS admits at most 64 simultaneous TCP children and 1024 session IDs per carrier. This does not change VMess or Reverse Mux. |
| VLESS + XHTTP + none/TLS/REALITY | Ordinary XHTTP protocol/security matrices pass; the routing goal has real Xray 26.2.6/Linux allow/reject certification for XHTTP over TCP with `none` and TLS, plus Xray 26.9.9/Linux allow/reject and direct-IP audit certification for XHTTP/3 over TLS (`stream-one`, `packet-up`, and `stream-up`) and XHTTP + REALITY over TCP. |
| VLESS + gRPC | Inbound and real Xray-client tests exist; not re-run as release evidence in this round. |
| VLESS + HTTPUpgrade | Inbound and real Xray-client tests exist; not re-run as release evidence in this round. |
| Mixed inbound | Runtime/config support exists; no materialized example or refreshed real Xray-client release certification in this directory. |
| Chimera-only TUIC inbound | Runtime/config tests exist; xray-core does not provide a TUIC inbound baseline. |
| VLESS listener groups | Linux IPv4 with Xray 26.12.22 CLI and client. RAW, gRPC, XHTTP packet-up, mKCP and XHTTP/3 stream-one exercised two ports, second bind failure, retry and removal. RAW re-add closes both old streams. Same-family PROXY endpoint preservation and fallback chaining have separate RAW tests. The file case covers localhost, a range from an environment variable and an additional port. [Settings](../../chimera_server_lib/src/config/README.md#vless-receiver-settings). |
| Dynamic VLESS receiver | On Linux IPv4 loopback, official Xray 26.12.22 CLI provisioned RAW, WS, HTTPUpgrade, gRPC, XHTTP, mKCP, TLS and REALITY cases. Two-certificate SNI, version rejection, sniff exclusions and PROXY before TLS have separate tests. [Receiver settings and limits](../../chimera_server_lib/src/config/README.md#vless-receiver-settings). |
| VLESS inbound provisioning | File users and HandlerService share ID, flow, reverse, encryption and `testseed` checks. File inbounds require explicit `decryption`. Existing gRPC panels may omit it for plain VLESS. Invalid requests fail before publication. Vision requires direct TCP with TLS or REALITY, or VLESS Encryption. |
| VLESS Encryption | Linux IPv4 loopback across official Xray 26.12.22 and main cfae0322 verified native, xorpub and random modes, X25519 and ML-KEM-768, chained keys, 1-RTT, 0-RTT, replay rejection, wrong account/key, Vision inner TLS and XUDP. See [configuration and bounds](../../chimera_server_lib/src/config/README.md#vless-encryption-and-vision). |
| Multi-protocol app build | `full-performance` now selects only `protocols`. Compared with `full`, it retains the same proxy and transport features but omits management gRPC, metering, monitoring, URL configuration loading and both optional Freedom protections. See the [migration notes](../../chimera_server_lib/src/config/README.md#proxy-only-builds). Without `api`, even a tag-only `api` object is rejected. |
| Multi-inbound Release verification | Linux loopback with official Xray 26.12.22 (cb0b20e). Three runs of the proxy-only build each bound 17 inbounds and verified 17 forwarding paths, 16 invalid credential cases and 17 subsequent successful paths. The paths included VLESS TCP/WSS/XHTTP over TLS/gRPC over TLS/HTTPUpgrade over TLS/mKCP, VMess, Trojan, classic Shadowsocks and SS2022 AES-128-GCM, SOCKS, HTTP, Mixed over both clients, HY2 TCP and UDP, and direct Dokodemo. This fixture only checked TUIC and WireGuard listener startup. TUN is a separate opt-in. |
| Release regression checks | VLESS over mKCP and Shadowsocks 2022 AES-128-GCM each passed 24 TCP cases per build on both default and proxy-only Release binaries with Xray 26.12.22. Cases included bidirectional exchange, delayed replies and half-close. The mKCP send window is populated even without debug assertions. SS2022 submits the response salt, fixed header and initial payload together, matching the single-read header expectation of Xray's `ReadTCPResponse`. This does not guarantee single-read delivery on every TCP path. |
| Freedom build options | Default app and dedicated builds enable `freedom-firewall` and `freedom-default-policy`. Without the former, non-null rule lists (including empty lists) and HandlerService rule payloads are rejected. Without the latter, ordinary private targets may be reachable, an intentional deviation from Xray. VLESS Reverse still denies unmatched targets. The following Freedom results refer to the default build. See [configuration notes](../../chimera_server_lib/src/config/README.md#freedom-firewall-and-finalrules-subset). |
| QUIC UDP Freedom enforcement | Linux loopback with official Xray 26.12.22 (cb0b20e) client and server verified Hysteria2 explicit allow, `firewall` block, `finalRules` block and default loopback denial. An independent HTTP/3 probe compared both servers with one session switching destinations and sending fragments. TUIC v5 DATAGRAM and unidirectional streams were checked with a separate Quinn client. Xray does not provide a TUIC baseline. TUIC preserves its own permissive default. Local tests verify cached DNS sets, routing strategy and rule changes. Public networking and non-Linux platforms remain unverified. |
| Freedom `firewall` and legacy `finalRules` | Static `firewall` takes precedence, including `[]`. Missing or null falls back to `finalRules`. A Linux loopback comparison with Xray 26.12.22 (cb0b20e) verified first-match behavior, omitted network matching TCP and UDP, protocol filters, IP/port filters and list precedence with Dokodemo. Xray clients also verified VLESS TCP with both list names. Chimera explicitly rejects static delay, reply and nonempty log level options. Static and Xray management settings support ordered allow/block rules on TCP/UDP, ports, literal IPv4/IPv6 CIDRs, and positive Xray GeoIP references expanded from `geoip.dat`; domain targets check every resolved candidate. Missing GeoIP assets/codes fail configuration compilation. Xray's Reverse default block-all and other supported protocol private-IP defaults are locally tested. Fixed Xray 26.9.9 client interoperability verifies VLESS TCP can reach an explicitly allowed loopback target and is denied another private loopback port. The `3x-ui-default-api.json5` process e2e loads `geoip:private` from a deterministic Xray-format GeoIP fixture while starting the API tunnel and making Stats/Routing gRPC calls. Separately, the fixed Xray 26.9.9 Edge Bridge namespace path verifies Xray's own `finalRules` allow/block boundary for IPv4/IPv6 TCP and UDP across the Chimera TUN/Hub Reverse path; this is Xray-side evidence, not a test of Chimera's Freedom implementation. IP reverse-match, block delay, redirect/destination override, custom domain strategy, fragment/noise and socket/dialer settings fail explicitly. Chimera denial closes/drops immediately instead of Xray's delayed blackhole; Chimera UDP management API interoperability and other combinations remain unverified. |

The optional Chimera site-gateway path has a fixed-Xray interoperability probe: `bash scripts/test_tun_gateway_xray_hub_netns.sh` uses Xray `26.9.9 Custom (go1.27rc2 linux/amd64)` as the VLESS Hub/Reverse Portal and a Chimera Edge `reverse.siteToSite` prefix map/allow ACL. Office IPv4 traffic uses VLESS RAW/TLS, TCP/REALITY, XHTTP/TLS H2 `packet-up`/`stream-up`/`auto`, H3 `packet-up`/`stream-up`/`auto`, and IPv6 uses WebSocket/TLS on separate Overlay targets. Each profile carries TCP, UDP, and 4 KiB UDP through the TUN and mapped LAN. Wrong SNI and an unknown VLESS UUID over all three XHTTP/TLS H2 profiles, both H3 profiles, and WebSocket/TLS are denied before Edge even though the target prefixes are allowed by both Edge policy layers; wrong REALITY short ID and public key are also denied before the mapped LAN targets. Xray 26.9.9 emits a deprecation warning for WebSocket and recommends XHTTP. This probes ordinary static VLESS outbound transport used by the Office gateway; VLESS Reverse Bridge H3 compatibility has separate fixed-Xray loopback checks, this does not implement Xray TUN inbound compatibility, and site-gateway support remains Partial.

## Not currently claimed as Xray-compatible here

Chimera also ships Hub, Edge, and Office TUN role templates in
[`examples/site-to-site/`](../site-to-site/). They demonstrate Chimera's
site-gateway extension and do not change the Xray TUN inbound status below.

| Area | Status |
| --- | --- |
| mKCP combinations beyond verified VLESS + none | Plain VLESS TCP streams over default mKCP settings are Xray-verified, including the deterministic bidirectional loss/reordering profile described above. Xray's five-attempt/100 ms local segment-write retry policy is runtime-implemented and unit-covered, but kernel `send_to` failure injection is not part of the real-client evidence. Other proxy/security combinations, broader loss/error profiles, and masking variants are not yet certified; mKCP + DokodemoDoor `followRedirect` still fails closed because UDP original-destination extraction is not implemented. |
| Legacy QUIC transport | Not materialized or release-verified in this matrix. |
| Reverse site endpoint health probe (Chimera extension) | Xray Observatory can actively probe a configured HTTP/HTTPS endpoint through a selected VLESS outbound; `ObservatoryService.GetOutboundStatus` exposes its alive/delay state. The isolated namespace smoke verifies the probe crosses Office VLESS → Hub Reverse → Edge map/ACL, then reports alive → unavailable → recovered as the remote endpoint stops and restarts. `grpc_all_interfaces_e2e::observatory_grpc_reports_probe_health_transitions` separately verifies alive → down → recovered through the management RPC using a local HTTP fixture; that RPC test does not traverse the site topology. The config test accepts both Xray `probeURL` and serialized `probeUrl`. This is per-outbound endpoint health, not a site/worker registry or physical-LAN deployment check. As in the recorded Xray baseline, any syntactically valid HTTP response counts as alive regardless of status code. |
| TUN | Xray TUN compatibility remains Partial: optional Linux `xray-tun` compiles `protocol: "tun"` as a device plan and routes static TCP/UDP through the shared netstack/Dokodemo dispatcher, with MemoryTun echo tests for both and local IPv4/IPv6 ICMP Echo replies; config defaults, gateway address parsing, and main-table auto-route construction/metric semantics are covered. `bash scripts/test_xray_tun_routes_netns.sh` verifies live route installation, IPv4/IPv6 TCP/UDP echo through the device/netstack/Dokodemo path, conflict rollback and shutdown cleanup in an isolated Linux namespace; QUIC v1/v2 Initial SNI now supports `routeOnly` domain routing and per-UDP-flow route pinning, while non-routeOnly destination rewriting remains rejected. `bash scripts/test_xray_tun_routes_netns.sh` additionally injects a pinned QUIC v1 Initial through the live kernel TUN and confirms SNI-based blocking plus same-flow route pinning before dual-stack echo checks. QUIC Initial CRYPTO assembly across UDP datagrams is covered by captured Xray 26.9.9 traffic; `XRAY_BIN=./xray bash scripts/test_xray_tun_routes_netns.sh` verifies a real Xray 26.9.9 XHTTP/H3 client reaches the live TUN and its completed SNI route is blocked before the UDP fixture. With `XRAY_BIN=./xray`, the same namespace probe starts the pinned Xray 26.9.9 VLESS/XHTTP H3 `packet-up` server and client; after the SNI block case, SOCKS TCP and UDP echo payloads both complete through the live Chimera TUN, and the Chimera log is checked for the `site-tls.test` route-only flow. This verifies one fixed client/server/profile combination only; broader client/version, profile, address-family, and security/transport coverage remains unverified. The live `XRAY_BIN=./xray bash scripts/test_xray_tun_routes_netns.sh` probe also checks unknown IP protocol 252 against both Chimera and pinned Xray 26.9.9: IPv4 returns ICMP type 3/code 2 and IPv6 returns ICMPv6 type 4/code 1. This verifies only IPv4 protocol-unreachable and IPv6 unknown-next-header handling. A subsequent live probe sends IPv4 Destination Unreachable (type 3/code 3) and IPv6 Destination Unreachable (type 1/code 4) through both TUNs; Chimera and pinned Xray 26.9.9 consume them without a reply. IPv4/IPv6 Time Exceeded (11/0 and 3/0) and Parameter Problem (12/0 and 4/0) are also consumed without a reply by both Chimera and pinned Xray 26.9.9; a truncated IPv4 and IPv6 Echo Request containing only the four-byte type/code/checksum prefix is consumed without a reply by both; an unfragmented invalid ICMPv4 Echo checksum is answered with a valid Echo Reply by both, while an invalid ICMPv6 checksum is dropped. Out-of-order two-fragment Echo probes show both answer an invalid-checksum IPv4 Echo and drop an invalid-checksum IPv6 Echo; both replies have a valid checksum and, for the odd-length raw-socket fixture, contain the same trailing zero byte in the live Linux namespace. Vendor integration tests verify the compatibility policy is opt-in and does not relax IPv6 checksum handling. Focused probes verify that both TUNs answer out-of-order IPv6 Echo fragments with either a padding-only Hop-by-Hop header before Fragment or a padding-only Destination Options header after Fragment, preserving the Echo identifier, sequence and payload with a valid reply checksum. The Destination Options case is also covered by a vendored netstack integration test. Four representative unknown Destination Option types after Fragment are now compared against pinned Xray 26.9.9 in live Linux TUNs: `0x1e` skips and returns Echo, `0x5e` silently discards, and `0x9e`/`0xde` (unicast) return ICMPv6 Parameter Problem code 2/pointer 42. Vendor tests verify strict-mode isolation, the error quote and checksum. The same live two-fragment ICMPv6 Echo probe confirms that unknown option `0x1e` and PadN with a length extending past the complete eight-byte Destination Options header are silently dropped by both TUNs, while a legal zero-length `0x1e` is skipped and Echo succeeds; the vendored strict/Xray-mode regression also checks recovery using the same fragment ID after malformed input. A separate pinned-Xray live probe now covers Destination Options `Hdr Ext Len` mismatch: a claimed 32-byte extension with only 17 fragmentable bytes, a claimed 16-byte extension with only eight actual option bytes and no upper-layer header in fragment zero, and an eight-byte declaration with another eight bytes of padding all drop silently in both implementations. A valid 16-byte extension with an unknown action-10 option and a complete ICMPv6 header in fragment zero returns Parameter Problem code 2/pointer 48 in both. The opt-in Xray TUN parser checks this first-fragment Destination Options → ICMPv6 header-chain boundary; ordinary site gateway strict handling is unchanged. The subsequent two-Destination-Options IPv6 fragmentation probe checks both padding-only headers followed by ICMPv6 Echo: a complete 24-byte fragment-zero header chain returns Echo in both TUNs, whereas a 16-byte fragment-zero chain missing the ICMPv6 header is silently dropped. An action-10 unknown option in the second header with a complete first fragment produces ICMPv6 Parameter Problem code 2/pointer 50 in both. The opt-in guard now walks chained Destination Options to enforce the tested first-fragment ICMPv6 boundary. A follow-up out-of-order fragmented IPv6 UDP comparison checks one or two padding-only Destination Options headers: when the first fragment lacks the complete eight-byte UDP header (8 or 16 fragmentable bytes), both Chimera and pinned Xray silently drop; when the first fragment includes that header (16 or 24 bytes), both return a checksum-valid UDP echo. This uses a separate Xray opt-in UDP reassembly guard without enabling UDP unknown-option ICMP error handling, and the ordinary site gateway remains unchanged. A further live TCP comparison with one or two padding-only Destination Options headers demonstrates that Xray drops first fragments with zero TCP bytes, while SYN-ACK succeeds with eight, sixteen or all 24 TCP header bytes in fragment zero, including a SYN with MSS option. Chimera's Xray-only fragment guard matches this observed TCP minimum without imposing a complete TCP-header requirement or changing the ordinary site gateway. A follow-up live pinned-Xray matrix extends the comparison to TCP header sizes of 20 bytes (no options), 24 bytes (MSS), and 40 bytes (MSS plus NOP padding), including first-fragment splits within TCP options: zero TCP bytes drop and eight or more TCP bytes receive SYN-ACK in both TUNs. Only tests and documentation change for that valid-option length boundary. The subsequent pinned-Xray comparison found that malformed MSS lengths 0/3/5, short window scale, and an unknown option with zero length do not reject a fragmented IPv6 SYN in Xray; Chimera's opt-in Xray-TUN TCP parser now stops at the malformed SYN option after validating the original packet checksum, while default site-gateway parsing stays strict. A live matrix covers one/two Destination Options headers and two TCP first-fragment splits. A further pinned-Xray comparison confirms TCP Data Offset 0/4 and overdeclared 15 are rejected in both implementations, while offsets 5 and 6 (with four valid NOPs) receive SYN-ACK; this boundary requires no runtime change and is covered by a vendor regression and a real TUN assertion. A subsequent live non-SYN test found that unmatched fragmented IPv6 ACK and FIN+ACK with malformed TCP options must still produce bare RST, while inbound RST is silent; the opt-in normalizer now covers these two flag combinations and default site-gateway parsing stays strict. An additional live established-TCP matrix now verifies that malformed-option IPv6 fragmented ACK data and FIN+ACK tail data are echoed on both TUNs for one/two Destination Options headers and two first-fragment split lengths. A vendor integration regression confirms application reads, FIN/EOF, checksum rejection, same-ID recovery and default-mode strictness. Follow-up FIN timing checks separate inbound FIN acknowledgment from outbound peer FIN: Xray's outbound FIN tends to arrive about two seconds after the client FIN, while Chimera's is immediate; the live test now permits a four-second observation window and asserts both actions. The vendor half-close regression also confirms outbound application writes after inbound FIN/EOF. A follow-up pinned Xray 26.9.9 test of an established connection confirms that a fragmented RST+ACK with malformed MSS or unknown option lengths releases the old TCP session, suppresses duplicate application data on retransmit and permits a new SYN using the same four-tuple. Chimera now restricts the additional malformed-option normalization to opt-in Xray-TUN RST+ACK. A later fixed-Xray 26.9.9 probe additionally verifies that a far-out-of-window RST+ACK does not terminate an active flow (later payloads still echo), and that malformed-option **bare RST** releases the tuple and allows a new SYN, matching Xray after opt-in normalization of exact flag `0x04`. Default parsing and original checksum validation stay unchanged. A subsequent pinned-Xray active-connection probe additionally finds that IPv6 fragmented RST at TCP sequence RCV.NXT-1 must leave the connection alive even with trailing RST bytes, while RCV.NXT+1 resets it. Chimera's opt-in reassembled RST normalizer now validates the original checksum before removing trailing RST data to match that state behavior. A residual Challenge ACK difference remains: Chimera ACKs the RCV.NXT-1 case; pinned Xray does not. Repeated-RST controls establish that Chimera suppresses a quick duplicate ACK, then sends one again after about 1.12 seconds even if the RST carries no TCP data; pinned Xray emits no ACK at any of those points. Both preserve the TCP session. A vendored regression additionally checks that an original-checksum-invalid in-window RST cannot become effective after option normalization. A separate established-flow pure ACK comparison verifies both implementations respond to ACK segments with sequence RCV.NXT-1 or far beyond the window, and neither responds to RCV.NXT+1; both preserve data echo. For an ACK number 64 bytes past the server's sent range, Chimera emits an ACK but pinned Xray does not. An opt-in/default netstack regression pins the local reply and TCP stream continuity; production output-ACK filtering has not been added. A real-TUN zero receive-window test also verifies that both Chimera and pinned Xray ACK fragmented input while holding back full outbound Echo data, emit one-byte TCP window probes and recover complete data plus a second new payload after a fragmented nonzero window update. Chimera probes at the first unacknowledged server byte, whereas pinned Xray probes one sequence byte before it; exact persist timer/retry parity is not claimed. Both default and opt-in netstacks have a window-update buffering regression. A follow-up loss test drops the trailing fragment of the first nonzero TCP window update and verifies continuing one-byte probes, then resends the entire update under a fresh IPv6 fragment ID. The first ACK for the recovered Echo is deliberately withheld: both TUN implementations retransmit identical TCP data at the same sequence, the raw client discards the duplicate and then continues with fresh Echo data. Both extension-chain layouts pass for Chimera and Xray; the vendored regression also covers incomplete update reassembly. A longer persist control now keeps the two-Destination-Options TCP connection at zero window for roughly 14 seconds. Chimera sends one-byte probes with roughly 2- and 4-second backoff; pinned Xray probes at approximately 0.4, 0.8, 1.6, 3.2 and 6.4-second intervals. Both still recover the exact buffered Echo and send subsequent data. Withholding the first recovered data ACK exposes a significant but nonfatal timeout difference: Chimera retransmits about 1 second after reopening; pinned Xray does so about 12.8 seconds after reopening. A 4.5-second deadline is therefore not a valid general assertion of Xray retransmission failure after an extended persist state; the dedicated longer control waits for the actual duplicate segment and checks its bytes. The local regression also holds an incomplete update for 3.4 seconds before completing it. A dedicated scaled-window control now offers Window Scale 3 in TCP SYN and validates the returned Window Scale option (Chimera advertises receive shift 3; pinned Xray advertises receive shift 8). Both correctly apply the *client's* WS=3 to its receive-window field of 1, sending exactly 8 bytes and holding the remainder until a full window update; the recovered Echo and next message pass. The Vendor test now exercises scaled and unscaled modes on both netstack constructors. The follow-up valid-SYN option matrix also tests WS=0 and WS=1 alongside WS=3 (raw advertised window field 1 permits exactly 1, 2 or 8 bytes). Its WS=1 SYN is deliberately reassembled from out-of-order IPv6 fragments whose first fragment holds just eight TCP header bytes, with valid MSS=1280, SACK-Permitted, Window Scale and Timestamp options. Chimera/smoltcp negotiates MSS/SACK/WS but omits Timestamp; pinned Xray also negotiates Timestamp. The raw client correctly continues with TS only if mutually negotiated and verifies complete Echo recovery plus a second message. The Vendor integration regression checks fragmented compound SYN WS shifts 0/1/7/14 and actual TCP application data in default and Xray-opt-in modes. An additional **receiver-side SACK loss/reorder** probe sends later TCP data first in reverse-arriving IPv6 fragments while withholding its five-byte predecessor; after negotiated SACK-Permitted, both Chimera and pinned Xray keep the cumulative ACK at the gap and report the exact received tail via a SACK block. Without SACK permission, neither emits SACK blocks. All **4/4** flows per implementation recover the full ordered Echo once the missing bytes arrive and then echo a second request. The default/opt-in vendor test also checks that a late duplicate of the SACKed data is not redelivered to the application. A separate **sender-side SACK** flow test then simulates losing the
second of several server-to-client TCP segments while selectively
reporting a later segment through genuine TCP SACK option bytes.
Both Chimera and pinned Xray recover the missing segment with valid
identical data, ACK the actually received contiguous 2100-byte Echo
and continue with new data, in SACK-on and SACK-off controls
(**2/2 per implementation**). The vendored regression exercises
default and opt-in modes, too. The next **two-hole sender SACK**
control extends this to a 3500-byte Echo with two nonadjacent
emulated missing TCP segments. After reporting two genuinely
observed later segments in an RFC-valid two-block SACK option,
the client only cumulatively ACKs through the first repaired gap
and waits for the second missing segment's exact retransmission.
Both Chimera and pinned Xray pass all **4/4 sender cases**
(single/double hole, SACK on/off), recover every original byte
and continue with new application data; an additional vendored
regression checks both constructor modes and SYN SACK settings.
This is deterministic receive-loss emulation, not a real network
congestion test. It does not prove that smoltcp matches gVisor's
optimized sender SACK scoreboard, Timestamp PAWS, long persist
timers or throughput at large scaled windows. A further reneging
probe reports the actual receipt of an out-of-order TCP segment
through SACK, then discards that segment from the synthetic
receiver and stops reporting SACK. Both TUN stacks eventually
retransmit the formerly SACKed bytes and deliver the exact
original 2100-byte Echo plus a second application payload.
A separate genuine DSACK probe delays ACK until *two identical
copies* of an echoed segment are actually observed, then sends
the appropriate below-cumulative-ACK SACK block and requires a
fresh Echo over the same TCP connection. Both implementations
pass these two live cases; the vendored default and Xray-opt-in
constructors also exercise reneging and DSACK with real bytes.
This does not prove optimized scoreboard parity, multi-hole
reneging under memory pressure, DSACK-driven congestion
control or receiver-generated DSACK parity. A separate
Timestamp/old-sequence replay matrix offers `TSval=40000`
in the SYN, validates the SYN-ACK, then tests a stale timestamp
on a **new TCP sequence**, followed by an old TCP-sequence replay
under a fresh IPv6 fragment ID and fresh subsequent data.
**Pinned Xray 26.9.9 negotiates Timestamp yet accepted old
TSval=40001 after valid TSval=41000** in the two measured
established-connection layouts; this is not strict PAWS age
rejection. Chimera's current smoltcp listener **declines
Timestamp**, so the analogous packets contain no unnegotiated
TCP Timestamp option and prove only TCP sequence replay
suppression, not PAWS. Both implementations reject duplicate
application Echo delivery and remain usable. The vendored
default/opt-in regression covers both fragment-chain layouts
and explicitly checks the declined Timestamp negotiation.
The 14.13 follow-up adds two dedicated TCP Timestamp-wrap sessions,
using SYN TSval `0xfffffff0`, in-order data TSval
`0xfffffff8 -> 0x00000008`, and deliberately omitted
Timestamp options on new-sequence data after negotiation.
**Pinned Xray 26.9.9 both negotiates Timestamp and accepts
the wrapped new-sequence data and the subsequent no-TS data**;
its observed server-data TSecr sequence was
`[0xfffffff8, 8, 8, 0x38]`, confirming that omitted
Timestamp left the recorded peer timestamp at 8 until
later valid data. Chimera's current listener declines
Timestamp, so its plain-TCP path verifies byte-exact
recovery, duplicate TCP-sequence suppression and fresh
continuation, not PAWS processing. The eight-case
Vendor regression (default/Xray-opt-in, one/two IPv6
chains and normal/near-wrap SYN TSval) also injects
one anomalous unnegotiated Timestamp option and verifies
correct data or valid retransmission recovery.
True long-lived TSval rollover, strict PAWS timestamp
age enforcement, timestamp expiry and true Xray server-side
TIME_WAIT remain unverified. The 14.14 active-close fixture
adds a special TCP Echo marker that causes the destination
socket to close immediately *after* its reply. In both
one/two IPv6 Destination Options fragment layouts,
Chimera forwards server-first FIN, completes the subsequent
client FIN exchange, and accepts a same-four-tuple SYN
with a strictly higher client ISN and a fresh exact Echo.
Pinned Xray 26.9.9 forwards the Echo but **does not
forward a server-first FIN within the same 3.2-second
window**; its raw client then actively closes, receives
server FIN/ACK, and successfully starts a fresh Echo
using the original four-tuple. Those are **different TCP
close-state directions**, so the Xray fallback must
not be reported as a tested gVisor TIME_WAIT/PAWS path.
Both versions tolerate a duplicate old FIN **and a replay
of old application bytes at their original TCP sequence**
using fresh IPv6 fragment IDs without emitting old
application data. The live test requires the same-tuple
higher-ISN SYN to receive a real SYN-ACK and new byte-exact
Echo; this is a hard regression assertion, not only logged
diagnostics. The default/Xray-opt-in vendored regression
covers the server-first FIN/TIME_WAIT sequence,
duplicate FIN and four-tuple reopening in both
fragment-chain layouts. In the 14.15 follow-up the target is instead instructed
to `shutdown(SHUT_WR)` **after echoing** while keeping the
read half open for a bounded interval. This makes
downstream TCP EOF explicit and independent of a full
target-socket close. For both one/two-Destination-Options
fragment layouts, Chimera again sends TUN-side FIN
first, but fixed Xray 26.9.9 **does not** within the
3.2-second window even with this explicit shutdown
(**4/4 live close-trigger/layout cases per TUN**, including
the retained full-close controls). The client-first
fallback still completes FIN/ACK, discards duplicate
old FIN and application payload, and reconnects the
same four-tuple with a new ISN and exact new Echo.
The separate vendored regression now runs **eight**
default/Xray-compatible constructor × one/two
fragment layouts × server-first/client-first FIN
cases, verifying stream read EOF and the ability to
write after client FIN in the client-first path.
The Xray TUN/Freedom dispatch path buffers/copies
both directions; target EOF alone does not establish
that it has invoked the underlying gVisor
`gonet.TCPConn.CloseWrite()`. Genuine Xray server
TIME_WAIT expiry, RST assassination, PAWS and
timer refresh remain unverified.

The 14.16 follow-up isolates the session-owner termination
path: the unchanged full normal Xray smoke ends first,
then a second pinned-Xray-only process starts with
test-only `policy.levels[0].connIdle=2`. A dedicated
target marker can **hold its TCP socket fully open**;
close, write-half-close and hold-open × one/two IPv6
fragment-chain probes all still needed **client-first
FIN** under this shorter idle configuration (six flows).
The second instance also routes only TCP port 39647 to
Xray's immediate no-response `blackhole` outbound.
Here the pinned TUN handler's deferred gVisor socket
close **does** produce genuine **server-FIRST-FIN**:
two raw TCP handshakes observed correct final client
FIN ACKs and repeat ACKs to **duplicate final FINs**,
which is the pinned gVisor TIME_WAIT branch's
distinctive behavior. A same-four-tuple SYN with
a higher ISN is **also checked separately**: in the
initial Xray Blackhole observation, the peer did
**not** return a new SYN-ACK within 1.5 seconds.
Therefore this no-response outbound experiment
must not claim immediate four-tuple reuse, even
though it reached server-FIRST-FIN and a genuine
TIME_WAIT-like duplicate-FIN acknowledgment.
The external Xray version and source commit remain
unchanged; this separate routing/policy probe is
not a production Chimera feature claim.
Timestamp/PAWS within TIME_WAIT,
RST assassination and actual TIME_WAIT expiry are
still unverified. Active TCP resets, other flag combinations, additional offset/payload combinations, general option negotiation and extension-header families remain unverified. Other invalid extension-header lengths, named semantic options, multicast handling, other extension-header types and ordering combinations remain unverified. The same live probe sends a 1500-byte IPv4 DF UDP packet and a 1500-byte IPv6 UDP packet through a 1400-byte TUN, then confirms both Chimera and pinned Xray 26.9.9 return the matching IPv4 Fragmentation Needed and IPv6 Packet Too Big errors with advertised MTU 1400. This is Linux routed-TUN evidence at MTU 1400; other MTUs, downstream-learned PMTU changes, ICMP filtering, and physical-network behavior remain unverified. A downstream-error probe sends 1400-byte IPv4/IPv6 UDP through each TUN to a fixture that returns Fragmentation Needed/Packet Too Big with MTU 1280; packet capture confirms both errors reach the server egress interface. Neither Chimera nor pinned Xray returns a matching PTB or UDP reply to the TUN client. Chimera's unconnected UDP session logs no send/receive error for these probes; a direct unconnected UDP control likewise reports no default `POLLERR` or later-send error, while `IP_RECVERR`/`IPV6_RECVERR` plus `MSG_ERRQUEUE` returns the expected ICMP type/code and MTU 1280. Direct error-queue inspection is verified only for this Linux namespace; other MTUs/topologies remain unverified. The separate optional Chimera `tun-gateway` feature creates a Linux L3 TUN using the configured IPv4 interface address and pipes IPv4/IPv6 packets through the vendored Chimera_Client `clash-netstack/` (`watfaq-netstack`) snapshot; Chimera-only `tunGateway.mtu` defaults to 1500 and accepts 1280–9000; optional `tunGateway.ipv6Address` configures the local IPv6 address. Optional `routes`, `routeFrom` and `routeInputInterface` install local destination routes in a dedicated table and rules matching forwarded Office sources plus their ingress device; defaults remain unchanged, default routes are rejected, and upstream LAN routers/firewall/NAT remain deployment-managed. `scripts/test_tun_gateway_managed_routes_netns.sh` verifies IPv4/IPv6 TCP/UDP echo through managed TUN routes, confirms Server-local IPv4/IPv6 TCP/UDP sockets bound to Office-prefix sources still reach the LAN service, checks both `main` tables stay unchanged, and covers shutdown cleanup, rule-priority rollback, and rejection/preservation of a pre-populated route table. This is Chimera site-gateway behavior, not Xray TUN schema compatibility. TCP enters the existing Dokodemo stream dispatcher, while UDP reuses Dokodemo's outbound selector and bounded session relay. Active UDP flows pin the selected outbound to their worker channel through a live routing-table update; new tuples use the new table, and idle worker cleanup releases the pin. A paused-time relay regression covers this lifecycle locally, not Xray TUN interoperability. A separate library memory-TUN test routes UDP to Reverse while its Portal has no active worker and confirms the configured Freedom target receives nothing; after Bridge attachment, the same source/target tuple echoes, and shutdown cancels the active relay and clears its task registration. A focused in-memory TUN-forwarder test also repeats 32 same-tuple Reverse UDP session expiries over the Hub/Edge Mux path with a 250 ms test-only idle timeout, checking that the relay owner returns from one active task to zero before each re-admission; this is lifecycle coverage, not sustained live-device load. A dedicated `bash scripts/test_tun_gateway_netns.sh --reverse-offline-only` probe uses a live Linux system TUN and Chimera Hub/Edge: after stopping the only Edge Bridge, new TCP receives no echo and its marker does not reach the Edge LAN; UDP likewise receives no reply or LAN marker. After Bridge reattachment, a new TCP connection and the same UDP socket/source port/Overlay target both recover. This is Chimera-to-Chimera namespace evidence. Separately, `XRAY_BIN=./xray bash scripts/test_tun_gateway_xray_edge_netns.sh --xray-bridge-offline-only` verifies a fixed Xray 26.9.9 TLS Reverse Bridge outage over the live TUN→Chimera Portal path: the offline UDP packet receives no reply or Edge-LAN marker, and the same socket/source port/Overlay target recovers after reattachment. This does not establish Xray 26.9.9 TUN traffic interop, UDP sniffed-domain routing, non-Echo ICMP, or other Bridge transports. `bash scripts/test_tun_gateway_netns.sh --hub-policy-only` also exercises the real TUN → Hub `RoutingService.AddRule` path: an authenticated TCP/UDP `/24` deny leaves the existing TCP stream and UDP source/target tuple usable, while a new TCP connection, a changed UDP target on the existing socket and the original target from a fresh UDP source do not reach Edge. By default the TUN scenario uses a local protobuf client with the Xray wire schema; `XRAY_BIN=./xray bash scripts/test_tun_gateway_netns.sh --hub-policy-only` instead runs the pinned Xray 26.9.9 `api adrules` JSON client against the live Hub and checks rule publication with `api lsrules` before resuming Office TUN traffic. Both paths verify that an existing TCP stream and UDP tuple remain active while new TCP/UDP flows are denied before Edge. This verifies the tested Hub management-to-TUN policy path, not Xray 26.9.9 TUN-client interop, UDP sniffed-domain routing, non-Echo ICMP, or physical-LAN routing. The full `TUN_GATEWAY_MTU=1280 bash scripts/test_tun_gateway_netns.sh` run passed: the live TUN and Office routes used MTU 1280; UDP iperf3 sent and received 375,600 bytes at 0% loss; a 4 MiB TCP echo was compared byte-for-byte at Office and Edge and completed after client write-half-close (4,194,328 bytes including its marker, SHA-256 `4b7d55b3179211492095a48e98d3e3175c48a0f4ba9e27b934cd15a10f7d3f99`). Hub recovery, three Edge-only restarts and TUN teardown also passed. TCP iperf3 is now a pass criterion: a Reverse Mux stale-route race that previously cut off its final control result is fixed, and the smoke requires a valid JSON result with nonzero sent and received bytes; five independent diagnostic runs passed after the fix, and the latest full MTU-1280 smoke sent 59,899,904 bytes and received 58,064,896 bytes (154.1 Mbit/s receiver rate). These are functional probe results, not a performance benchmark. The isolated `TUN_GATEWAY_STRESS_SECONDS=60 TUN_GATEWAY_STRESS_PARALLEL=4 bash scripts/test_tun_gateway_netns.sh --iperf-stress-only` run also sustained four TCP streams for 60 seconds (1,230,635,008 bytes sent, 1,222,639,616 received) and four UDP streams for 60 seconds at 5 Mbit/s per stream with 1200-byte payloads (150,004,800 bytes sent/received, 0.00% reported loss). The configured six-stream maximum also passed a 10-second live-TUN run with 0% UDP loss. Two independent Office client namespaces then passed concurrent 60-second runs with one TCP stream each (aggregate 1,199,439,872 bytes sent / 1,194,459,136 received) and one UDP stream each at 5 Mbit/s (75,002,400 bytes sent/received, 0.00% reported loss). These remain synthetic namespace tests, not production capacity evidence. The 60-second resource-sampled repeat observed process RSS peaks of 58,508 KiB (Gateway), 48,876 KiB (Hub) and 43,936 KiB (Edge) during TCP, and 59,312/49,308/44,976 KiB during UDP; per-thread CPU-time deltas are recorded in `SITE_TO_SITE_DESIGN.md`. These are synthetic namespace samples, not a physical-LAN or production-capacity qualification. The full Reverse path also passed at MTU 9000 with `TUN_GATEWAY_MTU=9000 bash scripts/test_tun_gateway_netns.sh`; the Office host route and both veth endpoints were set to jumbo MTU 9000, and TCP/UDP, 4 KiB Office-LAN UDP, idle expiry, fragment pressure, restarts and teardown passed. This verifies a disposable jumbo link, not PMTU behavior on physical MTU-1500 LANs. Before the held restart probes, the harness waits 62 seconds so its configured 8-session UDP table releases earlier test tuples through the normal 60-second idle timeout. Reverse UDP packets are capped at 8192 bytes: the exact boundary passes, 8193 bytes closes the current logical packet session, and a later valid datagram from the same source/target tuple opens a fresh Mux session and succeeds; larger datagrams are not fragmented across Mux frames. This 8192-byte ceiling matches fixed Xray v26.9.9 `common/mux/reader.go` `PacketReader.ReadMultiBuffer` rejecting packets above `common/buf.Size` (8192); `common/mux/writer.go` splits stream transfers but preserves packet transfers. Larger UDP datagrams are outside this Xray Mux path, not a missing fragmentation feature. This 8192-byte ceiling matches the fixed Xray v26.9.9 `common/mux/reader.go` `PacketReader.ReadMultiBuffer` check against `common/buf.Size`; `common/mux/writer.go` splits stream transfers but preserves each packet as one frame payload. Larger UDP datagrams are outside this Xray Mux path, rather than a missing fragmentation feature. In-memory packet tests verify Freedom echo, integrated TCP/UDP paths through Hub Reverse routing, Portal/Mux, Edge Overlay mapping/ACL and loopback LAN sockets, out-of-order reassembly of a 4 KiB UDP datagram before Reverse forwarding for IPv4 and IPv6, and rejection of truncated plus overlapping IPv4/IPv6 UDP fragments while later valid traffic still succeeds. The vendored reassembler unit test and Server MemoryTun service-adapter test also reject conflicting final-fragment lengths for both address families before Reverse dispatch, clear that partial set, and confirm valid traffic recovers with the same fragment ID. The IPv6 case also checks that the Reverse reply is emitted to the original IPv6 source tuple. A separate in-memory TUN integration sends UDP from the same client source port to two different Overlay target IPs on one destination port; the Edge maps them to two live loopback LAN addresses sharing that port, and each reply returns with the corresponding Overlay source. A two-site memory case selects separate Reverse tags for distinct Overlay prefixes and maps both Edge policies into one simulated LAN prefix. `scripts/test_tun_gateway_duplicate_lan_netns.sh` additionally verifies two live Edge Bridge processes in independent namespaces using the same LAN `/24`: real TUN/Hub routing sends TCP/UDP and 4 KiB UDP to the correct site-specific echo, and UDP replies preserve each Overlay tuple. Defaults cap 64 TCP connections and 256 UDP sessions (configured maxima 512/1024). The current single-site Linux namespace smoke sets the TCP cap to 8, holds eight Reverse TCP flows open, proves a ninth never reaches the Edge LAN, then closes the admitted flows and proves the permit is reusable; this is an admission/recovery check, not sustained device-load evidence. The latest smoke sets `maxUdpSessions` to 8, keeps direct plus IPv4/IPv6 Reverse baseline sessions active, then admits five more distinct UDP source tuples: two held TUN-local flows and three flows from two independent ordinary Office-LAN client namespaces. It verifies the ninth tuple is rejected before reaching the Edge and records the limit warning; after the capacity-recovery wait, one DNS UDP socket keeps the same source/target tuple through three cycles of 62 seconds of silence; each DNS A query reaches the Edge and receives the correct reply after the production idle timeout. Earlier `maxUdpSessions: 5` runs established the same admission/recovery behavior at a smaller limit. The extended single-site smoke holds an existing Reverse TCP flow open during Hub shutdown with `shutdown.gracePeriodSeconds: 1`, then verifies the TUN-side client observes EOF or reset within its 8-second read timeout. It also keeps one UDP socket open across a Hub restart, sends before and after reconnect from the same source tuple, and verifies the post-reconnect reply; new TCP/UDP flows also work after the Hub reconnects. A separate run keeps the Hub and TUN Gateway running while restarting only the Edge Bridge: new TCP flows recover. An earlier single-restart run did not observe the first same-tuple UDP datagram at the Edge, while the next and a stable follow-up packet succeeded. The latest smoke keeps the same UDP socket open through three sequential Edge-only restarts; each cycle sends a unique packet every 500 ms for up to 12 attempts (6 seconds), requires a reply with the expected Overlay source, then requires a stable follow-up reply. All three cycles passed; the final cycle recovered on attempt 6. This demonstrates bounded TCP close visibility and eventual same-tuple UDP recovery for these controlled restarts, not lossless continuity or zero UDP loss. An in-memory Hub Reverse→Edge TUN-forwarder integration expires and recreates the same UDP source/target flow three times with `maxUdpSessions=1`; every echo restores the Overlay source and the tracked task count returns to zero. This uses a test-only 250 ms idle timeout; the production default remains 60 seconds. It is accelerated expiry/reuse evidence, not sustained device-load or long-run session churn. The TUN service has cooperative cancellation, awaits its outer task, and an in-memory device-drop test; Linux startup-failure regressions confirm that a bound SOCKS listener is released both when TUN creation fails and when IPv6 netlink address assignment fails after device creation; the latter also confirms the TUN device is removed. Namespace smokes verify the single-site IPv4/IPv6 TUN→Office VLESS→Hub Reverse→Edge→veth-connected LAN namespace path, including IPv4/IPv6 TCP and UDP, 4 KiB UDP across MTU 1500, IPv6 Overlay-to-LAN mapping, Overlay UDP source restoration and SIGTERM device removal. The single-site smoke verifies two separate ordinary Office-LAN hosts (no proxy client) routing Overlay traffic through the Gateway: one host covers IPv4/IPv6 TCP, UDP and 4 KiB UDP, while both independent source IPs concurrently open UDP sessions through the full Reverse-to-LAN path. The latest namespace run additionally has that same ordinary client UDP socket send to Overlay `10.44.0.20` and `10.44.0.21` on shared port 39642; Edge maps them to separate live LAN addresses `198.18.0.20` and `.21`, and replies retain the respective Overlay source. After the existing 62-second UDP idle-expiry interval, the same full path sends an exact UDP DNS A query for `example.test` to Overlay `10.44.0.53:53` and verifies the `192.0.2.53` answer and restored source tuple; Edge applies explicit UDP/53 `siteToSite` and Freedom allow rules. This exercises the packet gateway and policy path with a deterministic LAN fixture, not recursive DNS, DNS interception, resolver availability, or broader record types. The two-host UDP test starts both namespaces concurrently; one client opens two source-port sessions and the other opens a session from a separate source IP, with each reply and Edge-side marker checked. The routed client runs UDP `iperf3` to Overlay `10.44.0.20:5201`; Edge explicitly allows the mapped UDP endpoint, and the 1 Mbit/s, 1200-byte, 3-second probe sent and received 375,600 bytes with 0% loss. TCP uses a deterministic 4 MiB echo with client write-half-close; Office and Edge compare all 4,194,328 bytes including the marker. An intermittent TCP iperf3 control-result EOF was fixed by isolating stale logical-session send failures to their Mux session; the full smoke now requires valid nonzero TCP iperf3 JSON. Its throughput figure is a functional probe, not a benchmark. Chimera-to-Chimera half-close is not claimed interoperable with Xray. These are single-run namespace functionality checks, not sustained performance evidence. This exposed oversized server-originated UDP packets, so the vendored stack now source-fragments IPv4 and IPv6 UDP packets to the TUN MTU and reserves capacity for the whole fragment batch atomically; crate tests cover reassembly and full-queue drop. The smoke configures routes/forwarding only inside disposable namespaces; production physical LANs and route policy remain unverified. `bash scripts/test_tun_gateway_xray_edge_netns.sh` additionally verifies an ordinary routed dual-stack Office LAN host (no proxy client) across Chimera TUN → Hub VLESS Reverse → Xray 26.9.9 Edge Bridge → separate LAN echo for IPv4/IPv6 TCP, UDP and 4 KiB UDP. The fixture uses the same Overlay and LAN destination prefix; it does not verify Xray 26.9.9 TUN-client interop, UDP sniffed-domain routing, non-Echo ICMP, `autoSystemRoutingTable`, and `autoOutboundsInterface` support or Edge-side prefix translation. The single-site Linux smoke injects 65 incomplete IPv4 and separately 65 incomplete IPv6 UDP fragment sets through the real TUN. For both families the oldest set is evicted at the 64-set cap, while IDs 64 through 1 complete end to end with the expected Overlay source tuple. The same full Linux smoke also rejects IPv4/IPv6 fragment sets with conflicting final lengths before Edge dispatch, then confirms a valid datagram recovers with the same IP fragment ID. Paused-time unit tests separately verify idle fragment expiry. Broader malformed/overlapping fragment variants, sustained live-device reassembly pressure, Xray 26.9.9 TUN-client interop, UDP sniffed-domain routing, non-Echo ICMP, and mapped Xray Edge targets remain unverified; fixed Xray Edge dual-stack passthrough is verified by the namespace test above. The latest run uses the `vless-reverse-tls` build and verifies TCP/TLS with explicit SAN trust roots for both Office VLESS Gateway → Hub Portal and Xray Edge Bridge → Hub Portal. It restarts the TLS Hub and confirms Xray Bridge reattachment plus new Office TCP/UDP recovery, then restarts only the TLS Xray Edge while Hub/Gateway stay alive and confirms a new Portal worker attachment plus new Office IPv4/IPv6 TCP/UDP recovery. A wrong Office TLS SNI also blocks IPv4/IPv6 TCP/UDP before the live Edge LAN, and restoring the valid SNI restores forwarding. The certificate/key under `scripts/fixtures/` are test-only; other Reverse transport/security combinations and production certificates remain unverified. Server awaits the vendored netstack TCP engine during shutdown, covered by the TUN cancellation test and upstream netstack shutdown tests. The vendored netstack snapshot bounds active fragment sets to 64 per reassembler and expires entries older than 30 seconds with a one-second scan while state is active; empty reassemblers do not schedule expiry wakeups. Paused-time tests cover idle cleanup in UDP and TCP/ICMP consumers. The live IPv4 and IPv6 UDP boundary probes each admit 64 of 65 sets and verify retained datagrams end to end. A 60-second four-stream namespace run now records sampled process CPU/RSS (details in `SITE_TO_SITE_DESIGN.md`); production load and resource bounds remain unverified. This does not claim Xray TUN compatibility or a complete production site gateway. See [`SITE_TO_SITE_DESIGN.md`](../../SITE_TO_SITE_DESIGN.md). |
| WireGuard inbound | Linux system-TUN runtime slice is implemented behind the `wireguard` feature; decrypted packets use host IP routing after TUN injection, so forwarding/NAT and a peer-covering `address` prefix are deployment prerequisites. An empty peer `allowedIPs` list permits handshake but authorizes no IP packet and creates no destination route (runtime unit-tested). The current Xray `xray.proxy.wireguard.PeerConfig` UserManager account supports live AddUser/RemoveUser/GetUsers/GetCount without listener restart; exact email deletion is idempotent, and re-adding a public key replaces that peer (locally unit-tested). No versioned Xray gRPC interoperability test has been run. Routing/statistics parity, IPv6-only devices, `noKernelTun`, and non-Linux support remain unverified or unsupported. |
| VLESS default outbound | The release and main reference servers and Chimera can forward through a default Freedom without a tag. Multiple anonymous outbounds survive Reverse registration and withdrawal. HandlerService lists them first and rejects removal by empty tag. Both official CLIs can add plain Freedom handlers. Named additions must remain unique. Non-default Freedom sender settings remain unsupported. |
| VLESS Reverse Portal, account lifecycle | Linux IPv4 loopback with official Xray 26.12.22. Verified two independent RAW bridges, removal of one with a live session, survival of the other, last-holder deletion, a dormant account with a conflicting tag, removal and reuse of an endpoint tag, and Mux user traffic counters. Verified TCP echo via Vision over TLS, REALITY and native VLESS Encryption. The server continues to reject a static conflict at config time. See [server semantics](../../chimera_server_lib/src/config/README.md#vless-reverse-on-the-server). |
| VLESS Reverse | **TCP RAW/TLS/REALITY/WebSocket/XHTTP-TLS + UDP RAW roles: Partial / verified with fixed Xray.** Reverse account metadata (`reverse = 7`), command `0x04`, Xray Mux/control wire, Portal registry/routing, bounded client/server Mux workers, ACTIVE/DRAIN control, DokodemoDoor fixed-port routing, ordinary Reverse UDP packet sessions, and Hub-side VLESS UDP/XUDP routing to Reverse are implemented. Fixed Xray-core `v26.9.9` interoperability passes in both directions for RAW/TLS TCP, RAW Reverse UDP, plain WebSocket/TCP (no TLS or early data), and XHTTP TLS/H2 `auto`, `stream-up`, and `packet-up`: Xray Bridge -> Chimera Portal and Chimera Bridge -> Xray Portal. REALITY/TCP is verified in both directions: Xray Bridge -> Chimera Portal (including wrong-shortId denial before target dispatch) and Chimera Bridge -> Xray Portal (including wrong-shortId denial, TCP echo, and Bridge reconnect after Portal restart). The optional Bridge `settings.reverse.maxActiveSessions` cap is a Chimera-only local resource policy (omitted means unlimited) and is not an Xray interoperability claim. The Chimera client advertises X25519MLKEM768 plus X25519 fallback, as required by the pinned Xray server baseline. RAW acceptance additionally covers a 256 KiB stream, four concurrent TCP sessions, and Xray Mux `END` closing the whole logical session in both role directions. The Xray Bridge -> Chimera Portal RAW case also proves that a validly formed but unconfigured UUID does not create a usable Reverse worker or dial the target, leaves the Chimera listener healthy, and can be followed by successful authentication on the same listener. In this TLS/H2 context, Xray `auto` selects packet-up. For XHTTP/TLS H3, see the [2026-12-25 Reverse retest](#reverse-xhttp-retest-on-2026-12-25) for corrected ALPN coverage and an H2 limitation with Xray 26.12.22. Explicit packet-up tests cover custom header sequence placement, header payload chunks, and `uplinkChunkSize`; header/cookie payload placement and GET are accepted only with explicit `mode: "packet-up"`, matching Xray config validation. Stream-up tests cover authority/`host` vs TLS SNI, path query, custom headers, session header placement, reconnect, and `xPaddingObfsMode` query-in-header/tokenish; they also verify transport-level trusted `X-Forwarded-For` does not replace the logical Reverse source passed to Chimera/PROXY protocol. Local regressions cover metadata/padding placements, session sequence/data headers/cookies, and custom config fields. Reverse sniffing is fixed-Xray-verified over RAW for HTTP Host, TLS SNI, routeOnly, domainsExcluded, and ipsExcluded. Bridge email/level routing context, UUID policy identity, traffic accounting, PROXY protocol, and AddUser/RemoveUser behavior have fixed-Xray interoperability or local regression coverage. `metadataOnly` and FakeDNS remain fail-closed. The fixed Xray 26.9.9 suite also passes the default cone-mode SOCKS UDP → VLESS outbound → Chimera VLESS inbound → Hub Reverse → local UDP echo path. The same Xray SOCKS UDP association sends to two distinct targets and receives replies with the matching source IP/port. GlobalID attach/detach state stays inside the Hub session owner; Reverse Mux retains standard source/local metadata and no private GlobalID wire is added. A local Hub GlobalID detach/reattach integration test traverses the Reverse Portal and Edge Mux, reuses the same Edge UDP socket, and delivers the response to the new attachment. A separate Xray 26.9.9 RAW/TCP test force-closes the client-to-Hub VLESS TCP connection, confirms that the same SOCKS UDP association reconnects and reattaches GlobalID, then switches targets and checks the reply source. Fixed Xray 26.9.9 TLS Bridge IPv4/IPv6 TCP no-worker fail-closed and recovery, plus IPv4/IPv6 UDP no-worker drop and same-socket/source-port/target recovery, are verified in the scoped live-TUN topology. A separate RAW/TCP loopback case starts an Xray SOCKS UDP client before any Bridge worker: the target receives no packet, then the unchanged SOCKS association/client UDP socket recovers after a Bridge attaches and again after 65 seconds of silence beyond the Server default 60-second UDP worker idle timeout. Other transports and timeout settings, broader authentication/replay/malformed-frame scenarios, and other protocol/security combinations remain unverified. The separate TUN row records the exact live Linux tests and their limits. A separate real TCP listener test sends authenticated Reverse-only command `0xff` with a valid target to Chimera and fixed Xray 26.9.9: both close without dialing the target, then accept a valid VLESS TCP request on the same listener. An expanded fixed-Xray 26.9.9 local TCP/RAW control-path test confirms a Portal with no Bridge cannot reach the target; it establishes two simultaneous Bridge control sessions, stops one and verifies the survivor serves three new TCP echo sessions, then stops the last Bridge, confirms requests remain fail-closed without direct fallback, confirms the Portal VLESS listener remains available, reconnects a Bridge and verifies echo recovery. This TCP case covers controlled loopback process exits, not physical-network instability, concurrent failure races, or other platforms; the no-worker cases above are limited to their stated topologies and address families. No broader Reverse compatibility claim is made until the remaining Batch J items close. `stream-one`, xmux, `downloadSettings`, H1, WebSocket early data, HTTPUpgrade/gRPC, and broader transport/security combinations remain pending or unverified. See [`VLESS_REVERSE_DESIGN.md`](../../VLESS_REVERSE_DESIGN.md). |
| Reverse Hub Overlay ingress authorization (native routing) | Partial: ordered Xray-shaped routing rules can match the authenticated VLESS user, inbound tag, original Overlay CIDR, network and port, then use a blackhole outbound as the protected-prefix default deny. A fixed Xray 26.9.9 client test verifies RAW/TCP, TLS/TCP, WebSocket/TLS, XHTTP/TLS H2 `packet-up`, `stream-up`, and `auto`, plus H3 `packet-up`, `stream-up`, and `auto` Hub inbounds (TLS clients pin the ephemeral test certificate) for SOCKS TCP and SOCKS UDP requests (VLESS UDP commands carried over each configured transport) across two protected IPv4 `/24` prefixes and one IPv6 `/64`; one SOCKS UDP association reaches all four targets. Wrong-user and disallowed-port probes are denied before Edge dispatch, whose policies deliberately allow the probes; unregistered H3 UUIDs in `packet-up`, `stream-up`, and `auto` also produce no TCP/UDP target traffic. `bash scripts/test_hub_overlay_ipv6_xray_netns.sh` requires IPv6 loopback in a disposable Linux namespace. In the same live topology, `RoutingService.AddRule` replaces Hub policy using the pinned Xray `IPRule.custom`/`CIDRRule` wire schema, a changed IPv4 allowlist and an IPv6 `/64` allow take effect on new TCP/UDP sessions, and `RemoveRule` revokes that IPv6 allow before Edge; `ListRule` reflects installed tags; AddRule allow/revoke behavior is exercised over RAW, TLS, WebSocket/TLS, all three XHTTP/TLS H2 and H3 modes, and REALITY/TCP client links. A TCP connection selected before rule removal continues, while a new TCP connection is denied. Existing UDP associations continue to their selected target; new associations and a different target sent on an existing association are denied after revocation. A pinned Xray 26.9.9 server/client comparison confirms active-session continuity and fresh-association denial over RAW VLESS with a live RoutingService.RemoveRule. A standalone fixed-byte unit fixture checks the reference wire nesting. The separate namespace smoke `bash scripts/test_tun_gateway_netns.sh --hub-policy-only` verifies authorized IPv4/IPv6 TCP/UDP from an ordinary Office-LAN host through a real Chimera TUN, denies TCP/UDP port 39647 on both families before explicitly permitted Edge targets, allows a second registered identity only its configured IPv4 target, then denies another registered unauthorized identity. Additional IPv6 prefixes, REALITY options beyond the tested TCP settings, XHTTP settings beyond H2/H3 packet-up/stream-up/auto, WebSocket variants beyond the tested TLS path, and other security combinations, custom GeoIP file-backed rules, balancer mutation and other dynamic policy shapes remain unverified. |
| Reverse site-to-site Edge policy (Chimera extension) | The simplified VLESS outbound `reverse.siteToSite` config compiles bounded, same-family/equal-length non-overlapping prefix maps and explicit TCP/UDP IP/port allow rules. The Bridge maps Overlay targets before real TCP/UDP socket dispatch, denies unmatched/hostname targets, and maps UDP response sources back to the Overlay. Active HTTP/TLS `sniffing.destOverride` is rejected with this policy unless `routeOnly: true`, because a destination rewrite after ACL evaluation could escape the mapped-target check. Unit tests cover IPv4/IPv6 mapping and deny cases; local loopback Reverse Mux tests cover actual TCP/UDP socket dispatch and UDP source restoration. In-memory TUN tests cross Hub Reverse routing, Portal/Mux, Edge mapping/ACL and loopback LAN services for TCP/UDP. A repeatable two-site Linux namespace test runs separate Edge Bridge processes against the same IPv4 `/24` and IPv6 `/64` LAN prefixes, proving Hub selection by distinct Overlay prefixes and correct site-specific dual-stack TCP/UDP replies, including 4 KiB UDP. That test also keeps real IPv4/IPv6 LAN listeners on TCP 39643 and UDP 39644 while each Chimera Edge `siteToSite` ACL allows only 39641–39642; dual-stack TUN probes for the denied ports reach neither site's listeners while underlying Freedom rules allow those ports, isolating the tested deny to the Chimera site policy. This map/ACL remains a Chimera extension separate from partial Freedom `finalRules` and does not implement Xray `prefixRedirect`. Fixed Xray 26.9.9 Edge Bridge passthrough is verified without mapping when Overlay and LAN targets are identical; the same namespace test confirms Xray `finalRules` allow the configured IPv4/IPv6 TCP/UDP ports and keep live listeners on unallowed ports untouched. Physical-LAN interoperability, production route policy and Xray Edge prefix translation remain unverified. |
| VLESS Reverse TCP half-close (Chimera extension) | Chimera peers use reserved Mux option bit `0x04` on `END` to close one TCP direction while preserving the response direction; the Portal/Bridge session is released after both halves close. The Xray `v26.9.9` reference treats `END` without this bit as a full session close and ignores the extension bit if received, retaining full-close behavior. Chimera does set the bit on directional FIN, so byte-identical Xray half-close interoperability is not claimed. Portal and Bridge regressions plus the real TUN/Reverse 4 MiB byte-verified echo with client half-close pass; The real TUN smoke now verifies TCP iperf3 control-result completion after the Bridge stale-session race fix; the 0x04 half-close remains a Chimera extension and is not claimed interoperable with Xray. |

#### Reverse XHTTP retest on 2026-12-25

The initial Linux loopback run with Xray 26.12.22 passed 34 of 37
`vless_reverse_xray_e2e` cases. All 37 passed on 2026-12-26 after the
Bridge fixes below. Set `XRAY_BIN` to the executable to reproduce this run.
If neither that file nor the workspace executable is available, optional
cases can return early.

- The earlier Chimera Bridge → Xray Portal H3 cases had selected `h2` on both
  ends. The corrected tests allocate a UDP port and negotiate `h3`. All seven
  H3 cases passed, including `packet-up`, `stream-up` and `auto` in both
  directions and an Xray-to-Xray `packet-up` baseline. For forced Portal
  restarts the test Portal negotiates a 5 s QUIC idle timeout. Separate H3
  `stream-up` probes recovered in about 6 s with that setting and 32 s with
  defaults. Production timeouts are unchanged.
- Chimera Bridge → Xray Portal H2 `stream-up` now passes the plain,
  obfuscated and forwarded-source cases with the original 12 s readiness
  budget. The Bridge still requires HTTP 200 on the download. It submits
  the upload and can send VLESS data while the Portal buffers the upload
  response until its first padding write. A rejected or reset upload
  surfaces as an I/O error on the stream. Xray's
  [OpenStream](https://github.com/XTLS/Xray-core/blob/v26.12.22/transport/internet/splithttp/client.go#L51-L104)
  also starts sending without waiting for the upload response.
  With `scStreamUpServerSecs` fixed at 20 seconds, median time to first
  echo over three Linux loopback trials was 22.109 s on `2b5f07f`, 2.109 s
  on the patched Release build and 2.107 s on the official Xray Bridge.
  The 100 ms probe interval limits precision. These are readiness times.
- Reverse TCP now reads target responses during a blocked target write
  and continues target writes during a blocked Mux send. Both directions
  share a Bridge session. Local tests cover NEW and KEEP payloads
  with a four-byte target buffer, half-close followed by full END, target
  failure and cancellation with both directions blocked. The half-close
  flag remains a Chimera extension.

**Xray TUN TCP TIME-WAIT slice (2026-10-10):** a pinned Xray 26.9.9
Blackhole TCP/39647 oracle revealed a duplicate-FIN ACK and immediate
tuple-reuse gap. Chimera's Xray-opt-in vendored TCP listener now retains
smoltcp TIME-WAIT sockets, ACKs retransmitted FINs and defers same-four-
tuple SYN admission until its 10-second close timer finishes; the
ordinary Chimera `tun-gateway` behavior is unchanged. The in-memory
vendored regression covers four Xray/default × Drop/shutdown-close
combinations, with bounded 120 ms / 800 ms checks, and one real-time
10-second expiration/reopen case. Follow-up checksum-valid IPv6
fragmented RST testing found the original Chimera listener prematurely
accepted a new same-four-tuple SYN; the pinned Xray 26.9.9/gVisor
TIME-WAIT path did not. The Xray-only packet path now discards RST on
retained TIME-WAIT tuples after checksum verification, with an in-memory
regression; ordinary `tun-gateway` RST handling is unchanged. A bounded
32-connection short-flow test verifies unrelated SYN admission, eventual
TIME-WAIT expiry/reuse and listener shutdown. An additional opt-in,
ignored-by-default integration test exercises the 512-active-TCP-handle
limit: 512 SYNs are admitted, the 513th is refused, and capacity returns
after an established-state RST/stream release. Its unfilled buffers
mean it is **not** a sustained throughput, 512-TIME-WAIT, or peak-memory
stress test. A subsequent Xray-TUN-only Timestamp implementation enables
smoltcp's monotonic Timestamp generator (with a randomized per-process
offset) when the client SYN also offers Timestamp. The ordinary TUN
still declines Timestamp. Pinned Xray 26.9.9/gVisor's TIME-WAIT code
explicitly does not yet implement PAWS; its oracle accepts selected old
TSval and missing-Timestamp segments. Chimera now negotiates Timestamp
and accepts the same tested new-sequence cases without duplicating old
application data. A subsequent **Xray-only TSecr recency fix** retains
the newest observed in-order TSval rather than regressing its echo on
older timestamp data. The fixed Xray 26.9.9 namespace test now asserts
TSecr for both endpoints, including non-wrapped and 32-bit-wrapped
Timestamp flows; the earlier old-vs-new echo difference is closed in
those bounded cases. The subsequent **bounded out-of-order TSecr repair** tracks up to 32
future TCP receive ranges within a 256 KiB gap; a missing-prefix
retransmission absorbs its buffered suffix. The pinned-Xray real TUN
probe verifies that, after gap repair, both implementations echo TSecr
45000 and the subsequent in-order segment echoes TSecr 46000 without
early or duplicate application data. The generator still uses a
per-process rather than per-connection offset, and the sequence cursor
remains an approximation of the **actually emitted cumulative ACK**;
extreme reordering and real server-side zero-receive-window TSecr policy
are not certified. A later pinned-Xray Linux TUN probe confirms the
same TSecr for a far-future SEQ, a far-future ACK number at an otherwise
valid SEQ, and a client-advertised zero receive window followed by
normal data: **46010, 62000, 62000** respectively on both Chimera and
Xray 26.9.9. This explicitly preserves the reference's unusual rule
where the impossible ACK-number packet still advances recent TSecr;
no production TCP modification was required. A subsequent **Chimera-only
true receive-zero-window** in-memory probe paused application reads,
filled the two 256 KiB TCP receive buffers (524,280 accepted bytes),
and confirmed that the server actually advertised zero. A rejected
1-byte probe with TSval 75000 had previously poisoned TSecr after
window recovery; an Xray-TUN-only fix now retains the prior timestamp
until an actually accepted retransmission with TSval 50000, whose ACK
correctly echoes TSecr 50000. The peer's negotiated Window Scale quantum
is honored; normal `tun-gateway` is unaffected. A **subsequent pinned
Xray 26.9.9 real-TUN server receive-window oracle** now exercises the
same mechanism against an independent paused-reading TCP target on
port 39648. When explicitly enabled with
`XRAY_TUN_SERVER_RX_PRESSURE=1 XRAY_BIN=./xray`, Chimera and Xray both
reach a real zero receive window (1,196,016 vs 1,048,320 accepted bytes;
server Window Scale 3 vs 8), reject the high-TSval byte, reopen the
window after target reads resume and ACK a valid retransmission with
TSecr **50000**. The fixture detects and refills transient first-zero
windows, so only stable-window outcomes count. A later opt-in paired
run added **four rejected zero-window data variants** (first byte,
duplicate, future SEQ+8, already-ACKed overlap), then out-of-order
post-reopen tail and its missing prefix. Chimera and pinned Xray both
preserved the zero-window cumulative ACK, recovered at TSecr **50000**,
then acknowledged gap repair and fresh data with TSecr **50010** and
**50020**. The in-memory Xray-TUN stack also has a targeted byte-exact
regression. A subsequent opt-in paired real-TUN run additionally
verified **four independent TCP echo flows** completing concurrently
while another stream was blocked at actual zero receive window, followed
by four fresh echo flows after recovery. It deliberately withheld and
reordered a four-chunk segment burst and required ACK not to advance
before repair; both Chimera and fixed Xray echoed TSecr **50010** on
prefix repair and **50020** on subsequent data. This is **bounded
pinned-binary parity for one stalled TCP stream plus independent normal
flows and controlled delivery reordering**, not verified PAWS,
autotuning, stochastic network-loss bursts, or universal flow-control
parity. A separate two-stalled-flow oracle using
`XRAY_TUN_SERVER_RX_MULTISTALL=1 XRAY_BIN=./xray bash scripts/test_xray_tun_routes_netns.sh`
requires **two actual server receive windows at zero** before releasing
either downstream reader. Chimera and pinned Xray independently
recovered both streams with TSecr **50000 → 50010 → 50020** and
completed their independent echo controls. Server Window Scale was 3
for Chimera and 8 for Xray; Xray's two pressured connections reached
zero at different data volumes, so actual ACK windows control the test.
This is **bounded parity for two simultaneously stalled TCP streams**,
not verified random loss, PAWS, arbitrary pressure concurrency or
resource-exhaustion parity. This is **Partial** Timestamp compatibility, not general PAWS parity. FIN timing, full gVisor TIME-WAIT
duration, other RST combinations and physical network performance remain
outside the claim. A later optional real `tc netem` oracle uses
`XRAY_TUN_SEEDED_NETEM=1` to apply `loss random 3% seed 31991` on the
isolated Office client's egress: both Chimera and pinned Xray completed
four 128 KiB TCP echoes in 1 KiB request/reply chunks with verified
SHA-256 contents, actual packet drops (23/24), Linux TCP retransmits,
qdisc cleanup and a fresh link-recovery echo. This is bounded real
loss/retransmit evidence, not fixed packet-loss identity across stacks.
**Resolved 8 KiB full-MSS downlink bug (§14.32):** an earlier zero-loss
single-write 8 KiB request stalled because smoltcp 0.13.1 sized its
outgoing full-MSS TCP data without subtracting the negotiated Timestamp
option. An isolated packet capture showed six missing 1340-byte packets
(total missing 8040 bytes) before the surviving 152-byte tail. An
Xray-only **internal SYN MSS clamp** now allows at most 1300 IPv6 TCP
data bytes at TUN MTU 1400, leaving room for the full option budget;
the actual TUN MTU and client's on-wire SYN are unchanged. A new
non-ignored in-memory regression reproduced the exact failure and is
now green; real Linux TUN capture confirms all 8192 bytes are echoed,
segmented as six 1300-byte packets and a 392-byte tail. The explicit
`XRAY_TUN_BULK_ECHO=1` paired oracle checks this same zero-loss bulk
scenario on Chimera and pinned Xray 26.9.9, optionally together with
`XRAY_TUN_SEEDED_NETEM=1` for separate real loss/retransmit coverage.
`xray-tun` stays **Partial** for unverified combinations and timing.

## Notes

- Materialized examples emphasize inbound compatibility. Runtime outbound support also includes SOCKS, VLESS, Trojan, Freedom and Blackhole paths used by routing and observatory tests.
- Trojan outbound supports raw TCP, TLS, WebSocket/WSS, HTTPUpgrade/TLS, REALITY, and gRPC Tun/TunMulti over raw TCP, TLS, or REALITY. These outbound combinations are not automatically Xray-verified merely because an inbound example validates.
- Trojan UDP outbound is wired into fixed-target, targeted, ordinary XUDP session, SOCKS shared/UDP_ASSOCIATE, Shadowsocks UDP, and Dokodemo UDP routing paths. GlobalID XUDP + Trojan remains intentionally unsupported because the proxy tunnel does not yet preserve detach/reattach semantics across inbound reconnects.
- VLESS examples explicitly set `settings.decryption: "none"` to match Xray semantics and Chimera validation.
- Hysteria uses the Xray protocol name `hysteria`; Chimera maps it internally to the Hysteria2 path.

## Private management extension

[SessionService](../../docs/20261230-000350-managed-sessions.md) is a Linux-only
Chimera extension outside Xray's management API. Local tests cover targeted
exit on VLESS streams (including shared XHTTP), Trojan over TLS, Shadowsocks
TCP and authenticated Hysteria2 connections. Managed XUDP carriers do not
allow cross-carrier GlobalID reattachment. Standalone UDP and reverse-login
accounts are outside this support claim.
