# Chimera TCP REALITY server

This dedicated binary starts TCP REALITY and TCP REALITY + Vision inbounds
through `chimera_server_lib`'s shared configuration and listener lifecycle.
Startup compiles the configuration, prepares shared runtime state, binds the
listeners, and supervises shutdown. Startup failures roll back listeners that
already started; normal shutdown uses the shared drain behavior.

The `tcp_reality_server` assembly module starts only the validated inbounds via
the shared inbound manager, without constructing a general server startup
configuration. The dedicated build does not enable the mKCP runtime; its
configuration value type remains available through the shared schema.
When built as this package alone, it also omits QUIC and HTTP/3 dependencies;
building multiple workspace packages together may unify their Cargo features.

Build the optimized binary:

```sh
cargo build --locked --release -p chimera_tcp_reality_server
```

Run the Linux process-lifecycle smoke after building the debug binary:

```sh
cargo build --locked -p chimera_tcp_reality_server
python3 scripts/test_tcp_reality_server_lifecycle.py target/debug/chimera_tcp_reality_server
```

This smoke checks config validation, listener readiness, SIGTERM shutdown and
port release, and rollback when a later listener cannot bind. The harness is
currently verified on Linux only; it does not establish macOS or Windows
lifecycle coverage.

Run the real-client TCP REALITY + Vision interoperability fixture against this
binary (provide a compatible Xray client at `./xray`):

```sh
CHIMERA_BIN="$PWD/target/debug/chimera_tcp_reality_server" XRAY_BIN="$PWD/xray" \
  cargo test --locked -p chimera_server_app --test xray_client_proxy_e2e \
  xray_client_can_proxy_tcp_through_chimera_reality_vision -- --ignored --exact
```

Validate a configuration without starting listeners:

```sh
target/release/chimera_tcp_reality_server \
  --config <tcp-reality-config.json5> --check
```

Start the server:

```sh
target/release/chimera_tcp_reality_server \
  --config <tcp-reality-config.json5>
```

The configuration must contain at least one VLESS TCP + REALITY inbound. The
dedicated entry point rejects API, MCP, metrics, observatory, and TUN gateway
services. It compiles configured outbounds, DNS, routing, policy, and shutdown
grace settings using the shared server plan. It does not change REALITY wire
behavior or claim a performance improvement.
