# Chimera TCP REALITY server

This dedicated binary starts TCP REALITY and TCP REALITY + Vision inbounds
through `chimera_server_lib`'s shared configuration and listener lifecycle.
Startup compiles the configuration, prepares shared runtime state, binds the
listeners, and supervises shutdown. Startup failures roll back listeners that
already started; normal shutdown uses the shared drain behavior.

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
