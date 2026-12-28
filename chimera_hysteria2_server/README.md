# Chimera Hysteria2 performance server

This dedicated binary starts the production Hysteria2 implementation in
`chimera_server_lib`. It uses the `hysteria` and production `traffic` features,
without enabling the app's `full` feature set. The application explicitly
compiles a HY2-only plan, prepares shared runtime state, starts listeners, and
supervises shutdown. The server runtime, QUIC/H3 path, configuration compiler,
forwarding, and accounting use the production implementation.

The `hysteria2_server` assembly module starts only the validated inbounds via
the shared inbound manager, without constructing a general server startup
configuration. The manager owns listeners and startup rollback; shared server
supervision handles shutdown and connection drain. The dedicated build does not
enable the mKCP runtime. Its configuration value type remains available through
the shared configuration schema. Hysteria2 still enables its required QUIC and
HTTP/3 dependencies. Cargo can unify features when workspace packages are
built together; inspect this package alone when checking its feature graph.

The test program loads a configuration, starts the HY2 listener, and forwards
traffic until shutdown. It accepts `--config`, optional `--format` (`json` or
`json5`), and `--check`. Relative configuration paths are resolved against the
current working directory.

Build the optimized binary:

```sh
cargo build --locked --release -p chimera_hysteria2_server
```

Run the real-client TCP/UDP interoperability fixture against this binary
(provide a compatible Xray client at `./xray`):

```sh
CHIMERA_BIN="$PWD/target/release/chimera_hysteria2_server" XRAY_BIN="$PWD/xray" \
  cargo test --locked -p chimera_server_app --test xray_client_proxy_e2e \
  xray_client_can_proxy_tcp_and_udp_through_chimera_hysteria2_with_xray_defaults \
  -- --ignored --exact
```

Validate a configuration without starting listeners:

```sh
target/release/chimera_hysteria2_server \
  --config examples/hysteria2-perf/server.json5 --check
```

Start the server:

```sh
target/release/chimera_hysteria2_server \
  --config examples/hysteria2-perf/server.json5
```

The example binds to localhost, has one Hysteria2 inbound and one Freedom
outbound, and leaves the Hysteria bandwidth fields unset. Replace its password
and certificate paths before use. For a remote benchmark, set `listen` to the
intended test interface and keep the client, destination, QUIC settings,
concurrency, payload, and measurement window fixed between comparisons.

This entry point does not change Hysteria2 behavior or claim a performance
improvement. Use the existing benchmark harness and record the binary SHA,
build features, client/server versions, machine, network, workload, and
correctness results for each comparison.

This dedicated entry point requires at least one Hysteria2 QUIC inbound. It
rejects API, MCP, metrics, observatory and TUN gateway configuration; use the
main server for those services. Routing, DNS, policy, outbounds and the shutdown
grace period are compiled by the shared server configuration compiler.
