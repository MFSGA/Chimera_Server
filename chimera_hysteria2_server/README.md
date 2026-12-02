# Chimera Hysteria2 performance server

This dedicated binary starts the production Hysteria2 implementation in
`chimera_server_lib`. It uses the `hysteria` and production `traffic` features,
without enabling the app's `full` feature set. The application explicitly
compiles a HY2-only plan, prepares shared runtime state, starts listeners, and
supervises shutdown. The server runtime, QUIC/H3 path, configuration compiler,
forwarding, and accounting use the production implementation.

Build the optimized binary:

```sh
cargo build --locked --release -p chimera_hysteria2_server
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
