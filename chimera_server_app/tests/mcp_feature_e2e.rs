use std::{
    net::{Ipv4Addr, SocketAddr},
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message,
};

const RESOURCE: &str = "chimera://status/connection_count";
type Client = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("reserve local port")
        .local_addr()
        .expect("reserved port address")
        .port()
}

async fn read_count(client: &mut Client, id: u64) -> u64 {
    client
        .send(Message::Text(
            json!({"jsonrpc":"2.0", "id":id, "method":"resources/read", "params":{"uri":RESOURCE}})
                .to_string()
                .into(),
        ))
        .await
        .expect("send MCP resource request");
    let frame = timeout(Duration::from_secs(5), client.next())
        .await
        .expect("MCP response timed out")
        .expect("MCP connection closed")
        .expect("read MCP response");
    let Message::Text(text) = frame else {
        panic!("unexpected MCP response frame");
    };
    let response: Value = serde_json::from_str(&text).expect("parse MCP response");
    assert_eq!(response["id"], id);
    let contents = response["result"]["contents"][0]["text"]
        .as_str()
        .expect("MCP resource content");
    serde_json::from_str::<Value>(contents).expect("parse connection count")["count"]
        .as_u64()
        .expect("numeric connection count")
}

#[tokio::test]
async fn mcp_reads_the_server_traffic_feature_state() {
    timeout(Duration::from_secs(30), exercise_mcp_traffic_state())
        .await
        .expect("MCP feature integration test timed out");
}

async fn exercise_mcp_traffic_state() {
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind echo server");
    let echo_addr = echo.local_addr().expect("echo address");
    let mcp_port = free_port();
    let socks_port = loop {
        let port = free_port();
        if port != mcp_port {
            break port;
        }
    };
    let echo_task = tokio::spawn(async move {
        let (mut stream, _) = echo.accept().await.expect("accept echo connection");
        let (mut reader, mut writer) = stream.split();
        tokio::io::copy(&mut reader, &mut writer)
            .await
            .expect("echo traffic");
    });

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let test_dir = std::env::temp_dir().join(format!(
        "chimera-mcp-feature-{}-{unique}",
        std::process::id()
    ));
    std::fs::create_dir_all(&test_dir).expect("create MCP test directory");
    let config_path = test_dir.join("server.json");
    let config = json!({
        "inbounds": [{
            "listen":"127.0.0.1", "port":socks_port, "protocol":"socks", "tag":"mcp-test-socks",
            "settings":{"auth":"noauth"}
        }],
        "outbounds":[{"tag":"direct", "protocol":"freedom"}],
        "mcp":{"listen":format!("127.0.0.1:{mcp_port}"), "path":"/mcp", "updateIntervalMs":20}
    });
    std::fs::write(&config_path, config.to_string()).expect("write MCP test config");
    if !cfg!(all(feature = "traffic", feature = "monitoring")) {
        let output = Command::new(env!("CARGO_BIN_EXE_chimera_server_app"))
            .arg("--config")
            .arg(&config_path)
            .args(["--format", "json", "--check"])
            .output()
            .expect("validate MCP listener without counters");
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(
            message.contains("mcp")
                && message.contains(if cfg!(feature = "traffic") {
                    "monitoring"
                } else {
                    "traffic"
                }),
            "{message}"
        );
        echo_task.abort();
        std::fs::remove_dir_all(test_dir).expect("remove MCP test directory");
        return;
    }
    let stderr_path = test_dir.join("server.stderr.log");
    let stderr = std::fs::File::create(&stderr_path).expect("create server log");
    let child = Command::new(env!("CARGO_BIN_EXE_chimera_server_app"))
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .env("RUST_LOG", "error")
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("start Chimera server");
    let mut child = ChildGuard(child);
    let url = format!("ws://127.0.0.1:{mcp_port}/mcp");
    let mut client = timeout(Duration::from_secs(10), async {
        loop {
            match connect_async(&url).await {
                Ok((client, _)) => break client,
                Err(_) => {
                    if let Some(status) =
                        child.0.try_wait().expect("poll Chimera server")
                    {
                        let log = std::fs::read_to_string(&stderr_path)
                            .unwrap_or_default();
                        panic!(
                            "Chimera exited before MCP was ready: {status}; {log}"
                        );
                    }
                    sleep(Duration::from_millis(25)).await;
                }
            }
        }
    })
    .await
    .expect("MCP did not become ready");
    assert_eq!(read_count(&mut client, 1).await, 0);

    let mut socks = timeout(Duration::from_secs(10), async {
        loop {
            match TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).await {
                Ok(stream) => break stream,
                Err(_) => sleep(Duration::from_millis(25)).await,
            }
        }
    })
    .await
    .expect("SOCKS listener did not become ready");
    socks.write_all(&[5, 1, 0]).await.expect("SOCKS greeting");
    let mut greeting = [0u8; 2];
    socks.read_exact(&mut greeting).await.expect("SOCKS method");
    assert_eq!(greeting, [5, 0]);
    let SocketAddr::V4(echo_v4) = echo_addr else {
        unreachable!()
    };
    let [port_high, port_low] = echo_v4.port().to_be_bytes();
    socks
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, port_high, port_low])
        .await
        .expect("SOCKS connect");
    let mut response = [0u8; 10];
    socks
        .read_exact(&mut response)
        .await
        .expect("SOCKS response");
    assert_eq!(&response[..4], &[5, 0, 0, 1]);
    socks
        .write_all(b"mcp-count")
        .await
        .expect("send echo payload");
    let mut echoed = [0u8; 9];
    socks
        .read_exact(&mut echoed)
        .await
        .expect("receive echo payload");
    assert_eq!(&echoed, b"mcp-count");

    let observed = read_count(&mut client, 2).await;
    assert_eq!(observed, 1, "MCP count for active SOCKS connection");
    eprintln!("MCP count with active SOCKS connection: {observed}");
    socks.shutdown().await.expect("shutdown SOCKS connection");
    drop(socks);
    timeout(Duration::from_secs(5), async {
        let mut id = 3;
        while read_count(&mut client, id).await != 0 {
            id += 1;
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("MCP count did not return to zero");
    client.close(None).await.expect("close MCP client");
    echo_task.await.expect("echo task");
    child.0.kill().expect("stop Chimera server");
    child.0.wait().expect("reap Chimera server");
    std::fs::remove_dir_all(test_dir).expect("remove MCP test directory");
}
