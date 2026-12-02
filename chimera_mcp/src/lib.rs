//! MCP WebSocket adapter over an injected active-connection count.
//!
//! Server lifecycle and the source of the count belong to the caller.

use std::{collections::HashSet, net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{
        State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    response::IntoResponse,
    routing::get,
};
use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
    time,
};
use tracing::error;

// Preserve the identity previously reported from chimera_server_lib.
const SERVER_NAME: &str = "chimera_server_lib";

const RESOURCE_CONNECTION_COUNT: &str = "chimera://status/connection_count";
const PROTOCOL_VERSION: &str = "2024-11-05";

/// Listener and polling settings for the MCP adapter.
#[derive(Debug, Clone)]
pub struct McpServerConfig {
    /// TCP address on which to serve the WebSocket endpoint.
    pub listen: SocketAddr,
    /// WebSocket route; an empty value uses `/mcp`.
    pub path: String,
    /// Interval at which the active connection count is checked for changes.
    pub update_interval: Duration,
}

/// A fast, nonblocking snapshot of the current active connection count.
pub type ConnectionCountProvider = Arc<dyn Fn() -> usize + Send + Sync>;

#[derive(Clone)]
struct AppState {
    update_tx: watch::Sender<u64>,
    connection_count: ConnectionCountProvider,
    owner_lifetime: watch::Receiver<()>,
}

/// Starts the MCP listener and returns its owner task.
///
/// The caller owns the returned listener task and is responsible for stopping it.
/// Stopping that task also signals existing WebSocket handlers to close; their
/// cleanup is asynchronous and is not awaited by the returned task.
/// The first provider call runs synchronously after binding, before the task is
/// spawned. Later calls run in request and polling tasks; none may block.
pub async fn start_mcp_server(
    config: McpServerConfig,
    connection_count: ConnectionCountProvider,
) -> std::io::Result<JoinHandle<()>> {
    let McpServerConfig {
        listen,
        path,
        update_interval,
    } = config;
    let path = normalize_path(path);

    let listener = tokio::net::TcpListener::bind(listen).await?;
    Ok(spawn_mcp_server(
        listener,
        path,
        update_interval,
        connection_count,
    ))
}

fn spawn_mcp_server(
    listener: tokio::net::TcpListener,
    path: String,
    update_interval: Duration,
    connection_count: ConnectionCountProvider,
) -> JoinHandle<()> {
    let initial = connection_count() as u64;
    let (update_tx, _update_rx) = watch::channel(initial);
    let (owner_lifetime, owner_receiver) = watch::channel(());
    let state = AppState {
        update_tx,
        connection_count: connection_count.clone(),
        owner_lifetime: owner_receiver,
    };
    let update_tx_for_task = state.update_tx.clone();
    let router = Router::new()
        .route(&path, get(mcp_ws_handler))
        .with_state(state);

    tokio::spawn(async move {
        // Dropping the owner task closes this channel and wakes all handlers.
        let _owner_lifetime = owner_lifetime;
        let server = axum::serve(listener, router).into_future();
        tokio::pin!(server);
        let mut last = initial;
        let mut interval = time::interval(update_interval);
        loop {
            tokio::select! {
                result = &mut server => {
                    if let Err(err) = result {
                        error!(target: "chimera_server_lib::mcp", "mcp server exited: {}", err);
                    }
                    break;
                }
                _ = interval.tick() => {
                    let current = connection_count() as u64;
                    if current != last {
                        last = current;
                        let _ = update_tx_for_task.send(current);
                    }
                }
            }
        }
    })
}

fn normalize_path(path: String) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return "/mcp".to_string();
    }
    if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{}", trimmed)
    }
}

async fn mcp_ws_handler(
    State(state): State<AppState>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    ws.on_upgrade(|socket| handle_socket(socket, state))
}

async fn handle_socket(socket: WebSocket, state: AppState) {
    let (mut ws_sender, mut ws_receiver) = socket.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Message>();

    let send_task = tokio::spawn(async move {
        while let Some(message) = out_rx.recv().await {
            if ws_sender.send(message).await.is_err() {
                break;
            }
        }
    });

    let mut subscriptions = HashSet::new();
    let mut update_rx = state.update_tx.subscribe();
    let mut owner_lifetime = state.owner_lifetime.clone();

    loop {
        let subscribed = subscriptions.contains(RESOURCE_CONNECTION_COUNT);
        tokio::select! {
            biased;
            _ = owner_lifetime.changed() => break,
            keep_running = async {
                // Keep the original unbiased selection between incoming
                // requests and resource notifications while running.
                tokio::select! {
                    maybe_msg = ws_receiver.next() => {
                        match maybe_msg {
                            Some(Ok(message)) => handle_incoming(
                                message,
                                &out_tx,
                                &mut subscriptions,
                                state.connection_count.as_ref(),
                            ),
                            Some(Err(_)) | None => false,
                        }
                    }
                    changed = update_rx.changed(), if subscribed => {
                        if changed.is_err() {
                            false
                        } else {
                            let notification = json!({
                                "jsonrpc": "2.0",
                                "method": "notifications/resources/updated",
                                "params": {
                                    "uri": RESOURCE_CONNECTION_COUNT,
                                },
                            });
                            send_json(&out_tx, notification);
                            true
                        }
                    }
                }
            } => {
                if !keep_running { break; }
            }
        }
    }

    send_task.abort();
}

fn handle_incoming(
    message: Message,
    out_tx: &mpsc::UnboundedSender<Message>,
    subscriptions: &mut HashSet<String>,
    connection_count: &(dyn Fn() -> usize + Send + Sync),
) -> bool {
    match message {
        Message::Text(text) => {
            let value: Value = match serde_json::from_str(&text) {
                Ok(value) => value,
                Err(_) => {
                    send_error(out_tx, Value::Null, -32700, "parse error");
                    return true;
                }
            };
            let jsonrpc = value.get("jsonrpc").and_then(|v| v.as_str());
            let method = value.get("method").and_then(|v| v.as_str());
            let id = value.get("id").cloned();
            let params = value.get("params");

            if jsonrpc != Some("2.0") {
                send_error(
                    out_tx,
                    id.unwrap_or(Value::Null),
                    -32600,
                    "invalid request",
                );
                return true;
            }

            let Some(method) = method else {
                send_error(
                    out_tx,
                    id.unwrap_or(Value::Null),
                    -32600,
                    "invalid request",
                );
                return true;
            };

            match method {
                "initialize" => {
                    if let Some(id) = id {
                        let result = json!({
                            "protocolVersion": PROTOCOL_VERSION,
                            "capabilities": {
                                "resources": {
                                    "subscribe": true,
                                },
                            },
                            "serverInfo": {
                                "name": SERVER_NAME,
                                "version": env!("CARGO_PKG_VERSION"),
                            },
                        });
                        send_result(out_tx, id, result);
                    }
                }
                "ping" => {
                    if let Some(id) = id {
                        send_result(out_tx, id, json!({}));
                    }
                }
                "resources/list" => {
                    if let Some(id) = id {
                        let result = json!({
                            "resources": [
                                {
                                    "uri": RESOURCE_CONNECTION_COUNT,
                                    "name": "connection_count",
                                    "mimeType": "application/json",
                                    "description": "Active connection count",
                                }
                            ],
                        });
                        send_result(out_tx, id, result);
                    }
                }
                "resources/read" => {
                    if let Some(id) = id {
                        let Some(uri) = extract_uri(params) else {
                            send_error(out_tx, id, -32602, "missing uri");
                            return true;
                        };
                        if uri != RESOURCE_CONNECTION_COUNT {
                            send_error(out_tx, id, -32602, "unsupported uri");
                            return true;
                        }
                        let payload = json!({
                            "count": connection_count(),
                        });
                        let result = json!({
                            "contents": [
                                {
                                    "uri": RESOURCE_CONNECTION_COUNT,
                                    "mimeType": "application/json",
                                    "text": payload.to_string(),
                                }
                            ],
                        });
                        send_result(out_tx, id, result);
                    }
                }
                "resources/subscribe" => {
                    if let Some(id) = id {
                        let Some(uri) = extract_uri(params) else {
                            send_error(out_tx, id, -32602, "missing uri");
                            return true;
                        };
                        if uri == RESOURCE_CONNECTION_COUNT {
                            subscriptions.insert(uri);
                        }
                        send_result(out_tx, id, json!({}));
                    }
                }
                "resources/unsubscribe" => {
                    if let Some(id) = id {
                        let Some(uri) = extract_uri(params) else {
                            send_error(out_tx, id, -32602, "missing uri");
                            return true;
                        };
                        subscriptions.remove(&uri);
                        send_result(out_tx, id, json!({}));
                    }
                }
                "notifications/initialized" => {}
                _ => {
                    if let Some(id) = id {
                        send_error(out_tx, id, -32601, "method not found");
                    }
                }
            }
            true
        }
        Message::Ping(payload) => {
            let _ = out_tx.send(Message::Pong(payload));
            true
        }
        Message::Pong(_) => true,
        Message::Binary(_) => true,
        Message::Close(_) => false,
    }
}

fn extract_uri(params: Option<&Value>) -> Option<String> {
    let params = params?;
    params
        .get("uri")
        .and_then(|v| v.as_str())
        .map(|uri| uri.to_string())
}

fn send_result(out_tx: &mpsc::UnboundedSender<Message>, id: Value, result: Value) {
    let response = json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    });
    send_json(out_tx, response);
}

fn send_error(
    out_tx: &mpsc::UnboundedSender<Message>,
    id: Value,
    code: i32,
    message: &str,
) {
    let response = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    });
    send_json(out_tx, response);
}

fn send_json(out_tx: &mpsc::UnboundedSender<Message>, value: Value) {
    if let Ok(text) = serde_json::to_string(&value) {
        let _ = out_tx.send(Message::Text(text.into()));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::time::timeout;
    use tokio_tungstenite::{
        MaybeTlsStream, WebSocketStream, connect_async,
        tungstenite::Message as ClientMessage,
    };

    use super::*;

    fn dispatch(input: &str, subscriptions: &mut HashSet<String>) -> Option<Value> {
        let (tx, mut rx) = mpsc::unbounded_channel();
        assert!(handle_incoming(
            Message::Text(input.into()),
            &tx,
            subscriptions,
            &|| 42
        ));
        match rx.try_recv() {
            Ok(Message::Text(text)) => Some(serde_json::from_str(&text).unwrap()),
            Err(mpsc::error::TryRecvError::Empty) => None,
            other => panic!("unexpected MCP response: {other:?}"),
        }
    }

    #[test]
    fn initialize_and_resources_preserve_public_identity() {
        let mut subscriptions = HashSet::new();
        let response = dispatch(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
            &mut subscriptions,
        )
        .unwrap();
        assert_eq!(response["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(
            response["result"]["serverInfo"]["name"],
            "chimera_server_lib"
        );
        assert_eq!(
            response["result"]["serverInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(
            response["result"]["capabilities"]["resources"]["subscribe"],
            true
        );

        let response = dispatch(
            r#"{"jsonrpc":"2.0","id":2,"method":"resources/list"}"#,
            &mut subscriptions,
        )
        .unwrap();
        assert_eq!(
            response["result"]["resources"][0]["uri"],
            RESOURCE_CONNECTION_COUNT
        );
        let request = json!({"jsonrpc":"2.0", "id":3, "method":"resources/read", "params":{"uri":RESOURCE_CONNECTION_COUNT}});
        let response = dispatch(&request.to_string(), &mut subscriptions).unwrap();
        let contents = &response["result"]["contents"][0];
        assert_eq!(contents["uri"], RESOURCE_CONNECTION_COUNT);
        let payload: Value =
            serde_json::from_str(contents["text"].as_str().unwrap()).unwrap();
        assert_eq!(payload["count"], 42);
    }

    #[test]
    fn subscription_requires_request_id_and_tracks_known_resource() {
        let mut subscriptions = HashSet::new();
        let notification = json!({"jsonrpc":"2.0", "method":"resources/subscribe", "params":{"uri":RESOURCE_CONNECTION_COUNT}});
        assert!(dispatch(&notification.to_string(), &mut subscriptions).is_none());
        assert!(subscriptions.is_empty());

        for (method, expected) in [
            ("resources/subscribe", true),
            ("resources/unsubscribe", false),
        ] {
            let request = json!({"jsonrpc":"2.0", "id":1, "method":method, "params":{"uri":RESOURCE_CONNECTION_COUNT}});
            assert_eq!(
                dispatch(&request.to_string(), &mut subscriptions).unwrap()["result"],
                json!({})
            );
            assert_eq!(subscriptions.contains(RESOURCE_CONNECTION_COUNT), expected);
        }
    }

    #[test]
    fn invalid_requests_report_existing_json_rpc_errors() {
        let mut subscriptions = HashSet::new();
        for (request, code) in [
            ("{", -32700),
            (r#"{"id":1,"method":"ping"}"#, -32600),
            (r#"{"jsonrpc":"2.0","id":1,"method":"missing"}"#, -32601),
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"resources/read"}"#,
                -32602,
            ),
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"other"}}"#,
                -32602,
            ),
        ] {
            let response = dispatch(request, &mut subscriptions).unwrap();
            assert_eq!(response["error"]["code"], code, "request: {request}");
        }
        assert!(
            dispatch(
                r#"{"jsonrpc":"2.0","method":"missing"}"#,
                &mut subscriptions
            )
            .is_none()
        );
    }

    type Client = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

    async fn send_request(client: &mut Client, request: Value) {
        client
            .send(ClientMessage::Text(request.to_string().into()))
            .await
            .expect("send MCP request");
    }

    async fn read_response(client: &mut Client) -> Value {
        let frame = timeout(Duration::from_secs(3), client.next())
            .await
            .expect("MCP response timed out")
            .expect("MCP connection closed")
            .expect("read MCP frame");
        match frame {
            ClientMessage::Text(text) => serde_json::from_str(&text).unwrap(),
            other => panic!("unexpected MCP frame: {other:?}"),
        }
    }

    #[tokio::test]
    async fn websocket_reads_and_subscribes_to_injected_count() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind MCP test listener");
        let address = listener.local_addr().expect("MCP listener address");
        let count = Arc::new(AtomicUsize::new(7));
        let source = count.clone();
        let server = spawn_mcp_server(
            listener,
            "/mcp".into(),
            Duration::from_millis(10),
            Arc::new(move || source.load(Ordering::SeqCst)),
        );
        let (mut client, _) = connect_async(format!("ws://{address}/mcp"))
            .await
            .expect("connect MCP WebSocket");

        send_request(
            &mut client,
            json!({"jsonrpc":"2.0", "id":1, "method":"initialize"}),
        )
        .await;
        let initialized = read_response(&mut client).await;
        assert_eq!(
            initialized["result"]["serverInfo"]["name"],
            "chimera_server_lib"
        );
        assert_eq!(initialized["result"]["protocolVersion"], PROTOCOL_VERSION);

        let read = |id| json!({"jsonrpc":"2.0", "id":id, "method":"resources/read", "params":{"uri":RESOURCE_CONNECTION_COUNT}});
        send_request(&mut client, read(2)).await;
        let response = read_response(&mut client).await;
        let contents = response["result"]["contents"][0]["text"].as_str().unwrap();
        assert_eq!(serde_json::from_str::<Value>(contents).unwrap()["count"], 7);

        let subscribe = json!({"jsonrpc":"2.0", "id":3, "method":"resources/subscribe", "params":{"uri":RESOURCE_CONNECTION_COUNT}});
        send_request(&mut client, subscribe).await;
        assert_eq!(read_response(&mut client).await["id"], 3);
        count.store(9, Ordering::SeqCst);
        let notification = read_response(&mut client).await;
        assert_eq!(notification["method"], "notifications/resources/updated");
        assert_eq!(notification["params"]["uri"], RESOURCE_CONNECTION_COUNT);

        send_request(&mut client, read(4)).await;
        let response = read_response(&mut client).await;
        let contents = response["result"]["contents"][0]["text"].as_str().unwrap();
        assert_eq!(serde_json::from_str::<Value>(contents).unwrap()["count"], 9);

        let unsubscribe = json!({"jsonrpc":"2.0", "id":5, "method":"resources/unsubscribe", "params":{"uri":RESOURCE_CONNECTION_COUNT}});
        send_request(&mut client, unsubscribe).await;
        assert_eq!(read_response(&mut client).await["id"], 5);
        count.store(11, Ordering::SeqCst);
        assert!(
            timeout(Duration::from_millis(100), client.next())
                .await
                .is_err()
        );

        client.close(None).await.expect("close MCP WebSocket");
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn start_reports_listener_bind_failure() {
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("reserve listener address");
        let config = McpServerConfig {
            listen: occupied.local_addr().unwrap(),
            path: "mcp".into(),
            update_interval: Duration::from_millis(10),
        };
        let error = start_mcp_server(config, Arc::new(|| 0))
            .await
            .expect_err("occupied MCP listener must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        assert_eq!(normalize_path("  ".into()), "/mcp");
        assert_eq!(normalize_path("status".into()), "/status");
    }

    #[tokio::test]
    async fn stopping_owner_closes_existing_websocket() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind MCP listener");
        let address = listener.local_addr().expect("MCP listener address");
        let server = spawn_mcp_server(
            listener,
            "/mcp".into(),
            Duration::from_millis(20),
            Arc::new(|| 0),
        );
        let (mut client, _) = connect_async(format!("ws://{address}/mcp"))
            .await
            .expect("connect MCP WebSocket");
        let (mut subscribed, _) = connect_async(format!("ws://{address}/mcp"))
            .await
            .expect("connect subscribed MCP WebSocket");
        send_request(
            &mut client,
            json!({"jsonrpc":"2.0", "id":1, "method":"ping"}),
        )
        .await;
        assert_eq!(read_response(&mut client).await["id"], 1);
        send_request(
            &mut subscribed,
            json!({"jsonrpc":"2.0", "id":2, "method":"resources/subscribe", "params":{"uri":RESOURCE_CONNECTION_COUNT}}),
        )
        .await;
        assert_eq!(read_response(&mut subscribed).await["id"], 2);

        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        for mut socket in [client, subscribed] {
            let result = timeout(Duration::from_secs(2), socket.next())
                .await
                .expect("MCP WebSocket must close when its owner stops");
            assert!(matches!(
                result,
                None | Some(Err(_)) | Some(Ok(ClientMessage::Close(_)))
            ));
        }
        assert!(tokio::net::TcpStream::connect(address).await.is_err());
    }
}
