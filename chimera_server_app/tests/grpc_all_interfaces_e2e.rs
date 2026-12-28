// Each harness starts a management listener with StatsService enabled.
#![cfg(all(feature = "api", feature = "traffic"))]

use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use prost::Message;
use tonic::{
    Code, Request, Status,
    codegen::http::uri::PathAndQuery,
    transport::{Channel, Endpoint},
};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(50);
const IO_TIMEOUT: Duration = Duration::from_secs(5);

const SOCKS_TAG: &str = "socks-grpc-e2e";
const VLESS_TAG: &str = "vless-grpc-e2e";
const DIRECT_TAG: &str = "direct";
const BACKUP_TAG: &str = "backup";
const TEST_USERNAME: &str = "grpc-e2e-user";
const TEST_PASSWORD: &str = "grpc-e2e-pass";
const VLESS_ADDED_USER_EMAIL: &str = "grpc-vless-added-user@example.com";
const VLESS_ADDED_USER_ID: &str = "081bcfc5-cb51-4400-bed9-f3f3ecf48e3b";

const PATH_STATS_GET_STATS: &str = "/xray.app.stats.command.StatsService/GetStats";
const PATH_STATS_GET_STATS_ONLINE: &str =
    "/xray.app.stats.command.StatsService/GetStatsOnline";
const PATH_STATS_QUERY_STATS: &str =
    "/xray.app.stats.command.StatsService/QueryStats";
const PATH_STATS_GET_SYS_STATS: &str =
    "/xray.app.stats.command.StatsService/GetSysStats";
const PATH_STATS_GET_STATS_ONLINE_IP_LIST: &str =
    "/xray.app.stats.command.StatsService/GetStatsOnlineIpList";
const PATH_STATS_GET_ALL_ONLINE_USERS: &str =
    "/xray.app.stats.command.StatsService/GetAllOnlineUsers";

const PATH_LOGGER_RESTART: &str =
    "/xray.app.log.command.LoggerService/RestartLogger";

const PATH_HANDLER_ADD_INBOUND: &str =
    "/xray.app.proxyman.command.HandlerService/AddInbound";
const PATH_HANDLER_REMOVE_INBOUND: &str =
    "/xray.app.proxyman.command.HandlerService/RemoveInbound";
const PATH_HANDLER_ALTER_INBOUND: &str =
    "/xray.app.proxyman.command.HandlerService/AlterInbound";
const PATH_HANDLER_LIST_INBOUNDS: &str =
    "/xray.app.proxyman.command.HandlerService/ListInbounds";
const PATH_HANDLER_GET_INBOUND_USERS: &str =
    "/xray.app.proxyman.command.HandlerService/GetInboundUsers";
const PATH_HANDLER_GET_INBOUND_USERS_COUNT: &str =
    "/xray.app.proxyman.command.HandlerService/GetInboundUsersCount";
const PATH_HANDLER_ADD_OUTBOUND: &str =
    "/xray.app.proxyman.command.HandlerService/AddOutbound";
const PATH_HANDLER_REMOVE_OUTBOUND: &str =
    "/xray.app.proxyman.command.HandlerService/RemoveOutbound";
const PATH_HANDLER_ALTER_OUTBOUND: &str =
    "/xray.app.proxyman.command.HandlerService/AlterOutbound";
const PATH_HANDLER_LIST_OUTBOUNDS: &str =
    "/xray.app.proxyman.command.HandlerService/ListOutbounds";

const PATH_ROUTING_SUBSCRIBE_ROUTING_STATS: &str =
    "/xray.app.router.command.RoutingService/SubscribeRoutingStats";
const PATH_ROUTING_TEST_ROUTE: &str =
    "/xray.app.router.command.RoutingService/TestRoute";
const PATH_ROUTING_GET_BALANCER_INFO: &str =
    "/xray.app.router.command.RoutingService/GetBalancerInfo";
const PATH_ROUTING_OVERRIDE_BALANCER_TARGET: &str =
    "/xray.app.router.command.RoutingService/OverrideBalancerTarget";
const PATH_ROUTING_ADD_RULE: &str =
    "/xray.app.router.command.RoutingService/AddRule";
const PATH_ROUTING_REMOVE_RULE: &str =
    "/xray.app.router.command.RoutingService/RemoveRule";

const PATH_USER_DOMAIN_APPLY_POLICY: &str =
    "/chimera.app.userdomain.command.UserDomainAccessService/ApplyPolicy";
const PATH_USER_DOMAIN_ROLLBACK_POLICY: &str =
    "/chimera.app.userdomain.command.UserDomainAccessService/RollbackPolicy";
const PATH_USER_DOMAIN_GET_POLICY_STATUS: &str =
    "/chimera.app.userdomain.command.UserDomainAccessService/GetPolicyStatus";
const PATH_USER_DOMAIN_GET_AUDIT_EVENTS: &str =
    "/chimera.app.userdomain.command.UserDomainAccessService/GetAuditEvents";

const PATH_OBSERVATORY_GET_OUTBOUND_STATUS: &str =
    "/xray.core.app.observatory.command.ObservatoryService/GetOutboundStatus";

static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

fn trace_step(step: impl AsRef<str>) {
    eprintln!("[grpc-all-interfaces-e2e] {}", step.as_ref());
}

fn global_test_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn acquire_test_lock_or_recover() -> io::Result<MutexGuard<'static, ()>> {
    match global_test_lock().lock() {
        Ok(guard) => Ok(guard),
        Err(poison) => Ok(poison.into_inner()),
    }
}

struct ServerProcess {
    child: Child,
    workdir: PathBuf,
    log_path: PathBuf,
}

impl ServerProcess {
    fn spawn(config_content: &str) -> io::Result<Self> {
        let workdir = unique_test_dir()?;
        trace_step(format!(
            "spawn server with temporary workspace {}",
            workdir.display()
        ));
        fs::write(workdir.join("config.json5"), config_content)?;

        let log_path = workdir.join("server.log");
        let stdout_file = File::create(&log_path)?;
        let stderr_file = stdout_file.try_clone()?;

        let child = Command::new(env!("CARGO_BIN_EXE_chimera_server_app"))
            .current_dir(&workdir)
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file))
            .spawn()?;
        trace_step(format!(
            "server spawned pid={} log={}",
            child.id(),
            log_path.display()
        ));

        Ok(Self {
            child,
            workdir,
            log_path,
        })
    }

    fn wait_until_ready(&mut self, listen_addr: SocketAddr) -> io::Result<()> {
        trace_step(format!("waiting for listener {}", listen_addr));
        let deadline = Instant::now() + STARTUP_TIMEOUT;

        loop {
            if let Some(status) = self.child.try_wait()? {
                let logs = self.logs();
                return Err(io::Error::other(format!(
                    "chimera exited early with status {status}; logs:\n{logs}"
                )));
            }

            if let Ok(stream) = TcpStream::connect_timeout(&listen_addr, IO_TIMEOUT)
            {
                drop(stream);
                trace_step(format!("listener {} is ready", listen_addr));
                return Ok(());
            }

            if Instant::now() >= deadline {
                let logs = self.logs();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "timeout waiting for listener {listen_addr}; logs:\n{logs}"
                    ),
                ));
            }

            thread::sleep(CONNECT_RETRY_INTERVAL);
        }
    }

    fn logs(&self) -> String {
        fs::read_to_string(&self.log_path).unwrap_or_else(|err| {
            format!(
                "(failed to read logs from {}: {err})",
                self.log_path.display()
            )
        })
    }
}

impl Drop for ServerProcess {
    fn drop(&mut self) {
        trace_step(format!(
            "teardown server pid={} workspace={}",
            self.child.id(),
            self.workdir.display()
        ));
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.workdir);
    }
}

struct Harness {
    _guard: MutexGuard<'static, ()>,
    server: ServerProcess,
    runtime: tokio::runtime::Runtime,
    channel: Channel,
    socks_addr: SocketAddr,
}

impl Harness {
    fn start() -> io::Result<Self> {
        trace_step("harness start");
        let guard = acquire_test_lock_or_recover()?;
        trace_step("global test lock acquired");

        let (grpc_reservation, socks_reservation) = reserve_localhost_port_pair()?;
        let grpc_port = grpc_reservation.local_addr()?.port();
        let socks_port = socks_reservation.local_addr()?.port();
        let grpc_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, grpc_port);
        trace_step(format!(
            "allocated grpc_port={} socks_port={}",
            grpc_port, socks_port
        ));

        let config = build_config(grpc_port, socks_port);
        drop(grpc_reservation);
        drop(socks_reservation);
        let mut server = ServerProcess::spawn(&config)?;
        server.wait_until_ready(SocketAddr::V4(grpc_addr))?;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        trace_step("tokio runtime built");

        let channel =
            match runtime.block_on(connect_channel(SocketAddr::V4(grpc_addr))) {
                Ok(channel) => channel,
                Err(err) => {
                    return Err(io::Error::other(format!(
                        "failed to connect grpc channel: {err}; logs:\n{}",
                        server.logs()
                    )));
                }
            };
        trace_step("grpc channel connected");

        Ok(Self {
            _guard: guard,
            server,
            runtime,
            channel,
            socks_addr: SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                socks_port,
            )),
        })
    }

    fn start_with_config_builder<F>(config_builder: F) -> io::Result<Self>
    where
        F: FnOnce(u16, u16) -> String,
    {
        trace_step("harness start with custom config");
        let guard = acquire_test_lock_or_recover()?;
        trace_step("global test lock acquired");

        let (grpc_reservation, data_reservation) = reserve_localhost_port_pair()?;
        let grpc_port = grpc_reservation.local_addr()?.port();
        let data_port = data_reservation.local_addr()?.port();
        let grpc_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, grpc_port);
        trace_step(format!(
            "allocated grpc_port={} data_port={}",
            grpc_port, data_port
        ));

        let config = config_builder(grpc_port, data_port);
        drop(grpc_reservation);
        drop(data_reservation);
        let mut server = ServerProcess::spawn(&config)?;
        server.wait_until_ready(SocketAddr::V4(grpc_addr))?;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        trace_step("tokio runtime built");

        let channel =
            match runtime.block_on(connect_channel(SocketAddr::V4(grpc_addr))) {
                Ok(channel) => channel,
                Err(err) => {
                    return Err(io::Error::other(format!(
                        "failed to connect grpc channel: {err}; logs:\n{}",
                        server.logs()
                    )));
                }
            };
        trace_step("grpc channel connected");

        Ok(Self {
            _guard: guard,
            server,
            runtime,
            channel,
            socks_addr: SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                data_port,
            )),
        })
    }

    fn logs(&self) -> String {
        self.server.logs()
    }

    fn unary<Req, Resp>(
        &self,
        path: &'static str,
        request: Req,
    ) -> Result<Resp, Status>
    where
        Req: prost::Message + Default + Send + Sync + 'static,
        Resp: prost::Message + Default + Send + Sync + 'static,
    {
        trace_step(format!(
            "harness unary path={} req_type={} resp_type={}",
            path,
            std::any::type_name::<Req>(),
            std::any::type_name::<Resp>()
        ));
        self.runtime
            .block_on(grpc_unary(self.channel.clone(), path, request))
    }

    fn expect_ok<T>(&self, result: Result<T, Status>, context: &str) -> T {
        trace_step(format!("expect_ok context={}", context));
        result.unwrap_or_else(|err| {
            panic!("{context} failed: {err}; logs:\n{}", self.logs())
        })
    }

    fn assert_status_code<T>(
        &self,
        result: Result<T, Status>,
        expected: Code,
        context: &str,
    ) {
        trace_step(format!(
            "assert_status_code context={} expected={:?}",
            context, expected
        ));
        match result {
            Ok(_) => panic!(
                "{context} unexpectedly succeeded; expected {expected:?}; logs:\n{}",
                self.logs()
            ),
            Err(status) => {
                assert_eq!(
                    status.code(),
                    expected,
                    "{context} returned unexpected status {}; logs:\n{}",
                    status,
                    self.logs()
                );
            }
        }
    }
}

fn unique_test_dir() -> io::Result<PathBuf> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let pid = std::process::id();
    let test_id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir()
        .join(format!("chimera-grpc-all-e2e-{pid}-{millis}-{test_id}"));
    fs::create_dir_all(&path)?;
    trace_step(format!("allocated temporary test dir {}", path.display()));
    Ok(path)
}

fn reserve_localhost_port_pair() -> io::Result<(TcpListener, TcpListener)> {
    let first = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
    let second = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
    let first_port = first.local_addr()?.port();
    let second_port = second.local_addr()?.port();
    trace_step(format!(
        "reserved distinct localhost tcp ports {} and {}",
        first_port, second_port
    ));
    if first_port == second_port {
        return Err(io::Error::other(format!(
            "localhost port reservations unexpectedly collided on {first_port}"
        )));
    }
    Ok((first, second))
}

fn build_config(grpc_port: u16, socks_port: u16) -> String {
    trace_step(format!(
        "building integration config grpc_port={} socks_port={}",
        grpc_port, socks_port
    ));
    format!(
        r#"{{
  "inbounds": [
    {{
      "listen": "127.0.0.1",
      "port": {socks_port},
      "protocol": "socks",
      "settings": {{
        "auth": "password",
        "accounts": [
          {{
            "user": "{TEST_USERNAME}",
            "pass": "{TEST_PASSWORD}"
          }}
        ]
      }},
      "tag": "{SOCKS_TAG}"
    }}
  ],
  "outbounds": [
    {{
      "protocol": "freedom",
      "tag": "{DIRECT_TAG}"
    }},
    {{
      "protocol": "blackhole",
      "tag": "{BACKUP_TAG}"
    }}
  ],
  "api": {{
    "listen": "127.0.0.1:{grpc_port}",
    "services": [
      "StatsService",
      "LoggerService",
      "HandlerService",
      "RoutingService",
      "ObservatoryService",
      "UserDomainAccessService"
    ]
  }},
  "routing": {{
    "domainStrategy": "AsIs",
    "balancers": [
      {{
        "tag": "balancer-a",
        "selector": ["{DIRECT_TAG}", "{BACKUP_TAG}"]
      }}
    ],
    "rules": [
      {{
        "inboundTag": ["{SOCKS_TAG}"],
        "outboundTag": "{DIRECT_TAG}"
      }}
    ]
  }}
}}"#
    )
}

fn build_dynamic_domain_config(
    grpc_port: u16,
    socks_port: u16,
    echo_ip: &str,
) -> String {
    let mut config: serde_json::Value =
        serde_json::from_str(&build_config(grpc_port, socks_port))
            .expect("base gRPC config should be valid JSON");
    let settings = config["inbounds"][0]["settings"]
        .as_object_mut()
        .expect("SOCKS settings should be an object");
    settings.insert("auth".into(), serde_json::Value::String("noauth".into()));
    settings.remove("accounts");
    config["dns"] = serde_json::json!({
        "hosts": {
            "allowed.example": echo_ip,
            "blocked.example": echo_ip
        }
    });
    serde_json::to_string(&config).expect("dynamic domain config should serialize")
}

fn build_vless_config(grpc_port: u16, vless_port: u16) -> String {
    trace_step(format!(
        "building vless integration config grpc_port={} vless_port={}",
        grpc_port, vless_port
    ));
    format!(
        r#"{{
  "inbounds": [
    {{
      "listen": "127.0.0.1",
      "port": {vless_port},
      "protocol": "vless",
      "settings": {{
        "clients": [],
        "decryption": "none"
      }},
      "streamSettings": {{
        "network": "tcp"
      }},
      "tag": "{VLESS_TAG}"
    }}
  ],
  "outbounds": [
    {{
      "protocol": "freedom",
      "tag": "{DIRECT_TAG}"
    }},
    {{
      "protocol": "blackhole",
      "tag": "{BACKUP_TAG}"
    }}
  ],
  "api": {{
    "listen": "127.0.0.1:{grpc_port}",
    "services": [
      "StatsService",
      "LoggerService",
      "HandlerService",
      "RoutingService",
      "ObservatoryService"
    ]
  }},
  "routing": {{
    "domainStrategy": "AsIs",
    "rules": [
      {{
        "inboundTag": ["{VLESS_TAG}"],
        "outboundTag": "{DIRECT_TAG}"
      }}
    ]
  }}
}}"#
    )
}

async fn connect_channel(grpc_addr: SocketAddr) -> io::Result<Channel> {
    trace_step(format!("connecting grpc channel to {}", grpc_addr));
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    let endpoint =
        Endpoint::from_shared(format!("http://{grpc_addr}")).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid grpc endpoint for {grpc_addr}: {err}"),
            )
        })?;
    let endpoint = endpoint.connect_timeout(IO_TIMEOUT).timeout(IO_TIMEOUT);

    loop {
        match endpoint.clone().connect().await {
            Ok(channel) => {
                trace_step(format!("grpc channel connected to {}", grpc_addr));
                return Ok(channel);
            }
            Err(err) => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "timeout connecting to grpc endpoint {grpc_addr}; last error: {err}"
                        ),
                    ));
                }
                tokio::time::sleep(CONNECT_RETRY_INTERVAL).await;
            }
        }
    }
}

async fn grpc_unary<Req, Resp>(
    channel: Channel,
    path: &'static str,
    request: Req,
) -> Result<Resp, Status>
where
    Req: prost::Message + Default + Send + Sync + 'static,
    Resp: prost::Message + Default + Send + Sync + 'static,
{
    trace_step(format!(
        "rpc unary path={} req_type={} resp_type={}",
        path,
        std::any::type_name::<Req>(),
        std::any::type_name::<Resp>()
    ));
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready()
        .await
        .map_err(|err| Status::unknown(format!("grpc service not ready: {err}")))?;
    let codec = tonic_prost::ProstCodec::default();
    let path = PathAndQuery::from_static(path);
    let response = grpc.unary(Request::new(request), path, codec).await?;
    trace_step("rpc unary response received");
    Ok(response.into_inner())
}

fn start_tcp_echo_server() -> SocketAddr {
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .expect("bind TCP echo server");
    let address = listener.local_addr().expect("read TCP echo address");
    thread::spawn(move || {
        for stream in listener.incoming().take(32) {
            let Ok(mut stream) = stream else {
                continue;
            };
            thread::spawn(move || {
                let mut buffer = [0u8; 16 * 1024];
                loop {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(length) => {
                            if stream.write_all(&buffer[..length]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    address
}

fn socks5_domain_roundtrip(
    socks_addr: SocketAddr,
    domain: &str,
    port: u16,
    payload: &[u8],
) -> io::Result<()> {
    let mut stream = TcpStream::connect_timeout(&socks_addr, IO_TIMEOUT)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.write_all(&[0x05, 0x01, 0x00])?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting)?;
    if greeting != [0x05, 0x00] {
        return Err(io::Error::other(format!(
            "SOCKS greeting failed: {greeting:02x?}"
        )));
    }
    if domain.len() > u8::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "domain too long",
        ));
    }
    let mut request = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
    request.extend_from_slice(domain.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request)?;

    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    if header[0] != 0x05 || header[1] != 0x00 {
        return Err(io::Error::other(format!(
            "SOCKS connect failed: {header:02x?}"
        )));
    }
    match header[3] {
        0x01 => {
            let mut tail = [0u8; 6];
            stream.read_exact(&mut tail)?;
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length)?;
            let mut tail = vec![0u8; length[0] as usize + 2];
            stream.read_exact(&mut tail)?;
        }
        0x04 => {
            let mut tail = [0u8; 18];
            stream.read_exact(&mut tail)?;
        }
        address_type => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SOCKS address type {address_type:#x}"),
            ));
        }
    }
    stream.write_all(payload)?;
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed)?;
    if echoed != payload {
        return Err(io::Error::other("TCP echo payload mismatch"));
    }
    Ok(())
}

async fn grpc_server_stream<Req, Resp>(
    channel: Channel,
    path: &'static str,
    request: Req,
) -> Result<tonic::Streaming<Resp>, Status>
where
    Req: prost::Message + Default + Send + Sync + 'static,
    Resp: prost::Message + Default + Send + Sync + 'static,
{
    trace_step(format!(
        "rpc server stream path={} req_type={} resp_type={}",
        path,
        std::any::type_name::<Req>(),
        std::any::type_name::<Resp>()
    ));
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready()
        .await
        .map_err(|err| Status::unknown(format!("grpc service not ready: {err}")))?;
    let codec = tonic_prost::ProstCodec::default();
    let path = PathAndQuery::from_static(path);
    let response = grpc
        .server_streaming(Request::new(request), path, codec)
        .await?;
    trace_step("rpc server stream established");
    Ok(response.into_inner())
}

#[derive(Clone, PartialEq, prost::Message)]
struct TypedMessage {
    #[prost(string, tag = "1")]
    r#type: String,
    #[prost(bytes = "vec", tag = "2")]
    value: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Stat {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(int64, tag = "2")]
    value: i64,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GetStatsRequest {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(bool, tag = "2")]
    reset: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GetStatsResponse {
    #[prost(message, optional, tag = "1")]
    stat: Option<Stat>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct QueryStatsRequest {
    #[prost(string, tag = "1")]
    pattern: String,
    #[prost(bool, tag = "2")]
    reset: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct QueryStatsResponse {
    #[prost(message, repeated, tag = "1")]
    stat: Vec<Stat>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct SysStatsRequest {}

#[derive(Clone, PartialEq, prost::Message)]
struct SysStatsResponse {
    #[prost(uint32, tag = "10")]
    uptime: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GetStatsOnlineIpListResponse {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(map = "string, int64", tag = "2")]
    ips: HashMap<String, i64>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GetAllOnlineUsersRequest {}

#[derive(Clone, PartialEq, prost::Message)]
struct GetAllOnlineUsersResponse {
    #[prost(string, repeated, tag = "1")]
    users: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct RestartLoggerRequest {}

#[derive(Clone, PartialEq, prost::Message)]
struct RestartLoggerResponse {}
#[derive(Clone, PartialEq, prost::Message)]
struct InboundHandlerConfig {
    #[prost(string, tag = "1")]
    tag: String,
    #[prost(message, optional, tag = "2")]
    receiver_settings: Option<TypedMessage>,
    #[prost(message, optional, tag = "3")]
    proxy_settings: Option<TypedMessage>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct OutboundHandlerConfig {
    #[prost(string, tag = "1")]
    tag: String,
    #[prost(message, optional, tag = "2")]
    sender_settings: Option<TypedMessage>,
    #[prost(message, optional, tag = "3")]
    proxy_settings: Option<TypedMessage>,
    #[prost(int64, tag = "4")]
    expire: i64,
    #[prost(string, tag = "5")]
    comment: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct AddInboundRequest {
    #[prost(message, optional, tag = "1")]
    inbound: Option<InboundHandlerConfig>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct AddInboundResponse {}

#[derive(Clone, PartialEq, prost::Message)]
struct RemoveInboundRequest {
    #[prost(string, tag = "1")]
    tag: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct RemoveInboundResponse {}

#[derive(Clone, PartialEq, prost::Message)]
struct AlterInboundRequest {
    #[prost(string, tag = "1")]
    tag: String,
    #[prost(message, optional, tag = "2")]
    operation: Option<TypedMessage>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct AlterInboundResponse {}

#[derive(Clone, PartialEq, prost::Message)]
struct AddUserOperation {
    #[prost(message, optional, tag = "1")]
    user: Option<User>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct RemoveUserOperation {
    #[prost(string, tag = "1")]
    email: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct VlessAccount {
    #[prost(string, tag = "1")]
    id: String,
    #[prost(string, tag = "2")]
    flow: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ListInboundsRequest {
    #[prost(bool, tag = "1")]
    is_only_tags: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ListInboundsResponse {
    #[prost(message, repeated, tag = "1")]
    inbounds: Vec<InboundHandlerConfig>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GetInboundUserRequest {
    #[prost(string, tag = "1")]
    tag: String,
    #[prost(string, tag = "2")]
    email: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct User {
    #[prost(uint32, tag = "1")]
    level: u32,
    #[prost(string, tag = "2")]
    email: String,
    #[prost(message, optional, tag = "3")]
    account: Option<TypedMessage>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GetInboundUserResponse {
    #[prost(message, repeated, tag = "1")]
    users: Vec<User>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GetInboundUsersCountResponse {
    #[prost(int64, tag = "1")]
    count: i64,
}

#[derive(Clone, PartialEq, prost::Message)]
struct AddOutboundRequest {
    #[prost(message, optional, tag = "1")]
    outbound: Option<OutboundHandlerConfig>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct AddOutboundResponse {}

#[derive(Clone, PartialEq, prost::Message)]
struct RemoveOutboundRequest {
    #[prost(string, tag = "1")]
    tag: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct RemoveOutboundResponse {}

#[derive(Clone, PartialEq, prost::Message)]
struct AlterOutboundRequest {
    #[prost(string, tag = "1")]
    tag: String,
    #[prost(message, optional, tag = "2")]
    operation: Option<TypedMessage>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct AlterOutboundResponse {}

#[derive(Clone, PartialEq, prost::Message)]
struct ListOutboundsRequest {}

#[derive(Clone, PartialEq, prost::Message)]
struct ListOutboundsResponse {
    #[prost(message, repeated, tag = "1")]
    outbounds: Vec<OutboundHandlerConfig>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct RoutingContext {
    #[prost(string, tag = "1")]
    inbound_tag: String,
    #[prost(uint32, tag = "6")]
    target_port: u32,
    #[prost(string, tag = "7")]
    target_domain: String,
    #[prost(bytes, repeated, tag = "4")]
    target_ips: Vec<Vec<u8>>,
    #[prost(string, tag = "9")]
    user: String,
    #[prost(string, repeated, tag = "11")]
    outbound_group_tags: Vec<String>,
    #[prost(string, tag = "12")]
    outbound_tag: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct SubscribeRoutingStatsRequest {
    #[prost(string, repeated, tag = "1")]
    field_selectors: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct TestRouteRequest {
    #[prost(message, optional, tag = "1")]
    routing_context: Option<RoutingContext>,
    #[prost(string, repeated, tag = "2")]
    field_selectors: Vec<String>,
    #[prost(bool, tag = "3")]
    publish_result: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GetBalancerInfoRequest {
    #[prost(string, tag = "1")]
    tag: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GetBalancerInfoResponse {
    #[prost(message, optional, tag = "1")]
    balancer: Option<BalancerMsg>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PrincipleTargetInfo {
    #[prost(string, repeated, tag = "1")]
    tag: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct OverrideInfo {
    #[prost(string, tag = "2")]
    target: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct BalancerMsg {
    #[prost(message, optional, tag = "5")]
    r#override: Option<OverrideInfo>,
    #[prost(message, optional, tag = "6")]
    principle_target: Option<PrincipleTargetInfo>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct OverrideBalancerTargetRequest {
    #[prost(string, tag = "1")]
    balancer_tag: String,
    #[prost(string, tag = "2")]
    target: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct OverrideBalancerTargetResponse {}

#[derive(Clone, PartialEq, prost::Message)]
struct AddRuleRequest {
    #[prost(message, optional, tag = "1")]
    config: Option<TypedMessage>,
    #[prost(bool, tag = "2")]
    should_append: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct AddRuleResponse {}

#[derive(Clone, PartialEq, prost::Message)]
struct RemoveRuleRequest {
    #[prost(string, tag = "1")]
    rule_tag: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct RemoveRuleResponse {}

#[derive(Clone, PartialEq, prost::Message)]
struct UserDomainApplyPolicyRequest {
    #[prost(string, tag = "1")]
    json_config: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct UserDomainApplyPolicyResponse {
    #[prost(message, optional, tag = "1")]
    revision: Option<UserDomainRevisionInfo>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct UserDomainRollbackPolicyRequest {
    #[prost(uint64, tag = "1")]
    version: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
struct UserDomainRollbackPolicyResponse {
    #[prost(message, optional, tag = "1")]
    revision: Option<UserDomainRevisionInfo>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct UserDomainGetPolicyStatusRequest {}

#[derive(Clone, PartialEq, prost::Message)]
struct UserDomainGetPolicyStatusResponse {
    #[prost(message, optional, tag = "1")]
    revision: Option<UserDomainRevisionInfo>,
    #[prost(message, optional, tag = "2")]
    stats: Option<UserDomainDecisionStats>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct UserDomainGetAuditEventsRequest {
    #[prost(uint32, tag = "1")]
    limit: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct UserDomainGetAuditEventsResponse {
    #[prost(message, repeated, tag = "1")]
    events: Vec<UserDomainAuditEvent>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct UserDomainAuditEvent {
    #[prost(uint64, tag = "1")]
    observed_at_unix_ms: u64,
    #[prost(string, tag = "2")]
    decision: String,
    #[prost(string, tag = "3")]
    reason: String,
    #[prost(string, tag = "4")]
    inbound_tag: String,
    #[prost(string, tag = "5")]
    protocol: String,
    #[prost(string, tag = "6")]
    network: String,
    #[prost(string, tag = "7")]
    target: String,
    #[prost(string, tag = "8")]
    routing_user: String,
    #[prost(uint64, tag = "9")]
    identity_count: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
struct UserDomainRevisionInfo {
    #[prost(uint64, tag = "1")]
    version: u64,
    #[prost(string, tag = "2")]
    generated_at: String,
    #[prost(string, tag = "3")]
    target_node_uuid: String,
    #[prost(string, tag = "4")]
    checksum: String,
    #[prost(string, tag = "5")]
    source_backend_version: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct UserDomainDecisionStats {
    #[prost(uint64, tag = "1")]
    evaluations: u64,
    #[prost(uint64, tag = "2")]
    allowed: u64,
    #[prost(uint64, tag = "3")]
    rejected: u64,
    #[prost(uint64, tag = "4")]
    matched_rule: u64,
    #[prost(uint64, tag = "5")]
    no_user_policy: u64,
    #[prost(uint64, tag = "6")]
    unknown_target: u64,
    #[prost(uint64, tag = "7")]
    allow_all_default: u64,
    #[prost(uint64, tag = "8")]
    allowlist_miss: u64,
    #[prost(uint64, tag = "9")]
    denylist_miss: u64,
    #[prost(uint64, tag = "10")]
    dns_failures: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GetOutboundStatusRequest {}

#[derive(Clone, PartialEq, prost::Message)]
struct GetOutboundStatusResponse {
    #[prost(message, optional, tag = "1")]
    status: Option<ObservationResult>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ObservationResult {
    #[prost(message, repeated, tag = "1")]
    status: Vec<OutboundStatus>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct OutboundStatus {
    #[prost(bool, tag = "1")]
    alive: bool,
    #[prost(string, tag = "4")]
    outbound_tag: String,
}

#[test]
fn stats_get_stats_returns_not_found_for_unknown_name() {
    trace_step(
        "==== test stats_get_stats_returns_not_found_for_unknown_name start ====",
    );
    let harness = Harness::start().expect("failed to start test harness");
    let result: Result<GetStatsResponse, Status> = harness.unary(
        PATH_STATS_GET_STATS,
        GetStatsRequest {
            name: "inbound>>>non-existent>>>traffic>>>uplink".to_string(),
            reset: false,
        },
    );
    harness.assert_status_code(result, Code::NotFound, "StatsService/GetStats");
}

#[test]
fn stats_get_stats_online_returns_not_found() {
    trace_step("==== test stats_get_stats_online_returns_not_found start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let name = format!("inbound>>>{SOCKS_TAG}>>>online");
    let result: Result<GetStatsResponse, Status> = harness.unary(
        PATH_STATS_GET_STATS_ONLINE,
        GetStatsRequest {
            name: name.clone(),
            reset: false,
        },
    );
    harness.assert_status_code(
        result,
        Code::NotFound,
        "StatsService/GetStatsOnline",
    );
}

#[test]
fn stats_query_stats_executes() {
    trace_step("==== test stats_query_stats_executes start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let response: QueryStatsResponse = harness.expect_ok(
        harness.unary(
            PATH_STATS_QUERY_STATS,
            QueryStatsRequest {
                pattern: String::new(),
                reset: false,
            },
        ),
        "StatsService/QueryStats",
    );
    let _ = response.stat;
}

#[test]
fn stats_get_sys_stats_executes() {
    trace_step("==== test stats_get_sys_stats_executes start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let response: SysStatsResponse = harness.expect_ok(
        harness.unary(PATH_STATS_GET_SYS_STATS, SysStatsRequest {}),
        "StatsService/GetSysStats",
    );
    let _ = response.uptime;
}

#[test]
fn stats_get_stats_online_ip_list_returns_not_found() {
    trace_step(
        "==== test stats_get_stats_online_ip_list_returns_not_found start ====",
    );
    let harness = Harness::start().expect("failed to start test harness");
    let name = format!("inbound>>>{SOCKS_TAG}>>>online");
    let result: Result<GetStatsOnlineIpListResponse, Status> = harness.unary(
        PATH_STATS_GET_STATS_ONLINE_IP_LIST,
        GetStatsRequest {
            name: name.clone(),
            reset: false,
        },
    );
    harness.assert_status_code(
        result,
        Code::NotFound,
        "StatsService/GetStatsOnlineIpList",
    );
}

#[test]
fn stats_get_all_online_users_executes() {
    trace_step("==== test stats_get_all_online_users_executes start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let response: GetAllOnlineUsersResponse = harness.expect_ok(
        harness.unary(PATH_STATS_GET_ALL_ONLINE_USERS, GetAllOnlineUsersRequest {}),
        "StatsService/GetAllOnlineUsers",
    );
    println!("All online users: {}", response.users.len());
    println!("All online users: {:?}", response.users.len());
}

#[test]
fn logger_restart_logger_executes() {
    trace_step("==== test logger_restart_logger_executes start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let _: RestartLoggerResponse = harness.expect_ok(
        harness.unary(PATH_LOGGER_RESTART, RestartLoggerRequest {}),
        "LoggerService/RestartLogger",
    );
}
#[test]
fn handler_add_inbound_rejects_missing_inbound() {
    trace_step("==== test handler_add_inbound_rejects_missing_inbound start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let result: Result<AddInboundResponse, Status> = harness.unary(
        PATH_HANDLER_ADD_INBOUND,
        AddInboundRequest { inbound: None },
    );
    harness.assert_status_code(
        result,
        Code::InvalidArgument,
        "HandlerService/AddInbound",
    );
}

#[test]
fn handler_remove_inbound_matches_xray_unknown_status() {
    trace_step(
        "==== test handler_remove_inbound_matches_xray_unknown_status start ====",
    );
    let harness = Harness::start().expect("failed to start test harness");
    let result: Result<RemoveInboundResponse, Status> = harness.unary(
        PATH_HANDLER_REMOVE_INBOUND,
        RemoveInboundRequest {
            tag: "non-existent-tag".to_string(),
        },
    );
    harness.assert_status_code(
        result,
        Code::Unknown,
        "HandlerService/RemoveInbound",
    );
}

#[test]
fn handler_alter_inbound_without_operation_is_noop() {
    trace_step(
        "==== test handler_alter_inbound_without_operation_is_noop start ====",
    );
    let harness = Harness::start().expect("failed to start test harness");
    let _: AlterInboundResponse = harness.expect_ok(
        harness.unary(
            PATH_HANDLER_ALTER_INBOUND,
            AlterInboundRequest {
                tag: SOCKS_TAG.to_string(),
                operation: None,
            },
        ),
        "HandlerService/AlterInbound",
    );
}

#[test]
fn handler_alter_inbound_socks_returns_not_user_manager() {
    trace_step(
        "==== test handler_alter_inbound_socks_returns_not_user_manager start ====",
    );
    let harness = Harness::start().expect("failed to start test harness");
    let add_operation = AddUserOperation {
        user: Some(User {
            level: 0,
            email: "grpc-e2e-added-user".to_string(),
            account: None,
        }),
    };
    let result: Result<AlterInboundResponse, Status> = harness.unary(
        PATH_HANDLER_ALTER_INBOUND,
        AlterInboundRequest {
            tag: SOCKS_TAG.to_string(),
            operation: Some(TypedMessage {
                r#type: "xray.app.proxyman.command.AddUserOperation".to_string(),
                value: add_operation.encode_to_vec(),
            }),
        },
    );
    harness.assert_status_code(
        result,
        Code::Unknown,
        "HandlerService/AlterInbound(add socks user)",
    );
}

#[test]
fn handler_node_style_vless_add_and_remove_user_executes() {
    trace_step(
        "==== test handler_node_style_vless_add_and_remove_user_executes start ====",
    );
    let harness = Harness::start_with_config_builder(build_vless_config)
        .expect("failed to start vless test harness");

    let users_before_add: GetInboundUserResponse = harness.expect_ok(
        harness.unary(
            PATH_HANDLER_GET_INBOUND_USERS,
            GetInboundUserRequest {
                tag: VLESS_TAG.to_string(),
                email: String::new(),
            },
        ),
        "HandlerService/GetInboundUsers(before add)",
    );
    assert!(users_before_add.users.is_empty());

    let count_before_add: GetInboundUsersCountResponse = harness.expect_ok(
        harness.unary(
            PATH_HANDLER_GET_INBOUND_USERS_COUNT,
            GetInboundUserRequest {
                tag: VLESS_TAG.to_string(),
                email: String::new(),
            },
        ),
        "HandlerService/GetInboundUsersCount(before add)",
    );
    assert_eq!(count_before_add.count, 0);

    let add_operation = AddUserOperation {
        user: Some(User {
            level: 0,
            email: VLESS_ADDED_USER_EMAIL.to_string(),
            account: Some(TypedMessage {
                r#type: "xray.proxy.vless.Account".to_string(),
                value: VlessAccount {
                    id: VLESS_ADDED_USER_ID.to_string(),
                    flow: String::new(),
                }
                .encode_to_vec(),
            }),
        }),
    };
    let _: AlterInboundResponse = harness.expect_ok(
        harness.unary(
            PATH_HANDLER_ALTER_INBOUND,
            AlterInboundRequest {
                tag: VLESS_TAG.to_string(),
                operation: Some(TypedMessage {
                    r#type: "xray.app.proxyman.command.AddUserOperation".to_string(),
                    value: add_operation.encode_to_vec(),
                }),
            },
        ),
        "HandlerService/AlterInbound(add user vless node style)",
    );

    let users_after_add: GetInboundUserResponse = harness.expect_ok(
        harness.unary(
            PATH_HANDLER_GET_INBOUND_USERS,
            GetInboundUserRequest {
                tag: VLESS_TAG.to_string(),
                email: String::new(),
            },
        ),
        "HandlerService/GetInboundUsers(after add)",
    );
    assert_eq!(users_after_add.users.len(), 1);
    assert_eq!(users_after_add.users[0].email, VLESS_ADDED_USER_EMAIL);

    let count_after_add: GetInboundUsersCountResponse = harness.expect_ok(
        harness.unary(
            PATH_HANDLER_GET_INBOUND_USERS_COUNT,
            GetInboundUserRequest {
                tag: VLESS_TAG.to_string(),
                email: String::new(),
            },
        ),
        "HandlerService/GetInboundUsersCount(after add)",
    );
    assert_eq!(count_after_add.count, 1);

    let remove_operation = RemoveUserOperation {
        email: VLESS_ADDED_USER_EMAIL.to_string(),
    };
    let _: AlterInboundResponse = harness.expect_ok(
        harness.unary(
            PATH_HANDLER_ALTER_INBOUND,
            AlterInboundRequest {
                tag: VLESS_TAG.to_string(),
                operation: Some(TypedMessage {
                    r#type: "xray.app.proxyman.command.RemoveUserOperation"
                        .to_string(),
                    value: remove_operation.encode_to_vec(),
                }),
            },
        ),
        "HandlerService/AlterInbound(remove user vless node style)",
    );

    let users_after_remove: GetInboundUserResponse = harness.expect_ok(
        harness.unary(
            PATH_HANDLER_GET_INBOUND_USERS,
            GetInboundUserRequest {
                tag: VLESS_TAG.to_string(),
                email: String::new(),
            },
        ),
        "HandlerService/GetInboundUsers(after remove)",
    );
    assert!(
        users_after_remove.users.is_empty(),
        "expected no VLESS users after remove, got {:?}; logs:\n{}",
        users_after_remove
            .users
            .iter()
            .map(|user| user.email.clone())
            .collect::<Vec<_>>(),
        harness.logs()
    );

    let count_after_remove: GetInboundUsersCountResponse = harness.expect_ok(
        harness.unary(
            PATH_HANDLER_GET_INBOUND_USERS_COUNT,
            GetInboundUserRequest {
                tag: VLESS_TAG.to_string(),
                email: String::new(),
            },
        ),
        "HandlerService/GetInboundUsersCount(after remove)",
    );
    assert_eq!(count_after_remove.count, 0);
}

#[test]
fn handler_list_inbounds_executes() {
    trace_step("==== test handler_list_inbounds_executes start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let response: ListInboundsResponse = harness.expect_ok(
        harness.unary(
            PATH_HANDLER_LIST_INBOUNDS,
            ListInboundsRequest { is_only_tags: true },
        ),
        "HandlerService/ListInbounds",
    );
    assert!(
        response
            .inbounds
            .iter()
            .any(|inbound| inbound.tag == SOCKS_TAG),
        "expected inbound tag {SOCKS_TAG}, got {:?}",
        response
            .inbounds
            .iter()
            .map(|inbound| inbound.tag.clone())
            .collect::<Vec<_>>()
    );
}

#[test]
fn handler_get_inbound_users_returns_not_user_manager_for_socks() {
    trace_step(
        "==== test handler_get_inbound_users_returns_not_user_manager_for_socks start ====",
    );
    let harness = Harness::start().expect("failed to start test harness");
    let result: Result<GetInboundUserResponse, Status> = harness.unary(
        PATH_HANDLER_GET_INBOUND_USERS,
        GetInboundUserRequest {
            tag: SOCKS_TAG.to_string(),
            email: String::new(),
        },
    );
    harness.assert_status_code(
        result,
        Code::Unknown,
        "HandlerService/GetInboundUsers",
    );
}

#[test]
fn handler_get_inbound_users_count_returns_not_user_manager_for_socks() {
    trace_step(
        "==== test handler_get_inbound_users_count_returns_not_user_manager_for_socks start ====",
    );
    let harness = Harness::start().expect("failed to start test harness");
    let result: Result<GetInboundUsersCountResponse, Status> = harness.unary(
        PATH_HANDLER_GET_INBOUND_USERS_COUNT,
        GetInboundUserRequest {
            tag: SOCKS_TAG.to_string(),
            email: String::new(),
        },
    );
    harness.assert_status_code(
        result,
        Code::Unknown,
        "HandlerService/GetInboundUsersCount",
    );
}

#[test]
fn handler_add_outbound_rejects_missing_outbound() {
    trace_step("==== test handler_add_outbound_rejects_missing_outbound start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let result: Result<AddOutboundResponse, Status> = harness.unary(
        PATH_HANDLER_ADD_OUTBOUND,
        AddOutboundRequest { outbound: None },
    );
    harness.assert_status_code(
        result,
        Code::InvalidArgument,
        "HandlerService/AddOutbound",
    );
}

#[test]
fn handler_remove_outbound_returns_not_found() {
    trace_step("==== test handler_remove_outbound_returns_not_found start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let result: Result<RemoveOutboundResponse, Status> = harness.unary(
        PATH_HANDLER_REMOVE_OUTBOUND,
        RemoveOutboundRequest {
            tag: "non-existent-tag".to_string(),
        },
    );
    harness.assert_status_code(
        result,
        Code::NotFound,
        "HandlerService/RemoveOutbound",
    );
}

#[test]
fn handler_alter_outbound_is_unimplemented() {
    trace_step("==== test handler_alter_outbound_is_unimplemented start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let result: Result<AlterOutboundResponse, Status> = harness.unary(
        PATH_HANDLER_ALTER_OUTBOUND,
        AlterOutboundRequest {
            tag: DIRECT_TAG.to_string(),
            operation: None,
        },
    );
    harness.assert_status_code(
        result,
        Code::Unimplemented,
        "HandlerService/AlterOutbound",
    );
}

#[test]
fn handler_list_outbounds_executes() {
    trace_step("==== test handler_list_outbounds_executes start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let response: ListOutboundsResponse = harness.expect_ok(
        harness.unary(PATH_HANDLER_LIST_OUTBOUNDS, ListOutboundsRequest {}),
        "HandlerService/ListOutbounds",
    );
    let tags = response
        .outbounds
        .iter()
        .map(|outbound| outbound.tag.as_str())
        .collect::<HashSet<_>>();
    assert!(tags.contains(DIRECT_TAG));
    assert!(tags.contains(BACKUP_TAG));
}

#[test]
fn routing_subscribe_routing_stats_executes() {
    trace_step("==== test routing_subscribe_routing_stats_executes start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let result = harness.runtime.block_on(async {
        let mut stream = grpc_server_stream::<
            SubscribeRoutingStatsRequest,
            RoutingContext,
        >(
            harness.channel.clone(),
            PATH_ROUTING_SUBSCRIBE_ROUTING_STATS,
            SubscribeRoutingStatsRequest {
                field_selectors: vec!["inbound".to_string(), "outbound".to_string()],
            },
        )
        .await?;

        let _ = grpc_unary::<TestRouteRequest, RoutingContext>(
            harness.channel.clone(),
            PATH_ROUTING_TEST_ROUTE,
            TestRouteRequest {
                routing_context: Some(RoutingContext {
                    inbound_tag: SOCKS_TAG.to_string(),
                    outbound_group_tags: Vec::new(),
                    outbound_tag: String::new(),
                    ..Default::default()
                }),
                field_selectors: Vec::new(),
                publish_result: true,
            },
        )
        .await?;

        let next = tokio::time::timeout(IO_TIMEOUT, stream.message())
            .await
            .map_err(|_| {
                Status::deadline_exceeded(
                    "timed out waiting for routing stream event",
                )
            })??
            .ok_or_else(|| Status::unavailable("routing stream closed"))?;

        Ok::<RoutingContext, Status>(next)
    });
    let event = harness.expect_ok(result, "RoutingService/SubscribeRoutingStats");
    assert_eq!(event.inbound_tag, SOCKS_TAG);
    assert_eq!(event.outbound_tag, DIRECT_TAG);
}

#[test]
fn routing_test_route_executes() {
    trace_step("==== test routing_test_route_executes start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let response: RoutingContext = harness.expect_ok(
        harness.unary(
            PATH_ROUTING_TEST_ROUTE,
            TestRouteRequest {
                routing_context: Some(RoutingContext {
                    inbound_tag: SOCKS_TAG.to_string(),
                    outbound_group_tags: Vec::new(),
                    outbound_tag: String::new(),
                    ..Default::default()
                }),
                field_selectors: Vec::new(),
                publish_result: false,
            },
        ),
        "RoutingService/TestRoute",
    );
    assert_eq!(response.outbound_tag, DIRECT_TAG);
}

#[test]
fn routing_get_balancer_info_executes() {
    trace_step("==== test routing_get_balancer_info_executes start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let response: GetBalancerInfoResponse = harness.expect_ok(
        harness.unary(
            PATH_ROUTING_GET_BALANCER_INFO,
            GetBalancerInfoRequest {
                tag: "balancer-a".to_string(),
            },
        ),
        "RoutingService/GetBalancerInfo",
    );
    let balancer = response.balancer.expect("balancer info should be present");
    assert!(balancer.r#override.is_none());
    let principle = balancer
        .principle_target
        .expect("principle targets should be present")
        .tag
        .into_iter()
        .collect::<HashSet<_>>();
    assert!(principle.contains(DIRECT_TAG));
    assert!(principle.contains(BACKUP_TAG));
}

#[test]
fn routing_override_balancer_target_executes() {
    trace_step("==== test routing_override_balancer_target_executes start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let _: OverrideBalancerTargetResponse = harness.expect_ok(
        harness.unary(
            PATH_ROUTING_OVERRIDE_BALANCER_TARGET,
            OverrideBalancerTargetRequest {
                balancer_tag: "balancer-a".to_string(),
                target: BACKUP_TAG.to_string(),
            },
        ),
        "RoutingService/OverrideBalancerTarget(set)",
    );

    let set_info: GetBalancerInfoResponse = harness.expect_ok(
        harness.unary(
            PATH_ROUTING_GET_BALANCER_INFO,
            GetBalancerInfoRequest {
                tag: "balancer-a".to_string(),
            },
        ),
        "RoutingService/GetBalancerInfo(after set)",
    );
    assert_eq!(
        set_info
            .balancer
            .and_then(|balancer| balancer.r#override)
            .map(|override_info| override_info.target),
        Some(BACKUP_TAG.to_string())
    );

    let _: OverrideBalancerTargetResponse = harness.expect_ok(
        harness.unary(
            PATH_ROUTING_OVERRIDE_BALANCER_TARGET,
            OverrideBalancerTargetRequest {
                balancer_tag: "balancer-a".to_string(),
                target: String::new(),
            },
        ),
        "RoutingService/OverrideBalancerTarget(clear)",
    );

    let cleared_info: GetBalancerInfoResponse = harness.expect_ok(
        harness.unary(
            PATH_ROUTING_GET_BALANCER_INFO,
            GetBalancerInfoRequest {
                tag: "balancer-a".to_string(),
            },
        ),
        "RoutingService/GetBalancerInfo(after clear)",
    );
    assert!(
        cleared_info
            .balancer
            .and_then(|balancer| balancer.r#override)
            .is_none()
    );
}

#[test]
fn routing_add_rule_rejects_missing_config() {
    trace_step("==== test routing_add_rule_rejects_missing_config start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let result: Result<AddRuleResponse, Status> = harness.unary(
        PATH_ROUTING_ADD_RULE,
        AddRuleRequest {
            config: None,
            should_append: false,
        },
    );
    harness.assert_status_code(
        result,
        Code::InvalidArgument,
        "RoutingService/AddRule",
    );
}

#[test]
fn routing_remove_missing_rule_is_idempotent_like_xray() {
    trace_step(
        "==== test routing_remove_missing_rule_is_idempotent_like_xray start ====",
    );
    let harness = Harness::start().expect("failed to start test harness");
    let _: RemoveRuleResponse = harness.expect_ok(
        harness.unary(
            PATH_ROUTING_REMOVE_RULE,
            RemoveRuleRequest {
                rule_tag: "nonexistent-rule".to_string(),
            },
        ),
        "RoutingService/RemoveRule(missing rule)",
    );
}

#[test]
fn user_domain_access_service_applies_reports_and_rolls_back_policy() {
    trace_step(
        "==== test user_domain_access_service_applies_reports_and_rolls_back_policy start ====",
    );
    let harness = Harness::start().expect("failed to start test harness");
    let response: UserDomainApplyPolicyResponse = harness.expect_ok(
        harness.unary(
            PATH_USER_DOMAIN_APPLY_POLICY,
            UserDomainApplyPolicyRequest {
                json_config: signed_user_domain_policy(),
            },
        ),
        "UserDomainAccessService/ApplyPolicy",
    );
    let revision = response
        .revision
        .expect("applied revision should be present");
    assert_eq!(revision.version, 1);
    assert_eq!(revision.target_node_uuid, "node-1");

    let routed: RoutingContext = harness.expect_ok(
        harness.unary(
            PATH_ROUTING_TEST_ROUTE,
            TestRouteRequest {
                routing_context: Some(RoutingContext {
                    inbound_tag: SOCKS_TAG.to_string(),
                    target_port: 443,
                    target_domain: "blocked.example".to_string(),
                    user: "alice@example.com".to_string(),
                    ..Default::default()
                }),
                field_selectors: Vec::new(),
                publish_result: false,
            },
        ),
        "RoutingService/TestRoute(after user-domain policy)",
    );
    assert_eq!(routed.outbound_tag, "user-domain-access");

    let status: UserDomainGetPolicyStatusResponse = harness.expect_ok(
        harness.unary(
            PATH_USER_DOMAIN_GET_POLICY_STATUS,
            UserDomainGetPolicyStatusRequest {},
        ),
        "UserDomainAccessService/GetPolicyStatus",
    );
    assert_eq!(status.revision.expect("active revision").version, 1);
    let stats = status.stats.expect("decision stats");
    assert_eq!(stats.evaluations, 1);
    assert_eq!(stats.rejected, 1);

    let _: RoutingContext = harness.expect_ok(
        harness.unary(
            PATH_ROUTING_TEST_ROUTE,
            TestRouteRequest {
                routing_context: Some(RoutingContext {
                    inbound_tag: SOCKS_TAG.to_string(),
                    target_ips: vec![vec![203, 0, 113, 10]],
                    target_port: 443,
                    user: "alice@example.com".to_string(),
                    ..Default::default()
                }),
                field_selectors: Vec::new(),
                publish_result: false,
            },
        ),
        "RoutingService/TestRoute(unknown target audit)",
    );

    let audit: UserDomainGetAuditEventsResponse = harness.expect_ok(
        harness.unary(
            PATH_USER_DOMAIN_GET_AUDIT_EVENTS,
            UserDomainGetAuditEventsRequest { limit: 1 },
        ),
        "UserDomainAccessService/GetAuditEvents",
    );
    let event = audit.events.first().expect("unknown target audit event");
    assert_eq!(event.decision, "allow");
    assert_eq!(event.reason, "domain_not_available");
    assert_eq!(event.target, "203.0.113.10:443");
    assert!(event.routing_user.starts_with("sha256:"));
    assert!(!event.routing_user.contains("alice@example.com"));

    let response: UserDomainRollbackPolicyResponse = harness.expect_ok(
        harness.unary(
            PATH_USER_DOMAIN_ROLLBACK_POLICY,
            UserDomainRollbackPolicyRequest { version: 1 },
        ),
        "UserDomainAccessService/RollbackPolicy",
    );
    assert_eq!(response.revision.expect("rollback revision").version, 1);
}

#[test]
fn dynamic_user_domain_policy_reaches_new_socks_tcp_requests() {
    trace_step(
        "==== test dynamic_user_domain_policy_reaches_new_socks_tcp_requests start ====",
    );
    let echo_addr = start_tcp_echo_server();
    let echo_ip = echo_addr.ip().to_string();
    let harness = Harness::start_with_config_builder(|grpc_port, socks_port| {
        build_dynamic_domain_config(grpc_port, socks_port, &echo_ip)
    })
    .expect("failed to start dynamic policy test harness");

    socks5_domain_roundtrip(
        harness.socks_addr,
        "allowed.example",
        echo_addr.port(),
        b"before dynamic policy",
    )
    .expect("domain should be allowed before policy update");

    let _: UserDomainApplyPolicyResponse = harness.expect_ok(
        harness.unary(
            PATH_USER_DOMAIN_APPLY_POLICY,
            UserDomainApplyPolicyRequest {
                json_config: signed_user_domain_policy(),
            },
        ),
        "UserDomainAccessService/ApplyPolicy(data-plane test)",
    );

    let rejected = socks5_domain_roundtrip(
        harness.socks_addr,
        "blocked.example",
        echo_addr.port(),
        b"after dynamic policy",
    );
    assert!(
        rejected.is_err(),
        "a newly created blocked domain request must be rejected: {rejected:?}"
    );
}

fn signed_user_domain_policy() -> String {
    "{\"version\":1,\"generatedAt\":\"2026-01-01T00:00:00.000Z\",\"sourceBackendVersion\":\"test\",\"targetNodeUuid\":\"node-1\",\"defaultAction\":\"reject\",\"users\":[],\"checksum\":\"sha256:5dbfd6c39173b845c52cf308e01156f5fbd6011600118d0fc6adc410217b871a\"}".to_string()
}

#[test]
fn observatory_get_outbound_status_executes() {
    trace_step("==== test observatory_get_outbound_status_executes start ====");
    let harness = Harness::start().expect("failed to start test harness");
    let response: GetOutboundStatusResponse = harness.expect_ok(
        harness.unary(
            PATH_OBSERVATORY_GET_OUTBOUND_STATUS,
            GetOutboundStatusRequest {},
        ),
        "ObservatoryService/GetOutboundStatus",
    );
    let status = response
        .status
        .expect("observatory response should include status")
        .status;
    let tags = status
        .iter()
        .map(|entry| entry.outbound_tag.as_str())
        .collect::<HashSet<_>>();
    assert!(tags.contains(DIRECT_TAG));
    assert!(tags.contains(BACKUP_TAG));
}

#[cfg_attr(
    not(feature = "monitoring"),
    ignore = "fixture requires active monitoring"
)]
#[test]
fn observatory_grpc_reports_probe_health_transitions() {
    trace_step("==== test observatory probe health transitions start ====");
    let fixture =
        HttpHealthFixture::start().expect("failed to start HTTP health fixture");
    let probe_url = format!("http://{}/health", fixture.address);
    let harness = Harness::start_with_config_builder(|grpc_port, socks_port| {
        let mut config: serde_json::Value =
            serde_json::from_str(&build_config(grpc_port, socks_port))
                .expect("base gRPC config should be valid JSON");
        config["observatory"] = serde_json::json!({
            "subjectSelector": [DIRECT_TAG],
            "probeURL": probe_url,
            "probeInterval": "100ms"
        });
        serde_json::to_string(&config).expect("observatory config should serialize")
    })
    .expect("failed to start observatory status test harness");

    wait_for_outbound_health(&harness, true);
    fixture.set_available(false);
    wait_for_outbound_health(&harness, false);
    fixture.set_available(true);
    wait_for_outbound_health(&harness, true);
    trace_step("ObservatoryService reported alive → down → recovered");
}

struct HttpHealthFixture {
    address: SocketAddr,
    available: Arc<std::sync::atomic::AtomicBool>,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    task: Option<thread::JoinHandle<()>>,
}

impl HttpHealthFixture {
    fn start() -> io::Result<Self> {
        use std::io::ErrorKind;
        use std::sync::atomic::AtomicBool;

        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let available = Arc::new(AtomicBool::new(true));
        let shutdown = Arc::new(AtomicBool::new(false));
        let task_available = available.clone();
        let task_shutdown = shutdown.clone();
        let task = thread::spawn(move || {
            let mut request = [0; 2048];
            while !task_shutdown.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ =
                            stream.set_read_timeout(Some(Duration::from_secs(1)));
                        if stream.read(&mut request).is_ok()
                            && task_available.load(Ordering::Acquire)
                        {
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                            );
                        }
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            address,
            available,
            shutdown,
            task: Some(task),
        })
    }

    fn set_available(&self, available: bool) {
        self.available.store(available, Ordering::Release);
    }
}

impl Drop for HttpHealthFixture {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ =
            TcpStream::connect_timeout(&self.address, Duration::from_millis(100));
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}

fn wait_for_outbound_health(harness: &Harness, expected_alive: bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let response: GetOutboundStatusResponse = harness.expect_ok(
            harness.unary(
                PATH_OBSERVATORY_GET_OUTBOUND_STATUS,
                GetOutboundStatusRequest {},
            ),
            "ObservatoryService/GetOutboundStatus health transition",
        );
        let status = response
            .status
            .expect("observatory response should include status")
            .status
            .into_iter()
            .find(|status| status.outbound_tag == DIRECT_TAG)
            .expect("direct outbound status should be present");
        if status.alive == expected_alive {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "expected outbound {DIRECT_TAG} alive={expected_alive}, got alive={}; logs:\n{}",
            status.alive,
            harness.logs()
        );
        thread::sleep(Duration::from_millis(50));
    }
}
