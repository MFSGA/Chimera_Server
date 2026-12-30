#[path = "grpc_xray_compat_e2e/vless_reverse_lifetime.rs"]
mod vless_reverse_lifetime;
#[path = "grpc_xray_compat_e2e/vless_revocation.rs"]
mod vless_revocation;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    env,
    fs::{self, File},
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Mutex, MutexGuard, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;
#[cfg(target_os = "linux")]
use std::os::unix::{
    net::SocketAddr as UnixSocketAddr, net::UnixStream as StdUnixStream,
};

use prost::Message;
use serde::Serialize;

use tonic::{
    Code, Request, Status,
    codegen::http::uri::PathAndQuery,
    transport::{Channel, Endpoint},
};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(50);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const GRPC_CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Clone, Debug)]
enum GrpcTarget {
    Tcp(SocketAddr),
    #[cfg(target_os = "linux")]
    AbstractUnix(String),
}

impl GrpcTarget {
    fn display(&self) -> String {
        match self {
            Self::Tcp(addr) => addr.to_string(),
            #[cfg(target_os = "linux")]
            Self::AbstractUnix(name) => format!("@{name}"),
        }
    }
}

const XRAY_BIN_ENV: &str = "XRAY_BIN";
const DEFAULT_XRAY_BIN: &str = "xray";

const SOCKS_TAG: &str = "socks-grpc-e2e";
const DIRECT_TAG: &str = "direct";
const BACKUP_TAG: &str = "backup";
const BALANCER_TAG: &str = "balancer-a";
const API_INBOUND_TAG: &str = "api-in";
const API_OUTBOUND_TAG: &str = "api";
const TEST_USERNAME: &str = "grpc-e2e-user";
const TEST_PASSWORD: &str = "grpc-e2e-pass";
const ADDED_USER: &str = "grpc-e2e-added-user";
const ADDED_PASSWORD: &str = "grpc-e2e-added-pass";
const ADDED_INBOUND_TAG: &str = "grpc-e2e-added-inbound";
const ADDED_OUTBOUND_TAG: &str = "grpc-e2e-added-outbound";
const VLESS_TAG: &str = "vless-grpc-e2e";
const VLESS_USER_A_EMAIL: &str = "vless-user-a@example.com";
const VLESS_USER_B_EMAIL: &str = "vless-user-b@example.com";
const VLESS_USER_A_ID: &str = "3ac9b383-75a1-431c-8184-106c80eb2273";
const VLESS_USER_B_ID: &str = "e041e73e-a0a0-49f5-9754-6401aa621fb7";
const VLESS_ADDED_USER_EMAIL: &str = "vless-added-user@example.com";
const VLESS_ADDED_USER_ID: &str = "b189e879-7097-4a1b-a2f2-7a6e6f5dba4b";
const VLESS_REVERSE_DYNAMIC_EMAIL: &str = "vless-reverse-dynamic@example.com";
const VLESS_REVERSE_DYNAMIC_ID: &str = "61f00c0d-8d5f-4c13-bd3e-fabc5aaaca8c";
const VLESS_REVERSE_DYNAMIC_TAG: &str = "vless-reverse-dynamic-out";

const PATH_STATS_GET_STATS: &str = "/xray.app.stats.command.StatsService/GetStats";
const PATH_STATS_GET_STATS_ONLINE: &str =
    "/xray.app.stats.command.StatsService/GetStatsOnline";
const PATH_STATS_GET_STATS_ONLINE_IP_LIST: &str =
    "/xray.app.stats.command.StatsService/GetStatsOnlineIpList";
const PATH_STATS_GET_ALL_ONLINE_USERS: &str =
    "/xray.app.stats.command.StatsService/GetAllOnlineUsers";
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
const PATH_OBSERVATORY_GET_OUTBOUND_STATUS: &str =
    "/xray.core.app.observatory.command.ObservatoryService/GetOutboundStatus";

static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

fn trace_step(step: impl AsRef<str>) {
    eprintln!("[grpc-xray-compat-e2e] {}", step.as_ref());
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum TargetKind {
    Chimera,
    Xray,
}

impl TargetKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Chimera => "chimera",
            Self::Xray => "xray",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum CaseStatus {
    Passed,
    Failed,
    Skipped,
    Informational,
}

#[derive(Clone, Copy, Debug)]
enum CaseMode {
    Strict,
    Informational,
    BaselineProbe,
}

#[derive(Clone, Debug, Serialize)]
struct CompatSnapshot {
    outcome: String,
    grpc_code: String,
    raw: String,
    normalized: String,
}

#[derive(Debug, Serialize)]
struct CompatStepResult {
    phase: String,
    request: String,
    snapshot: CompatSnapshot,
}

#[derive(Debug, Serialize)]
struct CompatTargetResult {
    target: TargetKind,
    log_path: String,
    workdir: String,
    steps: Vec<CompatStepResult>,
}

#[derive(Debug, Serialize)]
struct CompatCase {
    name: String,
    category: String,
    mode: String,
}

#[derive(Debug, Serialize)]
struct CompatCaseResult {
    case: CompatCase,
    status: CaseStatus,
    summary: String,
    xray: CompatTargetResult,
    chimera: CompatTargetResult,
}

#[derive(Debug, Serialize)]
struct CompatReport {
    generated_at_unix_ms: u128,
    xray_version: String,
    xray_bin: String,
    config_summary: Vec<String>,
    passed: usize,
    failed: usize,
    skipped: usize,
    informational: usize,
    cases: Vec<CompatCaseResult>,
}

fn global_test_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn acquire_global_test_lock() -> MutexGuard<'static, ()> {
    global_test_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct ServerProcess {
    target: TargetKind,
    child: Child,
    workdir: PathBuf,
    log_path: PathBuf,
}

impl ServerProcess {
    fn spawn(target: TargetKind, config_content: &str) -> io::Result<Self> {
        let workdir = unique_test_dir(target.as_str())?;
        trace_step(format!(
            "spawn {} server with workspace {}",
            target.as_str(),
            workdir.display()
        ));
        let (config_name, mut command) = build_target_command(target, &workdir)?;
        fs::write(workdir.join(config_name), config_content)?;

        let log_path = workdir.join(format!("{}-server.log", target.as_str()));
        let stdout_file = File::create(&log_path)?;
        let stderr_file = stdout_file.try_clone()?;

        command
            .current_dir(&workdir)
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file));
        let child = command.spawn()?;

        Ok(Self {
            target,
            child,
            workdir,
            log_path,
        })
    }

    fn wait_until_ready(&mut self, target: &GrpcTarget) -> io::Result<()> {
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Err(io::Error::other(format!(
                    "{} exited early with status {status}; logs:\n{}",
                    self.target.as_str(),
                    self.logs()
                )));
            }
            let ready = match target {
                GrpcTarget::Tcp(listen_addr) => {
                    TcpStream::connect_timeout(listen_addr, IO_TIMEOUT).is_ok()
                }
                #[cfg(target_os = "linux")]
                GrpcTarget::AbstractUnix(name) => {
                    let addr = UnixSocketAddr::from_abstract_name(name.as_bytes())
                        .map_err(|err| {
                        io::Error::other(format!(
                            "invalid abstract socket {name}: {err}"
                        ))
                    })?;
                    std::os::unix::net::UnixStream::connect_addr(&addr).is_ok()
                }
            };
            if ready {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "timeout waiting for {} listener {}; logs:\n{}",
                        self.target.as_str(),
                        target.display(),
                        self.logs()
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
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.workdir);
    }
}

struct Harness {
    server: ServerProcess,
    runtime: tokio::runtime::Runtime,
    channel: Channel,
}

impl Harness {
    fn start_unlocked(target: TargetKind) -> io::Result<Self> {
        let grpc_port = free_localhost_port()?;
        let mut socks_port = free_localhost_port()?;
        while socks_port == grpc_port {
            socks_port = free_localhost_port()?;
        }

        let grpc_target = GrpcTarget::Tcp(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            grpc_port,
        )));
        let config = match target {
            TargetKind::Chimera => build_chimera_config(grpc_port, socks_port),
            TargetKind::Xray => build_xray_config(grpc_port, socks_port),
        };
        Self::start_with_config(target, grpc_target, config)
    }

    fn start_with_config(
        target: TargetKind,
        grpc_target: GrpcTarget,
        config: String,
    ) -> io::Result<Self> {
        let mut server = ServerProcess::spawn(target, &config)?;
        server.wait_until_ready(&grpc_target)?;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let channel = connect_channel_with_retry(&runtime, grpc_target.clone())
            .map_err(|err| {
                io::Error::other(format!(
                    "failed to connect grpc channel to {}: {err}; logs:\n{}",
                    target.as_str(),
                    server.logs()
                ))
            })?;

        Ok(Self {
            server,
            runtime,
            channel,
        })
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
        self.runtime
            .block_on(grpc_unary(self.channel.clone(), path, request))
    }

    fn target_result(&self, steps: Vec<CompatStepResult>) -> CompatTargetResult {
        CompatTargetResult {
            target: self.server.target,
            log_path: self.server.log_path.display().to_string(),
            workdir: self.server.workdir.display().to_string(),
            steps,
        }
    }
}

fn build_target_command(
    target: TargetKind,
    workdir: &Path,
) -> io::Result<(&'static str, Command)> {
    match target {
        TargetKind::Chimera => Ok((
            "config.json5",
            Command::new(env!("CARGO_BIN_EXE_chimera_server_app")),
        )),
        TargetKind::Xray => {
            let xray_bin = resolve_xray_bin();
            let mut command = Command::new(&xray_bin);
            command
                .arg("run")
                .arg("-c")
                .arg(workdir.join("config.json"));
            Ok(("config.json", command))
        }
    }
}

fn resolve_xray_bin() -> PathBuf {
    let candidate = env::var_os(XRAY_BIN_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root().join(DEFAULT_XRAY_BIN));
    if candidate.is_absolute() {
        candidate
    } else {
        workspace_root().join(candidate)
    }
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn unique_test_dir(prefix: &str) -> io::Result<PathBuf> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let pid = std::process::id();
    let test_id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir()
        .join(format!("{prefix}-grpc-compat-{pid}-{millis}-{test_id}"));
    fs::create_dir_all(&path)?;
    Ok(path)
}

fn free_localhost_port() -> io::Result<u16> {
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
    Ok(listener.local_addr()?.port())
}

#[cfg(target_os = "linux")]
fn build_chimera_abstract_config(socket_name: &str, socks_port: u16) -> String {
    format!(
        r#"{{
  "inbounds": [
    {{
      "listen": "127.0.0.1",
      "port": {socks_port},
      "protocol": "socks",
      "settings": {{
        "auth": "password",
        "accounts": [{{"user": "{TEST_USERNAME}", "pass": "{TEST_PASSWORD}"}}]
      }},
      "tag": "{SOCKS_TAG}"
    }},
    {{
      "listen": "@{socket_name}",
      "protocol": "tunnel",
      "tag": "{API_INBOUND_TAG}"
    }}
  ],
  "outbounds": [
    {{
      "protocol": "freedom",
      "tag": "{DIRECT_TAG}"
    }},
    {{
      "protocol": "freedom",
      "tag": "{API_OUTBOUND_TAG}"
    }}
  ],
  "api": {{
    "tag": "{API_OUTBOUND_TAG}",
    "services": [
      "StatsService",
      "HandlerService"
    ]
  }},
  "routing": {{"rules": [{{"type": "field", "inboundTag": ["{API_INBOUND_TAG}"], "outboundTag": "{API_OUTBOUND_TAG}"}}]}}
}}"#
    )
}

fn build_chimera_config(grpc_port: u16, socks_port: u16) -> String {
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
      "ObservatoryService"
    ]
  }},
  "routing": {{
    "domainStrategy": "AsIs",
    "balancers": [
      {{
        "tag": "{BALANCER_TAG}",
        "selector": ["{DIRECT_TAG}", "{BACKUP_TAG}"]
      }}
    ]
  }}
}}"#
    )
}

fn build_xray_config(grpc_port: u16, socks_port: u16) -> String {
    format!(
        r#"{{
  "log": {{
    "loglevel": "warning"
  }},
  "api": {{
    "tag": "{API_OUTBOUND_TAG}",
    "services": [
      "StatsService",
      "LoggerService",
      "HandlerService",
      "RoutingService"
    ]
  }},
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
    }},
    {{
      "listen": "127.0.0.1",
      "port": {grpc_port},
      "protocol": "dokodemo-door",
      "settings": {{
        "address": "127.0.0.1"
      }},
      "tag": "{API_INBOUND_TAG}"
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
    }},
    {{
      "protocol": "freedom",
      "tag": "{API_OUTBOUND_TAG}"
    }}
  ],
  "routing": {{
    "domainStrategy": "AsIs",
    "balancers": [
      {{
        "tag": "{BALANCER_TAG}",
        "selector": ["{DIRECT_TAG}", "{BACKUP_TAG}"]
      }}
    ],
    "rules": [
      {{
        "type": "field",
        "inboundTag": ["{API_INBOUND_TAG}"],
        "outboundTag": "{API_OUTBOUND_TAG}"
      }}
    ]
  }}
}}"#
    )
}

fn build_chimera_vless_multi_user_config(grpc_port: u16, vless_port: u16) -> String {
    format!(
        r#"{{
  "inbounds": [
    {{
      "listen": "127.0.0.1",
      "port": {vless_port},
      "protocol": "vless",
      "settings": {{
        "clients": [
          {{
            "id": "{VLESS_USER_A_ID}",
            "email": "{VLESS_USER_A_EMAIL}"
          }},
          {{
            "id": "{VLESS_USER_B_ID}",
            "email": "{VLESS_USER_B_EMAIL}"
          }}
        ],
        "decryption": "none"
      }},
      "tag": "{VLESS_TAG}"
    }}
  ],
  "outbounds": [
    {{
      "protocol": "freedom",
      "tag": "{DIRECT_TAG}"
    }}
  ],
  "api": {{
    "listen": "127.0.0.1:{grpc_port}",
    "services": [
      "HandlerService"
    ]
  }}
}}"#
    )
}

fn build_xray_vless_multi_user_config(grpc_port: u16, vless_port: u16) -> String {
    format!(
        r#"{{
  "log": {{
    "loglevel": "warning"
  }},
  "api": {{
    "tag": "{API_OUTBOUND_TAG}",
    "services": [
      "HandlerService"
    ]
  }},
  "inbounds": [
    {{
      "listen": "127.0.0.1",
      "port": {vless_port},
      "protocol": "vless",
      "settings": {{
        "clients": [
          {{
            "id": "{VLESS_USER_A_ID}",
            "email": "{VLESS_USER_A_EMAIL}"
          }},
          {{
            "id": "{VLESS_USER_B_ID}",
            "email": "{VLESS_USER_B_EMAIL}"
          }}
        ],
        "decryption": "none"
      }},
      "tag": "{VLESS_TAG}"
    }},
    {{
      "listen": "127.0.0.1",
      "port": {grpc_port},
      "protocol": "dokodemo-door",
      "settings": {{
        "address": "127.0.0.1"
      }},
      "tag": "{API_INBOUND_TAG}"
    }}
  ],
  "outbounds": [
    {{
      "protocol": "freedom",
      "tag": "{DIRECT_TAG}"
    }},
    {{
      "protocol": "freedom",
      "tag": "{API_OUTBOUND_TAG}"
    }}
  ],
  "routing": {{
    "rules": [
      {{
        "type": "field",
        "inboundTag": ["{API_INBOUND_TAG}"],
        "outboundTag": "{API_OUTBOUND_TAG}"
      }}
    ]
  }}
}}"#
    )
}

async fn connect_channel(target: GrpcTarget) -> io::Result<Channel> {
    match target {
        GrpcTarget::Tcp(addr) => {
            let endpoint = Endpoint::from_shared(format!("http://{addr}"))
                .map_err(|err| {
                    io::Error::other(format!("invalid grpc endpoint {addr}: {err}"))
                })?
                .connect_timeout(GRPC_CONNECT_ATTEMPT_TIMEOUT)
                .timeout(IO_TIMEOUT);
            endpoint.connect().await.map_err(|err| {
                io::Error::other(format!("failed connecting tcp grpc {addr}: {err}"))
            })
        }
        #[cfg(target_os = "linux")]
        GrpcTarget::AbstractUnix(name) => {
            let endpoint = Endpoint::from_static("http://localhost")
                .connect_timeout(GRPC_CONNECT_ATTEMPT_TIMEOUT)
                .timeout(IO_TIMEOUT);
            let channel = endpoint
                .connect_with_connector(tower::service_fn(move |_| {
                    let name = name.clone();
                    async move {
                        let addr =
                            UnixSocketAddr::from_abstract_name(name.as_bytes())
                                .map_err(io::Error::other)?;
                        let stream = StdUnixStream::connect_addr(&addr)
                            .map_err(io::Error::other)?;
                        stream.set_nonblocking(true).map_err(io::Error::other)?;
                        let stream = tokio::net::UnixStream::from_std(stream)
                            .map_err(io::Error::other)?;
                        Ok::<_, io::Error>(hyper_util::rt::TokioIo::new(stream))
                    }
                }))
                .await
                .map_err(|err| {
                    io::Error::other(format!(
                        "failed connecting abstract grpc: {err}"
                    ))
                })?;
            Ok(channel)
        }
    }
}

fn connect_channel_with_retry(
    runtime: &tokio::runtime::Runtime,
    target: GrpcTarget,
) -> io::Result<Channel> {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    let mut last_error = match runtime.block_on(connect_channel(target.clone())) {
        Ok(channel) => return Ok(channel),
        Err(error) => error,
    };
    while Instant::now() < deadline {
        thread::sleep(CONNECT_RETRY_INTERVAL);
        match runtime.block_on(connect_channel(target.clone())) {
            Ok(channel) => return Ok(channel),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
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
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready()
        .await
        .map_err(|err| Status::unknown(format!("grpc service not ready: {err}")))?;
    let codec = tonic_prost::ProstCodec::default();
    let path = PathAndQuery::from_static(path);
    let response = grpc.unary(Request::new(request), path, codec).await?;
    Ok(response.into_inner())
}

type CaseRunner = fn(&Harness, &Harness) -> CompatCaseResult;

struct CaseDef {
    name: &'static str,
    category: &'static str,
    mode: CaseMode,
    runner: CaseRunner,
}

fn case_def(
    name: &'static str,
    category: &'static str,
    mode: CaseMode,
    runner: CaseRunner,
) -> CaseDef {
    CaseDef {
        name,
        category,
        mode,
        runner,
    }
}

fn compat_cases() -> Vec<CaseDef> {
    vec![
        case_def(
            "HandlerService/ListInbounds",
            "query",
            CaseMode::Strict,
            case_list_inbounds,
        ),
        case_def(
            "HandlerService/GetInboundUsers",
            "query",
            CaseMode::Strict,
            case_get_inbound_users,
        ),
        case_def(
            "HandlerService/GetInboundUsersCount",
            "query",
            CaseMode::Strict,
            case_get_inbound_users_count,
        ),
        case_def(
            "HandlerService/ListOutbounds",
            "query",
            CaseMode::Strict,
            case_list_outbounds,
        ),
        case_def(
            "RoutingService/TestRoute",
            "query",
            CaseMode::Strict,
            case_test_route,
        ),
        case_def(
            "RoutingService/GetBalancerInfo",
            "query",
            CaseMode::Strict,
            case_get_balancer_info,
        ),
        case_def(
            "StatsService/GetStats",
            "query",
            CaseMode::Strict,
            case_get_stats,
        ),
        case_def(
            "StatsService/GetStatsOnline",
            "query",
            CaseMode::Strict,
            case_get_stats_online,
        ),
        case_def(
            "StatsService/GetStatsOnlineIpList",
            "query",
            CaseMode::Strict,
            case_get_stats_online_ip_list,
        ),
        case_def(
            "StatsService/GetAllOnlineUsers",
            "query",
            CaseMode::Strict,
            case_get_all_online_users,
        ),
        case_def(
            "HandlerService/AlterInbound AddUser",
            "mutation",
            CaseMode::Strict,
            case_alter_inbound_add_user,
        ),
        case_def(
            "HandlerService/AlterInbound RemoveUser",
            "mutation",
            CaseMode::Strict,
            case_alter_inbound_remove_user,
        ),
        case_def(
            "RoutingService/OverrideBalancerTarget set backup",
            "mutation",
            CaseMode::Strict,
            case_override_balancer_set,
        ),
        case_def(
            "RoutingService/OverrideBalancerTarget clear",
            "mutation",
            CaseMode::Strict,
            case_override_balancer_clear,
        ),
        case_def(
            "HandlerService/AddInbound",
            "mutation_probe",
            CaseMode::BaselineProbe,
            case_add_inbound_probe,
        ),
        case_def(
            "HandlerService/RemoveInbound",
            "mutation_probe",
            CaseMode::BaselineProbe,
            case_remove_inbound_probe,
        ),
        case_def(
            "HandlerService/AddOutbound",
            "mutation_probe",
            CaseMode::BaselineProbe,
            case_add_outbound_probe,
        ),
        case_def(
            "HandlerService/RemoveOutbound",
            "mutation_probe",
            CaseMode::BaselineProbe,
            case_remove_outbound_probe,
        ),
        case_def(
            "HandlerService/AlterOutbound",
            "mutation_probe",
            CaseMode::BaselineProbe,
            case_alter_outbound_probe,
        ),
        case_def(
            "RoutingService/AddRule",
            "mutation_probe",
            CaseMode::BaselineProbe,
            case_add_rule_probe,
        ),
        case_def(
            "RoutingService/RemoveRule",
            "mutation_probe",
            CaseMode::BaselineProbe,
            case_remove_rule_probe,
        ),
        case_def(
            "ObservatoryService/GetOutboundStatus",
            "informational",
            CaseMode::Informational,
            case_observatory_status,
        ),
    ]
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "runs Chimera control-plane calls over a Linux abstract Unix gRPC transport"]
fn chimera_grpc_abstract_unix_control_plane() {
    let _guard = acquire_global_test_lock();
    let socket_name = format!("chimera-grpc-abstract-{}", std::process::id());
    let socks_port = free_localhost_port().expect("allocate socks port");
    let harness = Harness::start_with_config(
        TargetKind::Chimera,
        GrpcTarget::AbstractUnix(socket_name.clone()),
        build_chimera_abstract_config(&socket_name, socks_port),
    )
    .expect("start abstract grpc harness");

    let _: GetAllOnlineUsersResponse = harness
        .unary(PATH_STATS_GET_ALL_ONLINE_USERS, GetAllOnlineUsersRequest {})
        .expect("stats rpc over abstract unix");
    let _: ListInboundsResponse = harness
        .unary(
            PATH_HANDLER_LIST_INBOUNDS,
            ListInboundsRequest {
                is_only_tags: false,
            },
        )
        .expect("handler rpc over abstract unix");
}

#[test]
#[ignore = "runs xray baseline gRPC compatibility matrix and writes target/grpc-xray-compat/report.{json,md}"]
fn grpc_all_interfaces_compat_with_xray_core() {
    trace_step("==== test grpc_all_interfaces_compat_with_xray_core start ====");
    let _guard = acquire_global_test_lock();

    let mut results = Vec::new();
    for case in compat_cases() {
        trace_step(format!("running case {}", case.name));
        match run_case(&case) {
            Ok(result) => results.push(result),
            Err(err) => results.push(infra_failure_result(&case, err)),
        }
    }

    let xray_bin = resolve_xray_bin();
    let xray_version = xray_version(&xray_bin);
    let report = build_report(results, xray_bin.display().to_string(), xray_version);
    write_report_artifacts(&report).expect("failed to write compatibility report");

    let failures = report
        .cases
        .iter()
        .filter(|case| matches!(case.status, CaseStatus::Failed))
        .map(|case| format!("[{}] {}", case.case.name, case.summary))
        .collect::<Vec<_>>();

    if !failures.is_empty() {
        panic!(
            "grpc compatibility report contains failures\n{}",
            failures.join("\n")
        );
    }
}

#[test]
#[ignore = "compares inbound mutation failure status codes with xray baseline"]
fn grpc_inbound_failure_status_compat_with_xray_core() {
    trace_step(
        "==== test grpc_inbound_failure_status_compat_with_xray_core start ====",
    );
    let _guard = acquire_global_test_lock();
    let chimera = Harness::start_unlocked(TargetKind::Chimera)
        .expect("failed to start Chimera harness");
    let xray = Harness::start_unlocked(TargetKind::Xray)
        .expect("failed to start Xray harness");

    let duplicate_add = |harness: &Harness| {
        let port = free_localhost_port().expect("allocate duplicate inbound port");
        let mut inbound = build_added_inbound_config(port);
        inbound.tag = SOCKS_TAG.to_string();
        let result: Result<AddInboundResponse, Status> = harness.unary(
            PATH_HANDLER_ADD_INBOUND,
            AddInboundRequest {
                inbound: Some(inbound),
            },
        );
        snapshot_from_result(result, |_| "ok".to_string())
    };
    let missing_remove = |harness: &Harness| {
        let result: Result<RemoveInboundResponse, Status> = harness.unary(
            PATH_HANDLER_REMOVE_INBOUND,
            RemoveInboundRequest {
                tag: "missing-inbound".to_string(),
            },
        );
        snapshot_from_result(result, |_| "ok".to_string())
    };
    let missing_alter = |harness: &Harness| {
        let operation = AddUserOperation {
            user: Some(User {
                level: 0,
                email: "missing@example.test".to_string(),
                account: Some(TypedMessage {
                    r#type: "xray.proxy.vless.Account".to_string(),
                    value: VlessAccount {
                        id: VLESS_ADDED_USER_ID.to_string(),
                        flow: String::new(),
                        reverse: None,
                    }
                    .encode_to_vec(),
                }),
            }),
        };
        let result: Result<AlterInboundResponse, Status> = harness.unary(
            PATH_HANDLER_ALTER_INBOUND,
            AlterInboundRequest {
                tag: "missing-inbound".to_string(),
                operation: Some(TypedMessage {
                    r#type: "xray.app.proxyman.command.AddUserOperation".to_string(),
                    value: operation.encode_to_vec(),
                }),
            },
        );
        snapshot_from_result(result, |_| "ok".to_string())
    };

    let xray_duplicate = duplicate_add(&xray);
    let chimera_duplicate = duplicate_add(&chimera);
    eprintln!(
        "duplicate AddInbound: xray={} chimera={}",
        xray_duplicate.raw, chimera_duplicate.raw
    );
    let xray_missing = missing_remove(&xray);
    let chimera_missing = missing_remove(&chimera);
    eprintln!(
        "missing RemoveInbound: xray={} chimera={}",
        xray_missing.raw, chimera_missing.raw
    );
    let xray_alter = missing_alter(&xray);
    let chimera_alter = missing_alter(&chimera);
    eprintln!(
        "missing AlterInbound: xray={} chimera={}",
        xray_alter.raw, chimera_alter.raw
    );
    assert_eq!(chimera_duplicate.grpc_code, xray_duplicate.grpc_code);
    assert_eq!(chimera_missing.grpc_code, xray_missing.grpc_code);
    assert_eq!(chimera_alter.grpc_code, xray_alter.grpc_code);
}

// Official release boundaries for 2e4c13d8 (failed tag rollback) and
// 760df396 (cancel a removed inbound). Do not infer a pass from a probe
// failure. The selected reference version determines a strict expectation.
fn lifecycle_version(version: &str) -> (u32, u32, u32) {
    let mut fields = version.split_whitespace();
    assert_eq!(fields.next(), Some("Xray"), "unexpected version: {version}");
    let mut parts = fields.next().expect("Xray version number").split('.');
    let mut num = || {
        parts
            .next()
            .unwrap()
            .parse()
            .expect("numeric release version")
    };
    (num(), num(), num())
}

#[test]
fn lifecycle_release_boundaries() {
    assert!(lifecycle_version("Xray 26.7.28 (Xray)") < (26, 11, 9));
    assert_eq!(lifecycle_version("Xray 26.11.9"), (26, 11, 9));
    assert_eq!(
        lifecycle_version("Xray 26.12.22 (Xray) Custom"),
        (26, 12, 22)
    );
}

#[test]
#[ignore = "compares RemoveInbound behavior for an already accepted SOCKS TCP tunnel"]
fn grpc_remove_inbound_checks_versioned_unmanaged_tunnel_lifetime() {
    trace_step(
        "==== test grpc_remove_inbound_checks_versioned_unmanaged_tunnel_lifetime start ====",
    );
    let _guard = acquire_global_test_lock();

    fn require_close(stream: &mut TcpStream) -> io::Result<()> {
        match stream.read(&mut [0u8; 1]) {
            Ok(0) => Ok(()),
            Ok(_) => Err(io::Error::other("unexpected bytes after removal")),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn run_target(target: TargetKind, expect_close: bool) -> io::Result<()> {
        let grpc_port = free_localhost_port()?;
        let mut socks_port = free_localhost_port()?;
        while socks_port == grpc_port {
            socks_port = free_localhost_port()?;
        }
        let echo_listener =
            TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
        let echo_addr = echo_listener.local_addr()?;
        let echo_thread = thread::spawn(move || -> io::Result<()> {
            let (mut stream, _) = echo_listener.accept()?;
            stream.set_read_timeout(Some(IO_TIMEOUT))?;
            stream.set_write_timeout(Some(IO_TIMEOUT))?;
            for payload in [b"before-remove".as_slice(), b"after-remove".as_slice()]
            {
                if expect_close && payload == b"after-remove" {
                    return require_close(&mut stream);
                }
                let mut buf = vec![0; payload.len()];
                stream.read_exact(&mut buf)?;
                if buf != payload {
                    return Err(io::Error::other("unexpected echo request"));
                }
                stream.write_all(&buf)?;
            }
            Ok(())
        });

        let config = match target {
            TargetKind::Chimera => build_chimera_config(grpc_port, socks_port),
            TargetKind::Xray => build_xray_config(grpc_port, socks_port),
        };
        let harness = Harness::start_with_config(
            target,
            GrpcTarget::Tcp(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                grpc_port,
            ))),
            config,
        )?;
        let socks_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, socks_port);
        let mut stream =
            TcpStream::connect_timeout(&SocketAddr::V4(socks_addr), IO_TIMEOUT)?;
        stream.set_read_timeout(Some(IO_TIMEOUT))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;

        stream.write_all(&[0x05, 0x01, 0x02])?;
        let mut method = [0u8; 2];
        stream.read_exact(&mut method)?;
        if method != [0x05, 0x02] {
            return Err(io::Error::other(format!(
                "unexpected SOCKS method response: {method:?}"
            )));
        }
        let username = TEST_USERNAME.as_bytes();
        let password = TEST_PASSWORD.as_bytes();
        let mut auth = Vec::with_capacity(3 + username.len() + password.len());
        auth.extend_from_slice(&[0x01, username.len() as u8]);
        auth.extend_from_slice(username);
        auth.push(password.len() as u8);
        auth.extend_from_slice(password);
        stream.write_all(&auth)?;
        let mut auth_reply = [0u8; 2];
        stream.read_exact(&mut auth_reply)?;
        if auth_reply != [0x01, 0x00] {
            return Err(io::Error::other(format!(
                "SOCKS auth failed: {auth_reply:?}"
            )));
        }

        let SocketAddr::V4(echo_addr) = echo_addr else {
            unreachable!();
        };
        let mut connect = vec![0x05, 0x01, 0x00, 0x01];
        connect.extend_from_slice(&echo_addr.ip().octets());
        connect.extend_from_slice(&echo_addr.port().to_be_bytes());
        stream.write_all(&connect)?;
        let mut connect_reply = [0u8; 10];
        stream.read_exact(&mut connect_reply)?;
        if connect_reply[1] != 0x00 {
            return Err(io::Error::other(format!(
                "SOCKS connect failed: {connect_reply:?}"
            )));
        }

        for payload in [b"before-remove".as_slice(), b"after-remove".as_slice()] {
            if payload == b"after-remove" {
                let _: RemoveInboundResponse = harness
                    .unary(
                        PATH_HANDLER_REMOVE_INBOUND,
                        RemoveInboundRequest {
                            tag: SOCKS_TAG.to_string(),
                        },
                    )
                    .map_err(|status| {
                        io::Error::other(format!("RemoveInbound failed: {status}"))
                    })?;
                thread::sleep(Duration::from_millis(50));
                if TcpStream::connect_timeout(
                    &SocketAddr::V4(socks_addr),
                    Duration::from_millis(200),
                )
                .is_ok()
                {
                    return Err(io::Error::other(
                        "removed SOCKS listener still accepts new TCP connections",
                    ));
                }
                if expect_close {
                    require_close(&mut stream)?;
                    break;
                }
            }
            stream.write_all(payload)?;
            let mut echoed = vec![0u8; payload.len()];
            stream.read_exact(&mut echoed)?;
            if echoed != payload {
                return Err(io::Error::other(format!(
                    "tunnel payload mismatch: {echoed:?}"
                )));
            }
        }

        echo_thread
            .join()
            .map_err(|_| io::Error::other("echo thread panicked"))??;
        Ok(())
    }

    let version = lifecycle_version(&xray_version(&resolve_xray_bin()));
    run_target(TargetKind::Xray, version >= (26, 12, 22))
        .expect("Xray tunnel lifetime should match the selected release");
    run_target(TargetKind::Chimera, false)
        .expect("Chimera preserves an unmanaged SOCKS tunnel after RemoveInbound");
}

#[test]
#[ignore = "records AddInbound bind-failure publication behavior for xray and chimera"]
fn grpc_add_inbound_bind_failure_rollback_baseline() {
    trace_step(
        "==== test grpc_add_inbound_bind_failure_rollback_baseline start ====",
    );
    let _guard = acquire_global_test_lock();

    fn probe(target: TargetKind) -> io::Result<(Code, bool, Code)> {
        let harness = Harness::start_unlocked(target)?;
        let occupied = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
        let occupied_port = occupied.local_addr()?.port();
        let first: Result<AddInboundResponse, Status> = harness.unary(
            PATH_HANDLER_ADD_INBOUND,
            AddInboundRequest {
                inbound: Some(build_added_inbound_config(occupied_port)),
            },
        );
        let first_code = first.expect_err("occupied AddInbound must fail").code();
        let listed: ListInboundsResponse = harness
            .unary(
                PATH_HANDLER_LIST_INBOUNDS,
                ListInboundsRequest { is_only_tags: true },
            )
            .map_err(|status| {
                io::Error::other(format!("ListInbounds failed: {status}"))
            })?;
        let retained = listed
            .inbounds
            .iter()
            .any(|inbound| inbound.tag == ADDED_INBOUND_TAG);
        drop(occupied);
        let second: Result<AddInboundResponse, Status> = harness.unary(
            PATH_HANDLER_ADD_INBOUND,
            AddInboundRequest {
                inbound: Some(build_added_inbound_config(occupied_port)),
            },
        );
        let second_code = match second {
            Ok(_) => Code::Ok,
            Err(status) => status.code(),
        };
        Ok((first_code, retained, second_code))
    }

    let xray = probe(TargetKind::Xray).expect("probe xray bind-failure behavior");
    let chimera =
        probe(TargetKind::Chimera).expect("probe chimera bind-failure behavior");
    eprintln!("bind failure baseline: xray={xray:?} chimera={chimera:?}");
    assert_eq!(xray.0, Code::Unknown);
    let version = lifecycle_version(&xray_version(&resolve_xray_bin()));
    if version >= (26, 11, 9) {
        assert!(!xray.1, "Xray rolls back a failed registration");
        assert_eq!(xray.2, Code::Ok);
    } else {
        assert!(xray.1, "older Xray retains the failed handler tag");
        assert_eq!(xray.2, Code::Unknown);
    }
    assert_eq!(chimera.0, Code::Unknown);
    assert!(
        !chimera.1,
        "Chimera intentionally rolls back failed publication"
    );
    assert_eq!(
        chimera.2,
        Code::Ok,
        "Chimera allows retry after the port becomes available"
    );
}

#[test]
#[ignore = "runs vless multi-user grpc compatibility against xray baseline"]
fn grpc_vless_multi_user_compat_with_xray_core() {
    trace_step("==== test grpc_vless_multi_user_compat_with_xray_core start ====");
    let _guard = acquire_global_test_lock();

    let chimera_grpc_port =
        free_localhost_port().expect("failed to allocate chimera grpc port");
    let mut chimera_vless_port =
        free_localhost_port().expect("failed to allocate chimera vless port");
    while chimera_vless_port == chimera_grpc_port {
        chimera_vless_port =
            free_localhost_port().expect("failed to re-allocate chimera vless port");
    }

    let mut xray_grpc_port =
        free_localhost_port().expect("failed to allocate xray grpc port");
    while xray_grpc_port == chimera_grpc_port || xray_grpc_port == chimera_vless_port
    {
        xray_grpc_port =
            free_localhost_port().expect("failed to re-allocate xray grpc port");
    }

    let mut xray_vless_port =
        free_localhost_port().expect("failed to allocate xray vless port");
    while xray_vless_port == chimera_grpc_port
        || xray_vless_port == chimera_vless_port
        || xray_vless_port == xray_grpc_port
    {
        xray_vless_port =
            free_localhost_port().expect("failed to re-allocate xray vless port");
    }

    let chimera = Harness::start_with_config(
        TargetKind::Chimera,
        GrpcTarget::Tcp(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            chimera_grpc_port,
        ))),
        build_chimera_vless_multi_user_config(chimera_grpc_port, chimera_vless_port),
    )
    .expect("failed to start chimera vless harness");
    let xray = Harness::start_with_config(
        TargetKind::Xray,
        GrpcTarget::Tcp(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            xray_grpc_port,
        ))),
        build_xray_vless_multi_user_config(xray_grpc_port, xray_vless_port),
    )
    .expect("failed to start xray vless harness");

    let chimera_steps = run_vless_multi_user_flow(&chimera);
    let xray_steps = run_vless_multi_user_flow(&xray);

    let initial_users = format!("users=[{VLESS_USER_A_EMAIL},{VLESS_USER_B_EMAIL}]");
    let users_after_add = format!(
        "users=[{VLESS_ADDED_USER_EMAIL},{VLESS_USER_A_EMAIL},{VLESS_USER_B_EMAIL}]"
    );
    let expected = [
        ("query-users-initial", initial_users.clone()),
        ("query-count-initial", "count=2".to_string()),
        ("mutate-add", "ok".to_string()),
        ("verify-users-after-add", users_after_add),
        ("verify-count-after-add", "count=3".to_string()),
        ("mutate-remove", "ok".to_string()),
        ("verify-users-after-remove", initial_users),
        ("verify-count-after-remove", "count=2".to_string()),
    ];
    for (target, steps) in [("chimera", &chimera_steps), ("xray", &xray_steps)] {
        assert_eq!(steps.len(), expected.len(), "{target} step count");
        for (step, (phase, value)) in steps.iter().zip(&expected) {
            assert_eq!(step.phase, *phase, "{target} step order");
            assert_eq!(
                step.snapshot.outcome, "ok",
                "{target} {phase} failed: {}",
                step.snapshot.raw
            );
            assert_eq!(
                step.snapshot.normalized, *value,
                "{target} {phase} returned unexpected data"
            );
        }
    }

    if !steps_match(&chimera_steps, &xray_steps) {
        panic!(
            "vless multi-user flow diverged: chimera={} xray={}",
            steps_normalized_summary(&chimera_steps),
            steps_normalized_summary(&xray_steps),
        );
    }
}

#[test]
#[ignore = "runs dynamic VLESS Reverse HandlerService compatibility against xray baseline"]
fn grpc_dynamic_vless_reverse_lifecycle_matches_xray_core() {
    trace_step(
        "==== test grpc_dynamic_vless_reverse_lifecycle_matches_xray_core start ====",
    );
    let _guard = acquire_global_test_lock();

    let chimera_grpc_port =
        free_localhost_port().expect("failed to allocate chimera grpc port");
    let mut chimera_vless_port =
        free_localhost_port().expect("failed to allocate chimera vless port");
    while chimera_vless_port == chimera_grpc_port {
        chimera_vless_port =
            free_localhost_port().expect("failed to re-allocate chimera vless port");
    }

    let mut xray_grpc_port =
        free_localhost_port().expect("failed to allocate xray grpc port");
    while xray_grpc_port == chimera_grpc_port || xray_grpc_port == chimera_vless_port
    {
        xray_grpc_port =
            free_localhost_port().expect("failed to re-allocate xray grpc port");
    }

    let mut xray_vless_port =
        free_localhost_port().expect("failed to allocate xray vless port");
    while xray_vless_port == chimera_grpc_port
        || xray_vless_port == chimera_vless_port
        || xray_vless_port == xray_grpc_port
    {
        xray_vless_port =
            free_localhost_port().expect("failed to re-allocate xray vless port");
    }

    let chimera = Harness::start_with_config(
        TargetKind::Chimera,
        GrpcTarget::Tcp(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            chimera_grpc_port,
        ))),
        build_chimera_vless_multi_user_config(chimera_grpc_port, chimera_vless_port),
    )
    .expect("failed to start chimera dynamic Reverse harness");
    let xray = Harness::start_with_config(
        TargetKind::Xray,
        GrpcTarget::Tcp(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            xray_grpc_port,
        ))),
        build_xray_vless_multi_user_config(xray_grpc_port, xray_vless_port),
    )
    .expect("failed to start xray dynamic Reverse harness");

    run_dynamic_reverse_lifecycle(&chimera, chimera_vless_port);
    run_dynamic_reverse_lifecycle(&xray, xray_vless_port);
}

fn run_case(case: &CaseDef) -> io::Result<CompatCaseResult> {
    let chimera = Harness::start_unlocked(TargetKind::Chimera)?;
    let xray = Harness::start_unlocked(TargetKind::Xray)?;
    Ok((case.runner)(&chimera, &xray))
}

fn infra_failure_result(case: &CaseDef, err: io::Error) -> CompatCaseResult {
    let snapshot = CompatSnapshot {
        outcome: "infra_error".to_string(),
        grpc_code: "n/a".to_string(),
        raw: err.to_string(),
        normalized: err.to_string(),
    };
    CompatCaseResult {
        case: describe_case(case),
        status: CaseStatus::Failed,
        summary: format!("failed to start harnesses: {err}"),
        xray: CompatTargetResult {
            target: TargetKind::Xray,
            log_path: String::new(),
            workdir: String::new(),
            steps: vec![CompatStepResult {
                phase: "infra".to_string(),
                request: "start harness".to_string(),
                snapshot: snapshot.clone(),
            }],
        },
        chimera: CompatTargetResult {
            target: TargetKind::Chimera,
            log_path: String::new(),
            workdir: String::new(),
            steps: vec![CompatStepResult {
                phase: "infra".to_string(),
                request: "start harness".to_string(),
                snapshot,
            }],
        },
    }
}

fn describe_case(case: &CaseDef) -> CompatCase {
    CompatCase {
        name: case.name.to_string(),
        category: case.category.to_string(),
        mode: match case.mode {
            CaseMode::Strict => "strict",
            CaseMode::Informational => "informational",
            CaseMode::BaselineProbe => "baseline_probe",
        }
        .to_string(),
    }
}

fn run_strict_query_case(
    case: &CaseDef,
    chimera: &Harness,
    xray: &Harness,
    request: &str,
    query: fn(&Harness) -> CompatSnapshot,
) -> CompatCaseResult {
    let chimera_step = CompatStepResult {
        phase: "query".to_string(),
        request: request.to_string(),
        snapshot: query(chimera),
    };
    let xray_step = CompatStepResult {
        phase: "query".to_string(),
        request: request.to_string(),
        snapshot: query(xray),
    };
    let matched = chimera_step.snapshot.normalized == xray_step.snapshot.normalized;

    CompatCaseResult {
        case: describe_case(case),
        status: if matched {
            CaseStatus::Passed
        } else {
            CaseStatus::Failed
        },
        summary: if matched {
            "query snapshot matches xray baseline".to_string()
        } else {
            format!(
                "query snapshot mismatch: chimera={} xray={}",
                chimera_step.snapshot.normalized, xray_step.snapshot.normalized
            )
        },
        xray: xray.target_result(vec![xray_step]),
        chimera: chimera.target_result(vec![chimera_step]),
    }
}

fn run_informational_case(
    case: &CaseDef,
    chimera: &Harness,
    xray: &Harness,
    request: &str,
    query: fn(&Harness) -> CompatSnapshot,
) -> CompatCaseResult {
    let chimera_step = CompatStepResult {
        phase: "query".to_string(),
        request: request.to_string(),
        snapshot: query(chimera),
    };
    let xray_step = CompatStepResult {
        phase: "query".to_string(),
        request: request.to_string(),
        snapshot: query(xray),
    };
    let matched = chimera_step.snapshot.normalized == xray_step.snapshot.normalized;

    CompatCaseResult {
        case: describe_case(case),
        status: CaseStatus::Informational,
        summary: if matched {
            "informational snapshot matches xray baseline".to_string()
        } else {
            format!(
                "informational difference: chimera={} xray={}",
                chimera_step.snapshot.normalized, xray_step.snapshot.normalized
            )
        },
        xray: xray.target_result(vec![xray_step]),
        chimera: chimera.target_result(vec![chimera_step]),
    }
}

fn run_mutation_case(
    case: &CaseDef,
    chimera: &Harness,
    xray: &Harness,
    xray_steps: Vec<CompatStepResult>,
    chimera_steps: Vec<CompatStepResult>,
) -> CompatCaseResult {
    let status = if steps_match(&chimera_steps, &xray_steps) {
        CaseStatus::Passed
    } else {
        CaseStatus::Failed
    };
    let summary = if matches!(status, CaseStatus::Passed) {
        "mutation side effects match xray baseline".to_string()
    } else {
        format!(
            "mutation side effects diverged: chimera={} xray={}",
            steps_normalized_summary(&chimera_steps),
            steps_normalized_summary(&xray_steps),
        )
    };

    CompatCaseResult {
        case: describe_case(case),
        status,
        summary,
        xray: xray.target_result(xray_steps),
        chimera: chimera.target_result(chimera_steps),
    }
}

fn run_probe_case(
    case: &CaseDef,
    chimera: &Harness,
    xray: &Harness,
    xray_steps: Vec<CompatStepResult>,
    chimera_steps: Vec<CompatStepResult>,
) -> CompatCaseResult {
    let xray_mutation = xray_steps
        .iter()
        .find(|step| step.phase == "mutate")
        .expect("probe case requires xray mutate step");

    let (status, summary) = if xray_mutation.snapshot.outcome != "ok" {
        (
            CaseStatus::Skipped,
            format!(
                "xray baseline does not support this request in current config: {}",
                xray_mutation.snapshot.normalized
            ),
        )
    } else if steps_match(&chimera_steps, &xray_steps) {
        (
            CaseStatus::Passed,
            "baseline-supported mutation matches xray baseline".to_string(),
        )
    } else {
        (
            CaseStatus::Failed,
            format!(
                "baseline-supported mutation diverged: chimera={} xray={}",
                steps_normalized_summary(&chimera_steps),
                steps_normalized_summary(&xray_steps),
            ),
        )
    };

    CompatCaseResult {
        case: describe_case(case),
        status,
        summary,
        xray: xray.target_result(xray_steps),
        chimera: chimera.target_result(chimera_steps),
    }
}

fn steps_match(
    chimera_steps: &[CompatStepResult],
    xray_steps: &[CompatStepResult],
) -> bool {
    chimera_steps.len() == xray_steps.len()
        && chimera_steps.iter().zip(xray_steps).all(|(chimera, xray)| {
            chimera.snapshot.normalized == xray.snapshot.normalized
        })
}

fn steps_normalized_summary(steps: &[CompatStepResult]) -> String {
    steps
        .iter()
        .map(|step| format!("{}={}", step.phase, step.snapshot.normalized))
        .collect::<Vec<_>>()
        .join("; ")
}

fn case_list_inbounds(chimera: &Harness, xray: &Harness) -> CompatCaseResult {
    let case = case_def(
        "HandlerService/ListInbounds",
        "query",
        CaseMode::Strict,
        case_list_inbounds,
    );
    run_strict_query_case(
        &case,
        chimera,
        xray,
        "ListInbounds(is_only_tags=true)",
        query_list_inbounds,
    )
}

fn case_get_inbound_users(chimera: &Harness, xray: &Harness) -> CompatCaseResult {
    let case = case_def(
        "HandlerService/GetInboundUsers",
        "query",
        CaseMode::Strict,
        case_get_inbound_users,
    );
    run_strict_query_case(
        &case,
        chimera,
        xray,
        "GetInboundUsers(tag=socks-grpc-e2e, email=\"\")",
        query_get_inbound_users,
    )
}

fn case_get_inbound_users_count(
    chimera: &Harness,
    xray: &Harness,
) -> CompatCaseResult {
    let case = case_def(
        "HandlerService/GetInboundUsersCount",
        "query",
        CaseMode::Strict,
        case_get_inbound_users_count,
    );
    run_strict_query_case(
        &case,
        chimera,
        xray,
        "GetInboundUsersCount(tag=socks-grpc-e2e, email=\"\")",
        query_get_inbound_users_count,
    )
}

fn case_list_outbounds(chimera: &Harness, xray: &Harness) -> CompatCaseResult {
    let case = case_def(
        "HandlerService/ListOutbounds",
        "query",
        CaseMode::Strict,
        case_list_outbounds,
    );
    run_strict_query_case(
        &case,
        chimera,
        xray,
        "ListOutbounds()",
        query_list_outbounds,
    )
}

fn case_test_route(chimera: &Harness, xray: &Harness) -> CompatCaseResult {
    let case = case_def(
        "RoutingService/TestRoute",
        "query",
        CaseMode::Strict,
        case_test_route,
    );
    run_strict_query_case(
        &case,
        chimera,
        xray,
        "TestRoute(inbound=socks-grpc-e2e, publish=false)",
        query_test_route,
    )
}

fn case_get_balancer_info(chimera: &Harness, xray: &Harness) -> CompatCaseResult {
    let case = case_def(
        "RoutingService/GetBalancerInfo",
        "query",
        CaseMode::Strict,
        case_get_balancer_info,
    );
    run_strict_query_case(
        &case,
        chimera,
        xray,
        "GetBalancerInfo(tag=balancer-a)",
        query_get_balancer_info,
    )
}

fn case_get_stats(chimera: &Harness, xray: &Harness) -> CompatCaseResult {
    let case = case_def(
        "StatsService/GetStats",
        "query",
        CaseMode::Strict,
        case_get_stats,
    );
    run_strict_query_case(
        &case,
        chimera,
        xray,
        "GetStats(name=inbound>>>non-existent>>>traffic>>>uplink, reset=false)",
        query_get_stats,
    )
}

fn case_get_stats_online(chimera: &Harness, xray: &Harness) -> CompatCaseResult {
    let case = case_def(
        "StatsService/GetStatsOnline",
        "query",
        CaseMode::Strict,
        case_get_stats_online,
    );
    run_strict_query_case(
        &case,
        chimera,
        xray,
        "GetStatsOnline(name=inbound>>>socks-grpc-e2e>>>online, reset=false)",
        query_get_stats_online,
    )
}

fn case_get_stats_online_ip_list(
    chimera: &Harness,
    xray: &Harness,
) -> CompatCaseResult {
    let case = case_def(
        "StatsService/GetStatsOnlineIpList",
        "query",
        CaseMode::Strict,
        case_get_stats_online_ip_list,
    );
    run_strict_query_case(
        &case,
        chimera,
        xray,
        "GetStatsOnlineIpList(name=inbound>>>socks-grpc-e2e>>>online, reset=false)",
        query_get_stats_online_ip_list,
    )
}

fn case_get_all_online_users(chimera: &Harness, xray: &Harness) -> CompatCaseResult {
    let case = case_def(
        "StatsService/GetAllOnlineUsers",
        "query",
        CaseMode::Strict,
        case_get_all_online_users,
    );
    run_strict_query_case(
        &case,
        chimera,
        xray,
        "GetAllOnlineUsers()",
        query_get_all_online_users,
    )
}

fn case_alter_inbound_add_user(
    chimera: &Harness,
    xray: &Harness,
) -> CompatCaseResult {
    let case = case_def(
        "HandlerService/AlterInbound AddUser",
        "mutation",
        CaseMode::Strict,
        case_alter_inbound_add_user,
    );

    let xray_steps = vec![
        mutate_add_user_step(xray),
        verify_get_inbound_users_step(xray, "verify-users"),
        verify_get_inbound_users_count_step(xray, "verify-count"),
    ];
    let chimera_steps = vec![
        mutate_add_user_step(chimera),
        verify_get_inbound_users_step(chimera, "verify-users"),
        verify_get_inbound_users_count_step(chimera, "verify-count"),
    ];

    run_mutation_case(&case, chimera, xray, xray_steps, chimera_steps)
}

fn case_alter_inbound_remove_user(
    chimera: &Harness,
    xray: &Harness,
) -> CompatCaseResult {
    let case = case_def(
        "HandlerService/AlterInbound RemoveUser",
        "mutation",
        CaseMode::Strict,
        case_alter_inbound_remove_user,
    );

    let xray_steps = vec![
        setup_add_user_step(xray),
        mutate_remove_user_step(xray),
        verify_get_inbound_users_step(xray, "verify-users"),
        verify_get_inbound_users_count_step(xray, "verify-count"),
    ];
    let chimera_steps = vec![
        setup_add_user_step(chimera),
        mutate_remove_user_step(chimera),
        verify_get_inbound_users_step(chimera, "verify-users"),
        verify_get_inbound_users_count_step(chimera, "verify-count"),
    ];

    run_mutation_case(&case, chimera, xray, xray_steps, chimera_steps)
}

fn case_override_balancer_set(
    chimera: &Harness,
    xray: &Harness,
) -> CompatCaseResult {
    let case = case_def(
        "RoutingService/OverrideBalancerTarget set backup",
        "mutation",
        CaseMode::Strict,
        case_override_balancer_set,
    );

    let xray_steps = vec![
        mutate_override_balancer_step(xray, "mutate", BACKUP_TAG),
        verify_get_balancer_info_step(xray, "verify"),
    ];
    let chimera_steps = vec![
        mutate_override_balancer_step(chimera, "mutate", BACKUP_TAG),
        verify_get_balancer_info_step(chimera, "verify"),
    ];

    run_mutation_case(&case, chimera, xray, xray_steps, chimera_steps)
}

fn case_override_balancer_clear(
    chimera: &Harness,
    xray: &Harness,
) -> CompatCaseResult {
    let case = case_def(
        "RoutingService/OverrideBalancerTarget clear",
        "mutation",
        CaseMode::Strict,
        case_override_balancer_clear,
    );

    let xray_steps = vec![
        setup_override_balancer_step(xray),
        mutate_override_balancer_step(xray, "mutate", ""),
        verify_get_balancer_info_step(xray, "verify"),
    ];
    let chimera_steps = vec![
        setup_override_balancer_step(chimera),
        mutate_override_balancer_step(chimera, "mutate", ""),
        verify_get_balancer_info_step(chimera, "verify"),
    ];

    run_mutation_case(&case, chimera, xray, xray_steps, chimera_steps)
}

fn case_add_inbound_probe(chimera: &Harness, xray: &Harness) -> CompatCaseResult {
    let case = case_def(
        "HandlerService/AddInbound",
        "mutation_probe",
        CaseMode::BaselineProbe,
        case_add_inbound_probe,
    );
    let xray_steps = vec![
        mutate_add_inbound_probe_step(xray),
        verify_list_inbounds_step(xray, "verify"),
    ];
    let chimera_steps = vec![
        mutate_add_inbound_probe_step(chimera),
        verify_list_inbounds_step(chimera, "verify"),
    ];
    run_probe_case(&case, chimera, xray, xray_steps, chimera_steps)
}

fn case_remove_inbound_probe(chimera: &Harness, xray: &Harness) -> CompatCaseResult {
    let case = case_def(
        "HandlerService/RemoveInbound",
        "mutation_probe",
        CaseMode::BaselineProbe,
        case_remove_inbound_probe,
    );
    let xray_steps = vec![
        mutate_remove_inbound_probe_step(xray),
        verify_list_inbounds_step(xray, "verify"),
    ];
    let chimera_steps = vec![
        mutate_remove_inbound_probe_step(chimera),
        verify_list_inbounds_step(chimera, "verify"),
    ];
    run_probe_case(&case, chimera, xray, xray_steps, chimera_steps)
}

fn case_add_outbound_probe(chimera: &Harness, xray: &Harness) -> CompatCaseResult {
    let case = case_def(
        "HandlerService/AddOutbound",
        "mutation_probe",
        CaseMode::BaselineProbe,
        case_add_outbound_probe,
    );
    let xray_steps = vec![
        mutate_add_outbound_probe_step(xray),
        verify_list_outbounds_step(xray, "verify"),
    ];
    let chimera_steps = vec![
        mutate_add_outbound_probe_step(chimera),
        verify_list_outbounds_step(chimera, "verify"),
    ];
    run_probe_case(&case, chimera, xray, xray_steps, chimera_steps)
}

fn case_remove_outbound_probe(
    chimera: &Harness,
    xray: &Harness,
) -> CompatCaseResult {
    let case = case_def(
        "HandlerService/RemoveOutbound",
        "mutation_probe",
        CaseMode::BaselineProbe,
        case_remove_outbound_probe,
    );
    let xray_steps = vec![
        mutate_remove_outbound_probe_step(xray),
        verify_list_outbounds_step(xray, "verify"),
    ];
    let chimera_steps = vec![
        mutate_remove_outbound_probe_step(chimera),
        verify_list_outbounds_step(chimera, "verify"),
    ];
    run_probe_case(&case, chimera, xray, xray_steps, chimera_steps)
}

fn case_alter_outbound_probe(chimera: &Harness, xray: &Harness) -> CompatCaseResult {
    let case = case_def(
        "HandlerService/AlterOutbound",
        "mutation_probe",
        CaseMode::BaselineProbe,
        case_alter_outbound_probe,
    );
    let xray_steps = vec![
        mutate_alter_outbound_probe_step(xray),
        verify_list_outbounds_step(xray, "verify"),
    ];
    let chimera_steps = vec![
        mutate_alter_outbound_probe_step(chimera),
        verify_list_outbounds_step(chimera, "verify"),
    ];
    run_probe_case(&case, chimera, xray, xray_steps, chimera_steps)
}

fn case_add_rule_probe(chimera: &Harness, xray: &Harness) -> CompatCaseResult {
    let case = case_def(
        "RoutingService/AddRule",
        "mutation_probe",
        CaseMode::BaselineProbe,
        case_add_rule_probe,
    );
    let xray_steps = vec![
        mutate_add_rule_probe_step(xray),
        verify_test_route_step(xray, "verify"),
    ];
    let chimera_steps = vec![
        mutate_add_rule_probe_step(chimera),
        verify_test_route_step(chimera, "verify"),
    ];
    run_probe_case(&case, chimera, xray, xray_steps, chimera_steps)
}

fn case_remove_rule_probe(chimera: &Harness, xray: &Harness) -> CompatCaseResult {
    let case = case_def(
        "RoutingService/RemoveRule",
        "informational",
        CaseMode::Informational,
        case_remove_rule_probe,
    );
    let xray_steps = vec![
        mutate_remove_rule_probe_step(xray),
        verify_test_route_step(xray, "verify"),
    ];
    let chimera_steps = vec![
        mutate_remove_rule_probe_step(chimera),
        verify_test_route_step(chimera, "verify"),
    ];
    let mut result = run_probe_case(&case, chimera, xray, xray_steps, chimera_steps);
    result.status = CaseStatus::Informational;
    if result
        .summary
        .starts_with("baseline-supported mutation diverged")
    {
        result.summary = format!("informational difference: {}", result.summary);
    }
    result
}

fn case_observatory_status(chimera: &Harness, xray: &Harness) -> CompatCaseResult {
    let case = case_def(
        "ObservatoryService/GetOutboundStatus",
        "informational",
        CaseMode::Informational,
        case_observatory_status,
    );
    run_informational_case(
        &case,
        chimera,
        xray,
        "GetOutboundStatus()",
        query_observatory_status,
    )
}

fn query_list_inbounds(harness: &Harness) -> CompatSnapshot {
    let result: Result<ListInboundsResponse, Status> = harness.unary(
        PATH_HANDLER_LIST_INBOUNDS,
        ListInboundsRequest { is_only_tags: true },
    );
    snapshot_from_result(result, |response| {
        let tags = response
            .inbounds
            .iter()
            .map(|inbound| inbound.tag.as_str())
            .filter(|tag| *tag != API_INBOUND_TAG)
            .map(str::to_string)
            .collect::<BTreeSet<_>>();
        format!("tags={}", join_strings(tags))
    })
}

fn query_get_inbound_users(harness: &Harness) -> CompatSnapshot {
    query_get_inbound_users_for_tag(harness, SOCKS_TAG)
}

fn query_get_inbound_users_for_tag(harness: &Harness, tag: &str) -> CompatSnapshot {
    let result: Result<GetInboundUserResponse, Status> = harness.unary(
        PATH_HANDLER_GET_INBOUND_USERS,
        GetInboundUserRequest {
            tag: tag.to_string(),
            email: String::new(),
        },
    );
    snapshot_from_result(result, |response| {
        let users = response
            .users
            .iter()
            .map(|user| user.email.clone())
            .collect::<BTreeSet<_>>();
        format!("users={}", join_strings(users))
    })
}

fn query_get_inbound_users_count(harness: &Harness) -> CompatSnapshot {
    query_get_inbound_users_count_for_tag(harness, SOCKS_TAG)
}

fn query_get_inbound_users_count_for_tag(
    harness: &Harness,
    tag: &str,
) -> CompatSnapshot {
    let result: Result<GetInboundUsersCountResponse, Status> = harness.unary(
        PATH_HANDLER_GET_INBOUND_USERS_COUNT,
        GetInboundUserRequest {
            tag: tag.to_string(),
            email: String::new(),
        },
    );
    snapshot_from_result(result, |response| format!("count={}", response.count))
}

fn query_list_outbounds(harness: &Harness) -> CompatSnapshot {
    let result: Result<ListOutboundsResponse, Status> =
        harness.unary(PATH_HANDLER_LIST_OUTBOUNDS, ListOutboundsRequest {});
    snapshot_from_result(result, |response| {
        let tags = response
            .outbounds
            .iter()
            .map(|outbound| outbound.tag.as_str())
            .filter(|tag| *tag != API_OUTBOUND_TAG)
            .map(str::to_string)
            .collect::<BTreeSet<_>>();
        format!("tags={}", join_strings(tags))
    })
}

fn query_test_route(harness: &Harness) -> CompatSnapshot {
    let result: Result<RoutingContext, Status> = harness.unary(
        PATH_ROUTING_TEST_ROUTE,
        TestRouteRequest {
            routing_context: Some(RoutingContext {
                inbound_tag: SOCKS_TAG.to_string(),
                outbound_group_tags: Vec::new(),
                outbound_tag: String::new(),
            }),
            field_selectors: Vec::new(),
            publish_result: false,
        },
    );
    snapshot_from_result(result, |response| {
        let groups = response
            .outbound_group_tags
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        format!(
            "inbound={} outbound={} groups={}",
            response.inbound_tag,
            response.outbound_tag,
            join_strings(groups),
        )
    })
}

fn query_get_balancer_info(harness: &Harness) -> CompatSnapshot {
    let result: Result<GetBalancerInfoResponse, Status> = harness.unary(
        PATH_ROUTING_GET_BALANCER_INFO,
        GetBalancerInfoRequest {
            tag: BALANCER_TAG.to_string(),
        },
    );
    snapshot_from_result(result, |response| {
        let override_target = response
            .balancer
            .as_ref()
            .and_then(|balancer| balancer.r#override.as_ref())
            .map(|item| item.target.as_str())
            .unwrap_or("");
        let targets = response
            .balancer
            .as_ref()
            .and_then(|balancer| balancer.principle_target.as_ref())
            .map(|info| info.tag.iter().cloned().collect::<BTreeSet<_>>())
            .unwrap_or_default();
        format!(
            "override={} targets={}",
            override_target,
            join_strings(targets),
        )
    })
}

fn query_get_stats(harness: &Harness) -> CompatSnapshot {
    let result: Result<GetStatsResponse, Status> = harness.unary(
        PATH_STATS_GET_STATS,
        GetStatsRequest {
            name: "inbound>>>non-existent>>>traffic>>>uplink".to_string(),
            reset: false,
        },
    );
    snapshot_from_result(result, |response| match &response.stat {
        Some(stat) => format!("stat:{}={}", stat.name, stat.value),
        None => "stat:none".to_string(),
    })
}

fn query_get_stats_online(harness: &Harness) -> CompatSnapshot {
    let result: Result<GetStatsResponse, Status> = harness.unary(
        PATH_STATS_GET_STATS_ONLINE,
        GetStatsRequest {
            name: format!("inbound>>>{SOCKS_TAG}>>>online"),
            reset: false,
        },
    );
    snapshot_from_result(result, |response| match &response.stat {
        Some(stat) => format!("stat:{}={}", stat.name, stat.value),
        None => "stat:none".to_string(),
    })
}

fn query_get_stats_online_ip_list(harness: &Harness) -> CompatSnapshot {
    let result: Result<GetStatsOnlineIpListResponse, Status> = harness.unary(
        PATH_STATS_GET_STATS_ONLINE_IP_LIST,
        GetStatsRequest {
            name: format!("inbound>>>{SOCKS_TAG}>>>online"),
            reset: false,
        },
    );
    snapshot_from_result(result, |response| {
        let mut ips = BTreeMap::new();
        for (key, value) in &response.ips {
            ips.insert(key.clone(), *value);
        }
        format!("name={} ips={}", response.name, format_map(ips))
    })
}

fn query_get_all_online_users(harness: &Harness) -> CompatSnapshot {
    let result: Result<GetAllOnlineUsersResponse, Status> =
        harness.unary(PATH_STATS_GET_ALL_ONLINE_USERS, GetAllOnlineUsersRequest {});
    snapshot_from_result(result, |response| {
        let users = response.users.iter().cloned().collect::<BTreeSet<_>>();
        format!("users={}", join_strings(users))
    })
}

fn query_observatory_status(harness: &Harness) -> CompatSnapshot {
    let result: Result<GetOutboundStatusResponse, Status> = harness.unary(
        PATH_OBSERVATORY_GET_OUTBOUND_STATUS,
        GetOutboundStatusRequest {},
    );
    snapshot_from_result(result, |response| {
        let statuses = response
            .status
            .as_ref()
            .map(|item| {
                item.status
                    .iter()
                    .map(|status| {
                        format!("{}:{}", status.outbound_tag, status.alive)
                    })
                    .collect::<BTreeSet<_>>()
            })
            .unwrap_or_default();
        format!("statuses={}", join_strings(statuses))
    })
}

fn localhost_ip_or_domain() -> IpOrDomain {
    IpOrDomain {
        address: Some(ip_or_domain::Address::Ip(
            Ipv4Addr::LOCALHOST.octets().to_vec(),
        )),
    }
}

fn build_added_inbound_config(port: u16) -> InboundHandlerConfig {
    let mut accounts = HashMap::new();
    accounts.insert(TEST_USERNAME.to_string(), TEST_PASSWORD.to_string());

    InboundHandlerConfig {
        tag: ADDED_INBOUND_TAG.to_string(),
        receiver_settings: Some(TypedMessage {
            r#type: "xray.app.proxyman.ReceiverConfig".to_string(),
            value: ReceiverConfig {
                port_list: Some(PortList {
                    range: vec![PortRange {
                        from: port as u32,
                        to: port as u32,
                    }],
                }),
                listen: Some(localhost_ip_or_domain()),
            }
            .encode_to_vec(),
        }),
        proxy_settings: Some(TypedMessage {
            r#type: "xray.proxy.socks.ServerConfig".to_string(),
            value: SocksServerConfig {
                auth_type: SocksAuthType::Password as i32,
                accounts,
                address: Some(localhost_ip_or_domain()),
                udp_enabled: false,
                user_level: 0,
            }
            .encode_to_vec(),
        }),
    }
}

fn build_added_outbound_config() -> OutboundHandlerConfig {
    OutboundHandlerConfig {
        tag: ADDED_OUTBOUND_TAG.to_string(),
        sender_settings: None,
        proxy_settings: Some(TypedMessage {
            r#type: "xray.proxy.freedom.Config".to_string(),
            value: FreedomConfig::default().encode_to_vec(),
        }),
        expire: 0,
        comment: String::new(),
    }
}

fn mutate_add_user_step(harness: &Harness) -> CompatStepResult {
    grpc_step(
        "mutate",
        "AlterInbound(AddUserOperation)",
        mutate_add_user(harness),
    )
}

fn setup_add_user_step(harness: &Harness) -> CompatStepResult {
    grpc_step(
        "setup",
        "AlterInbound(AddUserOperation)",
        mutate_add_user(harness),
    )
}

fn mutate_add_user(harness: &Harness) -> CompatSnapshot {
    let add_operation = AddUserOperation {
        user: Some(User {
            level: 0,
            email: ADDED_USER.to_string(),
            account: Some(TypedMessage {
                r#type: "xray.proxy.socks.Account".to_string(),
                value: SocksAccount {
                    username: ADDED_USER.to_string(),
                    password: ADDED_PASSWORD.to_string(),
                }
                .encode_to_vec(),
            }),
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
    snapshot_from_result(result, |_| "ok".to_string())
}

fn mutate_remove_user_step(harness: &Harness) -> CompatStepResult {
    let remove_operation = RemoveUserOperation {
        email: ADDED_USER.to_string(),
    };
    let result: Result<AlterInboundResponse, Status> = harness.unary(
        PATH_HANDLER_ALTER_INBOUND,
        AlterInboundRequest {
            tag: SOCKS_TAG.to_string(),
            operation: Some(TypedMessage {
                r#type: "xray.app.proxyman.command.RemoveUserOperation".to_string(),
                value: remove_operation.encode_to_vec(),
            }),
        },
    );
    grpc_step(
        "mutate",
        "AlterInbound(RemoveUserOperation)",
        snapshot_from_result(result, |_| "ok".to_string()),
    )
}

fn mutate_add_vless_user_snapshot(harness: &Harness, tag: &str) -> CompatSnapshot {
    let add_operation = AddUserOperation {
        user: Some(User {
            level: 0,
            email: VLESS_ADDED_USER_EMAIL.to_string(),
            account: Some(TypedMessage {
                r#type: "xray.proxy.vless.Account".to_string(),
                value: VlessAccount {
                    id: VLESS_ADDED_USER_ID.to_string(),
                    flow: String::new(),
                    reverse: None,
                }
                .encode_to_vec(),
            }),
        }),
    };
    let result: Result<AlterInboundResponse, Status> = harness.unary(
        PATH_HANDLER_ALTER_INBOUND,
        AlterInboundRequest {
            tag: tag.to_string(),
            operation: Some(TypedMessage {
                r#type: "xray.app.proxyman.command.AddUserOperation".to_string(),
                value: add_operation.encode_to_vec(),
            }),
        },
    );
    snapshot_from_result(result, |_| "ok".to_string())
}

fn mutate_remove_user_snapshot(
    harness: &Harness,
    tag: &str,
    email: &str,
) -> CompatSnapshot {
    let remove_operation = RemoveUserOperation {
        email: email.to_string(),
    };
    let result: Result<AlterInboundResponse, Status> = harness.unary(
        PATH_HANDLER_ALTER_INBOUND,
        AlterInboundRequest {
            tag: tag.to_string(),
            operation: Some(TypedMessage {
                r#type: "xray.app.proxyman.command.RemoveUserOperation".to_string(),
                value: remove_operation.encode_to_vec(),
            }),
        },
    );
    snapshot_from_result(result, |_| "ok".to_string())
}

fn run_vless_multi_user_flow(harness: &Harness) -> Vec<CompatStepResult> {
    vec![
        grpc_step(
            "query-users-initial",
            &format!("GetInboundUsers(tag={VLESS_TAG}, email=\"\")"),
            query_get_inbound_users_for_tag(harness, VLESS_TAG),
        ),
        grpc_step(
            "query-count-initial",
            &format!("GetInboundUsersCount(tag={VLESS_TAG}, email=\"\")"),
            query_get_inbound_users_count_for_tag(harness, VLESS_TAG),
        ),
        grpc_step(
            "mutate-add",
            "AlterInbound(AddUserOperation:vless)",
            mutate_add_vless_user_snapshot(harness, VLESS_TAG),
        ),
        grpc_step(
            "verify-users-after-add",
            &format!("GetInboundUsers(tag={VLESS_TAG}, email=\"\")"),
            query_get_inbound_users_for_tag(harness, VLESS_TAG),
        ),
        grpc_step(
            "verify-count-after-add",
            &format!("GetInboundUsersCount(tag={VLESS_TAG}, email=\"\")"),
            query_get_inbound_users_count_for_tag(harness, VLESS_TAG),
        ),
        grpc_step(
            "mutate-remove",
            "AlterInbound(RemoveUserOperation:vless)",
            mutate_remove_user_snapshot(harness, VLESS_TAG, VLESS_ADDED_USER_EMAIL),
        ),
        grpc_step(
            "verify-users-after-remove",
            &format!("GetInboundUsers(tag={VLESS_TAG}, email=\"\")"),
            query_get_inbound_users_for_tag(harness, VLESS_TAG),
        ),
        grpc_step(
            "verify-count-after-remove",
            &format!("GetInboundUsersCount(tag={VLESS_TAG}, email=\"\")"),
            query_get_inbound_users_count_for_tag(harness, VLESS_TAG),
        ),
    ]
}

fn run_dynamic_reverse_lifecycle(harness: &Harness, vless_port: u16) {
    let add_operation = AddUserOperation {
        user: Some(User {
            level: 7,
            email: VLESS_REVERSE_DYNAMIC_EMAIL.to_string(),
            account: Some(TypedMessage {
                r#type: "xray.proxy.vless.Account".to_string(),
                value: VlessAccount {
                    id: VLESS_REVERSE_DYNAMIC_ID.to_string(),
                    flow: String::new(),
                    reverse: Some(VlessReverse {
                        tag: VLESS_REVERSE_DYNAMIC_TAG.to_string(),
                    }),
                }
                .encode_to_vec(),
            }),
        }),
    };
    let _: AlterInboundResponse = harness
        .unary(
            PATH_HANDLER_ALTER_INBOUND,
            AlterInboundRequest {
                tag: VLESS_TAG.to_string(),
                operation: Some(TypedMessage {
                    r#type: "xray.app.proxyman.command.AddUserOperation".to_string(),
                    value: add_operation.encode_to_vec(),
                }),
            },
        )
        .expect("dynamic Reverse AddUser RPC must succeed");

    let users: GetInboundUserResponse = harness
        .unary(
            PATH_HANDLER_GET_INBOUND_USERS,
            GetInboundUserRequest {
                tag: VLESS_TAG.to_string(),
                email: VLESS_REVERSE_DYNAMIC_EMAIL.to_string(),
            },
        )
        .expect("query dynamic Reverse user");
    assert_eq!(users.users.len(), 1);
    assert_eq!(users.users[0].email, VLESS_REVERSE_DYNAMIC_EMAIL);
    assert_eq!(users.users[0].level, 7);
    assert!(
        !list_outbound_tags(harness)
            .expect("list outbounds before Reverse auth")
            .contains(VLESS_REVERSE_DYNAMIC_TAG),
        "Reverse route must be lazy until command 0x04 authenticates"
    );

    let physical =
        trigger_vless_reverse_session(vless_port, VLESS_REVERSE_DYNAMIC_ID)
            .expect("dynamic Reverse user must authorize command 0x04");
    wait_for_outbound_tag(harness, VLESS_REVERSE_DYNAMIC_TAG, true)
        .expect("authenticated Reverse session must publish its route");

    let remove_operation = RemoveUserOperation {
        email: VLESS_REVERSE_DYNAMIC_EMAIL.to_string(),
    };
    let _: AlterInboundResponse = harness
        .unary(
            PATH_HANDLER_ALTER_INBOUND,
            AlterInboundRequest {
                tag: VLESS_TAG.to_string(),
                operation: Some(TypedMessage {
                    r#type: "xray.app.proxyman.command.RemoveUserOperation"
                        .to_string(),
                    value: remove_operation.encode_to_vec(),
                }),
            },
        )
        .expect("dynamic Reverse RemoveUser RPC must succeed");
    wait_for_outbound_tag(harness, VLESS_REVERSE_DYNAMIC_TAG, false)
        .expect("RemoveUser must unpublish the dynamic Reverse route");

    let users: GetInboundUserResponse = harness
        .unary(
            PATH_HANDLER_GET_INBOUND_USERS,
            GetInboundUserRequest {
                tag: VLESS_TAG.to_string(),
                email: String::new(),
            },
        )
        .expect("query users after dynamic Reverse removal");
    assert!(
        users
            .users
            .iter()
            .all(|user| user.email != VLESS_REVERSE_DYNAMIC_EMAIL),
        "removed Reverse user must disappear from the UserManager list"
    );

    // Keep the authenticated physical Reverse connection alive through
    // RemoveUser. Xray removes the handler mapping but does not synchronously
    // invalidate an already-held worker reference.
    drop(physical);
}

fn list_outbound_tags(harness: &Harness) -> Result<BTreeSet<String>, Status> {
    let response: ListOutboundsResponse =
        harness.unary(PATH_HANDLER_LIST_OUTBOUNDS, ListOutboundsRequest {})?;
    Ok(response
        .outbounds
        .into_iter()
        .map(|outbound| outbound.tag)
        .collect())
}

fn wait_for_outbound_tag(
    harness: &Harness,
    tag: &str,
    expected: bool,
) -> io::Result<()> {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        let tags = list_outbound_tags(harness).map_err(|error| {
            io::Error::other(format!("ListOutbounds failed: {error}"))
        })?;
        if tags.contains(tag) == expected {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "timed out waiting for outbound tag {tag:?} presence={expected}; current={tags:?}"
                ),
            ));
        }
        thread::sleep(CONNECT_RETRY_INTERVAL);
    }
}

fn trigger_vless_reverse_session(port: u16, user_id: &str) -> io::Result<TcpStream> {
    let address = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    let mut stream = loop {
        match TcpStream::connect_timeout(&address, GRPC_CONNECT_ATTEMPT_TIMEOUT) {
            Ok(stream) => break stream,
            Err(error) if Instant::now() < deadline => {
                let _ = error;
                thread::sleep(CONNECT_RETRY_INTERVAL);
            }
            Err(error) => return Err(error),
        }
    };
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    let mut request = Vec::with_capacity(19);
    request.push(0);
    request.extend_from_slice(&parse_uuid_bytes(user_id)?);
    request.push(0);
    request.push(4);
    stream.write_all(&request)?;

    let mut response = [0u8; 2];
    stream.read_exact(&mut response)?;
    if response != [0, 0] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected VLESS Reverse response header: {response:?}"),
        ));
    }
    Ok(stream)
}

fn parse_uuid_bytes(value: &str) -> io::Result<[u8; 16]> {
    let compact = value.chars().filter(|ch| *ch != '-').collect::<String>();
    if compact.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid UUID length for {value:?}"),
        ));
    }
    let mut bytes = [0u8; 16];
    for (index, slot) in bytes.iter_mut().enumerate() {
        let offset = index * 2;
        *slot =
            u8::from_str_radix(&compact[offset..offset + 2], 16).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid UUID hex for {value:?}"),
                )
            })?;
    }
    Ok(bytes)
}

fn mutate_override_balancer_step(
    harness: &Harness,
    phase: &str,
    target: &str,
) -> CompatStepResult {
    let result: Result<OverrideBalancerTargetResponse, Status> = harness.unary(
        PATH_ROUTING_OVERRIDE_BALANCER_TARGET,
        OverrideBalancerTargetRequest {
            balancer_tag: BALANCER_TAG.to_string(),
            target: target.to_string(),
        },
    );
    grpc_step(
        phase,
        &format!("OverrideBalancerTarget(target={target})"),
        snapshot_from_result(result, |_| {
            if target.is_empty() {
                "ok:cleared".to_string()
            } else {
                format!("ok:{target}")
            }
        }),
    )
}

fn setup_override_balancer_step(harness: &Harness) -> CompatStepResult {
    mutate_override_balancer_step(harness, "setup", BACKUP_TAG)
}

fn mutate_add_inbound_probe_step(harness: &Harness) -> CompatStepResult {
    let inbound_port = free_localhost_port()
        .expect("failed to allocate localhost port for added inbound");
    let result: Result<AddInboundResponse, Status> = harness.unary(
        PATH_HANDLER_ADD_INBOUND,
        AddInboundRequest {
            inbound: Some(build_added_inbound_config(inbound_port)),
        },
    );
    grpc_step(
        "mutate",
        "AddInbound(tag=grpc-e2e-added-inbound, protocol=socks)",
        snapshot_from_result(result, |_| "ok".to_string()),
    )
}

fn mutate_remove_inbound_probe_step(harness: &Harness) -> CompatStepResult {
    let result: Result<RemoveInboundResponse, Status> = harness.unary(
        PATH_HANDLER_REMOVE_INBOUND,
        RemoveInboundRequest {
            tag: SOCKS_TAG.to_string(),
        },
    );
    grpc_step(
        "mutate",
        "RemoveInbound(tag=socks-grpc-e2e)",
        snapshot_from_result(result, |_| "ok".to_string()),
    )
}

fn mutate_add_outbound_probe_step(harness: &Harness) -> CompatStepResult {
    let result: Result<AddOutboundResponse, Status> = harness.unary(
        PATH_HANDLER_ADD_OUTBOUND,
        AddOutboundRequest {
            outbound: Some(build_added_outbound_config()),
        },
    );
    grpc_step(
        "mutate",
        "AddOutbound(tag=grpc-e2e-added-outbound, protocol=freedom)",
        snapshot_from_result(result, |_| "ok".to_string()),
    )
}

fn mutate_remove_outbound_probe_step(harness: &Harness) -> CompatStepResult {
    let result: Result<RemoveOutboundResponse, Status> = harness.unary(
        PATH_HANDLER_REMOVE_OUTBOUND,
        RemoveOutboundRequest {
            tag: DIRECT_TAG.to_string(),
        },
    );
    grpc_step(
        "mutate",
        "RemoveOutbound(tag=direct)",
        snapshot_from_result(result, |_| "ok".to_string()),
    )
}

fn mutate_alter_outbound_probe_step(harness: &Harness) -> CompatStepResult {
    let result: Result<AlterOutboundResponse, Status> = harness.unary(
        PATH_HANDLER_ALTER_OUTBOUND,
        AlterOutboundRequest {
            tag: DIRECT_TAG.to_string(),
            operation: Some(TypedMessage {
                r#type: "xray.proxy.freedom.Config".to_string(),
                value: FreedomConfig::default().encode_to_vec(),
            }),
        },
    );
    grpc_step(
        "mutate",
        "AlterOutbound(tag=direct, operation=FreedomConfig())",
        snapshot_from_result(result, |_| "ok".to_string()),
    )
}

fn mutate_add_rule_probe_step(harness: &Harness) -> CompatStepResult {
    let result: Result<AddRuleResponse, Status> = harness.unary(
        PATH_ROUTING_ADD_RULE,
        AddRuleRequest {
            config: None,
            should_append: false,
        },
    );
    grpc_step(
        "mutate",
        "AddRule(config=None, should_append=false)",
        snapshot_from_result(result, |_| "ok".to_string()),
    )
}

fn mutate_remove_rule_probe_step(harness: &Harness) -> CompatStepResult {
    let result: Result<RemoveRuleResponse, Status> = harness.unary(
        PATH_ROUTING_REMOVE_RULE,
        RemoveRuleRequest {
            rule_tag: "rule-a".to_string(),
        },
    );
    grpc_step(
        "mutate",
        "RemoveRule(rule_tag=rule-a)",
        snapshot_from_result(result, |_| "ok".to_string()),
    )
}

fn verify_get_inbound_users_step(
    harness: &Harness,
    phase: &str,
) -> CompatStepResult {
    grpc_step(
        phase,
        "GetInboundUsers(tag=socks-grpc-e2e, email=\"\")",
        query_get_inbound_users(harness),
    )
}

fn verify_get_inbound_users_count_step(
    harness: &Harness,
    phase: &str,
) -> CompatStepResult {
    grpc_step(
        phase,
        "GetInboundUsersCount(tag=socks-grpc-e2e, email=\"\")",
        query_get_inbound_users_count(harness),
    )
}

fn verify_get_balancer_info_step(
    harness: &Harness,
    phase: &str,
) -> CompatStepResult {
    grpc_step(
        phase,
        "GetBalancerInfo(tag=balancer-a)",
        query_get_balancer_info(harness),
    )
}

fn verify_list_inbounds_step(harness: &Harness, phase: &str) -> CompatStepResult {
    grpc_step(
        phase,
        "ListInbounds(is_only_tags=true)",
        query_list_inbounds(harness),
    )
}

fn verify_list_outbounds_step(harness: &Harness, phase: &str) -> CompatStepResult {
    grpc_step(phase, "ListOutbounds()", query_list_outbounds(harness))
}

fn verify_test_route_step(harness: &Harness, phase: &str) -> CompatStepResult {
    grpc_step(
        phase,
        "TestRoute(inbound=socks-grpc-e2e, publish=false)",
        query_test_route(harness),
    )
}

fn grpc_step(
    phase: &str,
    request: &str,
    snapshot: CompatSnapshot,
) -> CompatStepResult {
    CompatStepResult {
        phase: phase.to_string(),
        request: request.to_string(),
        snapshot,
    }
}

fn snapshot_from_result<T>(
    result: Result<T, Status>,
    on_ok: impl FnOnce(&T) -> String,
) -> CompatSnapshot {
    match result {
        Ok(response) => {
            let raw = on_ok(&response);
            CompatSnapshot {
                outcome: "ok".to_string(),
                grpc_code: Code::Ok.to_string(),
                normalized: raw.clone(),
                raw,
            }
        }
        Err(status) => {
            let raw = format!("status:{:?}:{}", status.code(), status.message());
            CompatSnapshot {
                outcome: "status".to_string(),
                grpc_code: format!("{:?}", status.code()),
                normalized: normalize_status_message(
                    status.code(),
                    status.message(),
                ),
                raw,
            }
        }
    }
}

fn normalize_status_message(code: Code, message: &str) -> String {
    let trimmed = message.trim().trim_end_matches('.');
    let squashed = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    format!("status:{code:?}:{squashed}")
}

fn join_strings(values: impl IntoIterator<Item = String>) -> String {
    let collected = values.into_iter().collect::<Vec<_>>();
    if collected.is_empty() {
        "[]".to_string()
    } else {
        format!("[{}]", collected.join(","))
    }
}

fn format_map(values: BTreeMap<String, i64>) -> String {
    let parts = values
        .into_iter()
        .map(|(key, value)| format!("{key}:{value}"))
        .collect::<Vec<_>>();
    if parts.is_empty() {
        "{}".to_string()
    } else {
        format!("{{{}}}", parts.join(","))
    }
}

fn build_report(
    cases: Vec<CompatCaseResult>,
    xray_bin: String,
    xray_version: String,
) -> CompatReport {
    let passed = cases
        .iter()
        .filter(|case| matches!(case.status, CaseStatus::Passed))
        .count();
    let failed = cases
        .iter()
        .filter(|case| matches!(case.status, CaseStatus::Failed))
        .count();
    let skipped = cases
        .iter()
        .filter(|case| matches!(case.status, CaseStatus::Skipped))
        .count();
    let informational = cases
        .iter()
        .filter(|case| matches!(case.status, CaseStatus::Informational))
        .count();

    CompatReport {
        generated_at_unix_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
        xray_version,
        xray_bin,
        config_summary: vec![
            "shared logical config: socks inbound, direct/backup outbounds, api listener, routing balancer".to_string(),
            "query comparisons normalize away xray api plumbing tags api-in/api".to_string(),
            "baseline probe cases are skipped when xray does not support the request in the current config".to_string(),
        ],
        passed,
        failed,
        skipped,
        informational,
        cases,
    }
}

fn report_output_dir() -> PathBuf {
    workspace_root().join("target/grpc-xray-compat")
}

fn write_report_artifacts(report: &CompatReport) -> io::Result<()> {
    let output_dir = report_output_dir();
    fs::create_dir_all(&output_dir)?;

    let report_json = serde_json::to_string_pretty(report)
        .map_err(|err| io::Error::other(err.to_string()))?;
    fs::write(output_dir.join("report.json"), report_json)?;
    fs::write(output_dir.join("report.md"), render_markdown_report(report))?;
    Ok(())
}

fn render_markdown_report(report: &CompatReport) -> String {
    let mut out = String::new();
    out.push_str("# gRPC Compatibility Report\n\n");
    out.push_str(&format!("- Xray binary: `{}`\n", report.xray_bin));
    out.push_str(&format!(
        "- Xray version: `{}`\n",
        report.xray_version.trim()
    ));
    out.push_str(&format!(
        "- Totals: passed={} failed={} skipped={} informational={}\n\n",
        report.passed, report.failed, report.skipped, report.informational
    ));
    out.push_str("## Config Summary\n\n");
    for item in &report.config_summary {
        out.push_str(&format!("- {}\n", item));
    }
    out.push_str("\n## Case Matrix\n\n");
    out.push_str("| Case | Category | Status | Summary |\n");
    out.push_str("| --- | --- | --- | --- |\n");
    for case in &report.cases {
        out.push_str(&format!(
            "| {} | {} | {:?} | {} |\n",
            case.case.name,
            case.case.category,
            case.status,
            escape_table_cell(&case.summary),
        ));
    }
    out.push_str("\n## Details\n\n");
    for case in &report.cases {
        out.push_str(&format!("### {}\n\n", case.case.name));
        out.push_str(&format!(
            "- Status: `{:?}`\n- Category: `{}`\n- Summary: {}\n",
            case.status, case.case.category, case.summary
        ));
        out.push_str(&format!(
            "- Xray log: `{}`\n- Chimera log: `{}`\n\n",
            case.xray.log_path, case.chimera.log_path
        ));
        out.push_str("| Target | Phase | Request | Snapshot |\n");
        out.push_str("| --- | --- | --- | --- |\n");
        for target in [&case.xray, &case.chimera] {
            for step in &target.steps {
                out.push_str(&format!(
                    "| {} | {} | {} | `{}` |\n",
                    target.target.as_str(),
                    step.phase,
                    escape_table_cell(&step.request),
                    escape_table_cell(&step.snapshot.normalized),
                ));
            }
        }
        out.push('\n');
    }
    out
}

fn escape_table_cell(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', " ")
}

fn xray_version(xray_bin: &Path) -> String {
    let output = Command::new(xray_bin).arg("version").output();
    match output {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        }
        Ok(output) => format!(
            "failed to get version: status={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ),
        Err(err) => format!("failed to get version: {err}"),
    }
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
struct SocksAccount {
    #[prost(string, tag = "1")]
    username: String,
    #[prost(string, tag = "2")]
    password: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct VlessAccount {
    #[prost(string, tag = "1")]
    id: String,
    #[prost(string, tag = "2")]
    flow: String,
    #[prost(message, optional, tag = "7")]
    reverse: Option<VlessReverse>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct VlessReverse {
    #[prost(string, tag = "1")]
    tag: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PortRange {
    #[prost(uint32, tag = "1")]
    from: u32,
    #[prost(uint32, tag = "2")]
    to: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PortList {
    #[prost(message, repeated, tag = "1")]
    range: Vec<PortRange>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct IpOrDomain {
    #[prost(oneof = "ip_or_domain::Address", tags = "1, 2")]
    address: Option<ip_or_domain::Address>,
}

mod ip_or_domain {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Address {
        #[prost(bytes, tag = "1")]
        Ip(Vec<u8>),
        #[prost(string, tag = "2")]
        Domain(String),
    }
}

#[derive(Clone, PartialEq, prost::Message)]
struct ReceiverConfig {
    #[prost(message, optional, tag = "1")]
    port_list: Option<PortList>,
    #[prost(message, optional, tag = "2")]
    listen: Option<IpOrDomain>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct SocksServerConfig {
    #[prost(enumeration = "SocksAuthType", tag = "1")]
    auth_type: i32,
    #[prost(map = "string, string", tag = "2")]
    accounts: HashMap<String, String>,
    #[prost(message, optional, tag = "3")]
    address: Option<IpOrDomain>,
    #[prost(bool, tag = "4")]
    udp_enabled: bool,
    #[prost(uint32, tag = "6")]
    user_level: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
enum SocksAuthType {
    NoAuth = 0,
    Password = 1,
}

#[derive(Clone, PartialEq, prost::Message)]
struct FreedomConfig {}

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
    #[prost(string, repeated, tag = "11")]
    outbound_group_tags: Vec<String>,
    #[prost(string, tag = "12")]
    outbound_tag: String,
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
