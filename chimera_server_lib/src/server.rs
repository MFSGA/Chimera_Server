pub(crate) mod plan;

#[cfg(all(
    any(feature = "tun-gateway", feature = "xray-tun"),
    target_os = "linux"
))]
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::task::{AbortHandle, JoinHandle};
use tokio_util::sync::CancellationToken;

#[cfg(feature = "api")]
use crate::ApiListen;
#[cfg(feature = "vless-reverse")]
use crate::handler::vless_reverse::bridge_runtime::ReverseBridgePlan;
// Provisional Linux-only device backend; other targets need their own TUN
// implementation and packet/lifecycle validation before this gate is widened.
#[cfg(all(feature = "tun-gateway", target_os = "linux"))]
use crate::tun_gateway::TunGatewayPlan;
#[cfg(all(feature = "xray-tun", target_os = "linux"))]
use crate::tun_gateway::XrayTunPlan;
use crate::{
    Error, config::def::ApiConfig, inbound::InboundFailure, runtime::RuntimeState,
};
#[cfg(feature = "monitoring")]
use crate::{mcp, routing_observer};

const ZERO_CONNECTION_GRACE_CLEANUP_ALLOWANCE: Duration = Duration::from_secs(1);

#[derive(Debug)]
struct ServerShutdownReport {
    stopped_inbounds: usize,
    drained_connections: bool,
    cancelled_connections: usize,
    stopped_global_xudp_workers: usize,
    service_errors: Vec<Error>,
}

#[cfg(all(
    any(feature = "tun-gateway", feature = "xray-tun"),
    target_os = "linux"
))]
pub(crate) struct ServiceFailureNotifier {
    runtime: RuntimeState,
    sender: Option<oneshot::Sender<String>>,
}

#[cfg(all(
    any(feature = "tun-gateway", feature = "xray-tun"),
    target_os = "linux"
))]
impl ServiceFailureNotifier {
    pub(crate) fn new(runtime: RuntimeState) -> (Self, oneshot::Receiver<String>) {
        let (sender, receiver) = oneshot::channel();
        (
            Self {
                runtime,
                sender: Some(sender),
            },
            receiver,
        )
    }

    pub(crate) fn notify(&mut self, error: &Error) {
        self.runtime.begin_draining();
        if let Some(sender) = self.sender.take() {
            let _ = sender.send(error.to_string());
        }
    }
}

enum ServerExit {
    Signal(&'static str),
    SignalError(std::io::Error),
    ServiceTask(Error),
    InboundFailure(InboundFailure),
}

pub(crate) struct ServerServiceTask {
    task: JoinHandle<Result<(), Error>>,
    abort: AbortHandle,
    cancellation: Option<CancellationToken>,
    fault: Option<oneshot::Receiver<String>>,
    label: String,
    shutdown_abort_requested: bool,
    #[cfg(all(
        any(feature = "tun-gateway", feature = "xray-tun"),
        target_os = "linux"
    ))]
    startup_completion: Option<Arc<Mutex<bool>>>,
    joined: bool,
}

impl ServerServiceTask {
    fn abort_on_shutdown(task: JoinHandle<()>, label: impl Into<String>) -> Self {
        let abort = task.abort_handle();
        let task = tokio::spawn(async move {
            task.await
                .map_err(|error| Error::Io(std::io::Error::other(error)))
        });
        Self {
            task,
            abort,
            cancellation: None,
            fault: None,
            label: label.into(),
            shutdown_abort_requested: false,
            #[cfg(all(
                any(feature = "tun-gateway", feature = "xray-tun"),
                target_os = "linux"
            ))]
            startup_completion: None,
            joined: false,
        }
    }

    #[cfg(all(
        any(feature = "tun-gateway", feature = "xray-tun"),
        target_os = "linux"
    ))]
    fn cooperative(
        task: JoinHandle<Result<crate::tun_gateway::TunOwnerExit, Error>>,
        cancellation: CancellationToken,
        label: String,
        startup_completion: Arc<Mutex<bool>>,
        fault: Option<oneshot::Receiver<String>>,
    ) -> Self {
        let abort = task.abort_handle();
        let task = tokio::spawn(async move {
            match task.await {
                Ok(Ok(
                    crate::tun_gateway::TunOwnerExit::Cancelled
                    | crate::tun_gateway::TunOwnerExit::StartupFailed,
                )) => Ok(()),
                Ok(Err(error)) => Err(error),
                Err(error) => Err(Error::Io(std::io::Error::other(error))),
            }
        });
        Self {
            task,
            abort,
            cancellation: Some(cancellation),
            fault,
            label,
            shutdown_abort_requested: false,
            startup_completion: Some(startup_completion),
            joined: false,
        }
    }

    fn request_shutdown(&mut self) {
        if let Some(cancellation) = &self.cancellation {
            cancellation.cancel();
        } else if !self.abort.is_finished() {
            self.shutdown_abort_requested = true;
            self.abort.abort();
        }
    }
}

impl Drop for ServerServiceTask {
    fn drop(&mut self) {
        if !self.joined {
            // If the enclosing startup or supervision future is dropped,
            // cooperative owners still need a chance to finish cleanup.
            self.request_shutdown();
        }
    }
}

pub(crate) struct ServerStartupConfig {
    #[cfg(feature = "monitoring")]
    pub(crate) monitoring: plan::MonitoringPlan,
    pub(crate) skip_inbound_tag: Option<String>,
    pub(crate) api: Option<ApiConfig>,
    #[cfg(feature = "api")]
    pub(crate) api_listen: Option<ApiListen>,
    #[cfg(feature = "vless-reverse")]
    pub(crate) reverse_bridge_plans: Vec<ReverseBridgePlan>,
    // These are separate Linux device plans; each keeps its own config contract.
    #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
    pub(crate) tun_gateway: Option<TunGatewayPlan>,
    #[cfg(all(feature = "xray-tun", target_os = "linux"))]
    pub(crate) xray_tuns: Vec<XrayTunPlan>,
}

pub(crate) async fn start_server_resources(
    runtime_state: &RuntimeState,
    config: ServerStartupConfig,
    connection_drain_timeout: Duration,
) -> Result<Vec<ServerServiceTask>, Error> {
    #[cfg(feature = "api")]
    if let Some(api) = &config.api
        && !api.session_inbounds.is_empty()
    {
        runtime_state
            .inbound_manager()
            .enable_panel(&api.session_inbounds)
            .map_err(|message| Error::InvalidConfig(message.into()))?;
    }
    let mut join_handles = Vec::with_capacity(4);
    let startup_result: Result<(), Error> = async {
        let mut has_started_server = false;
        #[cfg(feature = "monitoring")]
        if let Some(mcp) = config.monitoring.mcp {
            let mcp_handle = mcp::start_mcp_server(mcp).await?;
            join_handles.push(ServerServiceTask::abort_on_shutdown(mcp_handle, "mcp"));
            has_started_server = true;
        } else if config.monitoring.mcp_configured_without_listen {
            tracing::warn!("mcp is configured but no listen address was resolved");
        }

        #[cfg(feature = "monitoring")]
        if let Some(metrics) = config.monitoring.metrics {
            #[cfg(not(feature = "traffic"))]
            tracing::warn!(
                "metrics stats counters are unavailable because the \"traffic\" feature is disabled"
            );
            if metrics.tag.as_deref().is_some_and(|tag| !tag.is_empty()) {
                tracing::warn!(
                    tag = %metrics.tag.as_deref().unwrap_or_default(),
                    "metrics.tag outbound routing is not implemented; metrics.listen remains available"
                );
            }
            let listen = metrics.listen.ok_or_else(|| {
                Error::InvalidConfig("metrics.listen is required".into())
            })?;
            let listen = listen.parse().map_err(|error| {
                Error::InvalidConfig(format!("invalid metrics.listen: {error}"))
            })?;
            let task = crate::metrics::start_metrics_server(
                listen,
                runtime_state.clone(),
            )
            .await?;
            join_handles.push(ServerServiceTask::abort_on_shutdown(task, "metrics"));
            has_started_server = true;
        }

        // Bind every configured data-plane listener before advertising the
        // control plane. rnode uses GetSysStats as its readiness probe, so
        // starting gRPC first would allow a process with a failed inbound
        // bind to look healthy.
        if let Some(tag) = config.skip_inbound_tag.as_deref() {
            tracing::info!("skip api inbound {} to avoid grpc port conflict", tag);
        }
        let started_inbounds = runtime_state
            .inbound_manager()
            .start_configured_inbounds(
                runtime_state.data_plane(),
                config.skip_inbound_tag.as_deref(),
            )
            .await?;
        has_started_server |= started_inbounds > 0;

        // Keep device creation behind the Linux resource owner. Other targets
        // reject this configuration in ValidatedServerPlan::compile.
        #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
        if let Some(tun_gateway) = config.tun_gateway {
            let (notifier, fault) = ServiceFailureNotifier::new(runtime_state.clone());
            let task = crate::tun_gateway::start_server(
                tun_gateway,
                runtime_state.data_plane(),
                notifier,
            );
            join_handles.push(ServerServiceTask::cooperative(
                task.task,
                task.cancellation,
                task.label,
                task.completion,
                Some(fault),
            ));
            task.readiness.await.map_err(|error| {
                Error::Io(std::io::Error::other(format!(
                    "TUN gateway owner ended before startup completed: {error}"
                )))
            })??;
            has_started_server = true;
        }

        #[cfg(all(feature = "xray-tun", target_os = "linux"))]
        for xray_tun in config.xray_tuns {
            let (notifier, fault) = ServiceFailureNotifier::new(runtime_state.clone());
            let task = crate::tun_gateway::start_xray_tun_server(
                xray_tun,
                runtime_state.data_plane(),
                notifier,
            );
            join_handles.push(ServerServiceTask::cooperative(
                task.task,
                task.cancellation,
                task.label,
                task.completion,
                Some(fault),
            ));
            task.readiness.await.map_err(|error| {
                Error::Io(std::io::Error::other(format!(
                    "Xray TUN owner ended before startup completed: {error}"
                )))
            })??;
            has_started_server = true;
        }

        #[cfg(feature = "vless-reverse")]
        {
            let bridge_tasks = crate::handler::vless_reverse::bridge_runtime::start_reverse_bridge_monitors(
                runtime_state.data_plane(),
                config.reverse_bridge_plans,
            );
            has_started_server |= !bridge_tasks.is_empty();
            join_handles.extend(
                bridge_tasks
                    .into_iter()
                    .enumerate()
                    .map(|(index, task)| ServerServiceTask::abort_on_shutdown(
                        task,
                        format!("reverse bridge monitor {index}"),
                    )),
            );
        }

        #[cfg(feature = "monitoring")]
        if let Some(observer) = routing_observer::start_observer(
            runtime_state.data_plane(),
            config.monitoring.observatory,
            config.monitoring.burst_observatory,
        )
        .map_err(Error::InvalidConfig)?
        {
            join_handles.push(ServerServiceTask::abort_on_shutdown(observer, "routing observer"));
            has_started_server = true;
        }

        #[cfg(feature = "api")]
        if let Some(api) = config.api.as_ref()
            && let Some(listen) = config.api_listen
        {
            if !api.services.is_empty() {
                let grpc_handle = crate::grpc::start_grpc_server(
                    crate::grpc::GrpcServerConfig {
                        listen,
                        services: api.services.clone(),
                    },
                    runtime_state.clone(),
                )
                .await?;
                join_handles
                    .push(ServerServiceTask::abort_on_shutdown(grpc_handle, "management gRPC"));
                has_started_server = true;
            } else {
                tracing::warn!("api is configured but no services are enabled");
            }
        }

        #[cfg(not(feature = "api"))]
        if let Some(api) = config.api.as_ref()
            && !api.services.is_empty()
        {
            tracing::warn!(
                "api services configured but the \"api\" feature is disabled; grpc support is unavailable"
            );
        }

        if !has_started_server {
            return Err(Error::InvalidConfig(
                "no servers started; check inbounds/api configuration".into(),
            ));
        }
        Ok(())
    }
    .await;

    finish_server_startup(
        runtime_state,
        join_handles,
        connection_drain_timeout,
        startup_result,
    )
    .await
}

/// Start only configured inbounds for a dedicated server entry point.
///
/// The inbound manager owns the bound listeners, including rollback of a
/// partially started set. The common completion path publishes the runtime
/// lifecycle and performs the same server-wide cleanup as the main entry point.
#[cfg(any(feature = "hysteria", feature = "reality"))]
pub(crate) async fn start_inbound_only_server(
    runtime_state: &RuntimeState,
    connection_drain_timeout: Duration,
) -> Result<Vec<ServerServiceTask>, Error> {
    let startup_result = runtime_state
        .inbound_manager()
        .start_configured_inbounds(runtime_state.data_plane(), None)
        .await
        .map_err(Error::Io)
        .and_then(|started| {
            if started == 0 {
                Err(Error::InvalidConfig(
                    "no servers started; check inbounds/api configuration".into(),
                ))
            } else {
                Ok(())
            }
        });

    finish_server_startup(
        runtime_state,
        Vec::new(),
        connection_drain_timeout,
        startup_result,
    )
    .await
}

async fn finish_server_startup(
    runtime_state: &RuntimeState,
    join_handles: Vec<ServerServiceTask>,
    connection_drain_timeout: Duration,
    startup_result: Result<(), Error>,
) -> Result<Vec<ServerServiceTask>, Error> {
    if let Err(error) = startup_result {
        let shutdown = shutdown_server_runtime(
            runtime_state,
            join_handles,
            connection_drain_timeout,
            true,
        )
        .await;
        if !shutdown.service_errors.is_empty() {
            tracing::error!(cleanup_errors = ?shutdown.service_errors, "server startup failed; resource cleanup is incomplete");
        } else {
            tracing::error!(
                stopped_inbounds = shutdown.stopped_inbounds,
                cancelled_connections = shutdown.cancelled_connections,
                "server startup failed; startup cleanup attempted"
            );
        }
        return Err(append_cleanup_errors(error, &shutdown.service_errors));
    }

    let publication = publish_startup(runtime_state, &join_handles);
    if let StartupPublication::ServiceFinished(index) = publication {
        let error = Error::Io(std::io::Error::other(format!(
            "{}: server task became unavailable during startup",
            join_handles[index].label
        )));
        let shutdown = shutdown_server_runtime(
            runtime_state,
            join_handles,
            connection_drain_timeout,
            true,
        )
        .await;
        tracing::error!(cleanup_errors = ?shutdown.service_errors, "server startup failed; startup cleanup attempted");
        return Err(append_cleanup_errors(error, &shutdown.service_errors));
    }

    if matches!(publication, StartupPublication::LifecycleRejected) {
        let shutdown = shutdown_server_runtime(
            runtime_state,
            join_handles,
            connection_drain_timeout,
            true,
        )
        .await;
        if !shutdown.service_errors.is_empty() {
            tracing::error!(cleanup_errors = ?shutdown.service_errors, "server startup lifecycle transition failed; resource cleanup is incomplete");
        } else {
            tracing::error!(
                stopped_inbounds = shutdown.stopped_inbounds,
                cancelled_connections = shutdown.cancelled_connections,
                "server startup lifecycle transition failed; startup cleanup attempted"
            );
        }
        return Err(append_cleanup_errors(
            Error::Io(std::io::Error::other(
                "runtime lifecycle left starting state before startup completed",
            )),
            &shutdown.service_errors,
        ));
    }

    Ok(join_handles)
}

enum StartupPublication {
    Published,
    ServiceFinished(usize),
    LifecycleRejected,
}

fn publish_startup(
    runtime_state: &RuntimeState,
    services: &[ServerServiceTask],
) -> StartupPublication {
    // TUN owners record completion while holding the same locks. Retain these
    // guards through mark_running so completion and publication are ordered.
    #[cfg(all(
        any(feature = "tun-gateway", feature = "xray-tun"),
        target_os = "linux"
    ))]
    let mut completion_guards = Vec::new();
    for (index, service) in services.iter().enumerate() {
        #[cfg(all(
            any(feature = "tun-gateway", feature = "xray-tun"),
            target_os = "linux"
        ))]
        if let Some(completion) = &service.startup_completion {
            let guard = completion.lock().unwrap_or_else(|error| error.into_inner());
            if *guard || service.abort.is_finished() {
                return StartupPublication::ServiceFinished(index);
            }
            completion_guards.push(guard);
            continue;
        }
        if service.abort.is_finished() {
            return StartupPublication::ServiceFinished(index);
        }
    }
    if runtime_state.mark_running() {
        StartupPublication::Published
    } else {
        StartupPublication::LifecycleRejected
    }
}

#[cfg(all(
    test,
    any(feature = "tun-gateway", feature = "xray-tun"),
    target_os = "linux"
))]
pub(crate) fn test_publish_tun_owner(
    runtime: &RuntimeState,
    owner: JoinHandle<Result<crate::tun_gateway::TunOwnerExit, Error>>,
    cancellation: CancellationToken,
    completion: Arc<Mutex<bool>>,
) -> bool {
    let service = ServerServiceTask::cooperative(
        owner,
        cancellation,
        "test-tun".into(),
        completion,
        None,
    );
    matches!(
        publish_startup(runtime, &[service]),
        StartupPublication::Published
    )
}

fn append_cleanup_errors(primary: Error, cleanup: &[Error]) -> Error {
    if cleanup.is_empty() {
        primary
    } else {
        let details = cleanup
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        Error::Io(std::io::Error::other(format!(
            "{primary}; resource cleanup failed or is incomplete: {details}"
        )))
    }
}

pub(crate) async fn supervise_server(
    runtime_state: &RuntimeState,
    mut service_tasks: Vec<ServerServiceTask>,
    connection_drain_timeout: Duration,
) -> Result<(), Error> {
    let exit = {
        let shutdown_signal = wait_for_shutdown_signal();
        let service_task = wait_for_service_task(&mut service_tasks);
        let inbound_failure = runtime_state.wait_for_inbound_failure();
        tokio::pin!(shutdown_signal);
        tokio::pin!(service_task);
        tokio::pin!(inbound_failure);
        tokio::select! {
            result = &mut shutdown_signal => match result {
                Ok(signal) => ServerExit::Signal(signal),
                Err(error) => ServerExit::SignalError(error),
            },
            result = &mut service_task => ServerExit::ServiceTask(result),
            failure = &mut inbound_failure => ServerExit::InboundFailure(failure),
        }
    };

    match &exit {
        ServerExit::Signal(signal) => {
            tracing::info!(
                %signal,
                grace_period_seconds = connection_drain_timeout.as_secs(),
                "shutdown requested; stopping listeners"
            );
        }
        ServerExit::InboundFailure(failure) => {
            tracing::error!(
                inbound_tag = %failure.tag,
                generation = failure.generation,
                "inbound listener exited unexpectedly; shutting down server"
            );
        }
        ServerExit::SignalError(_) | ServerExit::ServiceTask(_) => {}
    }

    let failed = !matches!(&exit, ServerExit::Signal(_));
    let shutdown = shutdown_server_runtime(
        runtime_state,
        service_tasks,
        connection_drain_timeout,
        failed,
    )
    .await;
    tracing::info!(
        stopped_inbounds = shutdown.stopped_inbounds,
        drained_connections = shutdown.drained_connections,
        cancelled_connections = shutdown.cancelled_connections,
        stopped_global_xudp_workers = shutdown.stopped_global_xudp_workers,
        cleanup_errors = ?shutdown.service_errors,
        lifecycle = runtime_state.lifecycle_state().as_str(),
        "server shutdown finished"
    );

    let result = match exit {
        ServerExit::Signal(_) => Ok(()),
        ServerExit::SignalError(error) => {
            tracing::error!(%error, "shutdown signal listener failed");
            Err(Error::Io(error))
        }
        ServerExit::ServiceTask(error) => {
            tracing::error!(%error, "runtime task failed; server shut down");
            Err(error)
        }
        ServerExit::InboundFailure(failure) => {
            Err(Error::Io(std::io::Error::other(format!(
                "inbound {} generation {} listener exited unexpectedly",
                failure.tag, failure.generation
            ))))
        }
    };
    match (result, shutdown.service_errors) {
        (Err(primary), cleanup) => Err(append_cleanup_errors(primary, &cleanup)),
        (Ok(()), mut cleanup) if cleanup.len() == 1 => Err(cleanup.remove(0)),
        (Ok(()), cleanup) if !cleanup.is_empty() => Err(append_cleanup_errors(
            Error::Io(std::io::Error::other("server shutdown failed")),
            &cleanup,
        )),
        (Ok(()), _) => Ok(()),
    }
}

async fn wait_for_shutdown_signal() -> std::io::Result<&'static str> {
    #[cfg(unix)]
    {
        let mut terminate = tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::terminate(),
        )?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                result?;
                Ok("SIGINT")
            }
            signal = terminate.recv() => {
                signal.ok_or_else(|| std::io::Error::other("SIGTERM listener closed"))?;
                Ok("SIGTERM")
            }
        }
    }

    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok("CTRL_C")
    }
}

async fn wait_for_service_task(handles: &mut [ServerServiceTask]) -> Error {
    if handles.is_empty() {
        return std::future::pending().await;
    }
    use futures::FutureExt;
    let (error, _, _) = futures::future::select_all(handles.iter_mut().map(|service| {
        async move {
            let label = &service.label;
            tokio::select! {
                result = &mut service.task => {
                    service.joined = true;
                    match result {
                        Ok(Ok(())) => Error::Io(std::io::Error::other(format!(
                            "{label}: server task finished unexpectedly"
                        ))),
                        Ok(Err(error)) => Error::Io(std::io::Error::other(format!("{label}: {error}"))),
                        Err(error) => Error::Io(std::io::Error::other(format!("{label}: {error}"))),
                    }
                }
                result = wait_for_service_fault(&mut service.fault) => {
                    let detail = result.unwrap_or_else(|_| "fault notification closed unexpectedly".into());
                    Error::Io(std::io::Error::other(format!("{label}: {detail}")))
                }
            }
        }.boxed()
    })).await;
    error
}

async fn wait_for_service_fault(
    fault: &mut Option<oneshot::Receiver<String>>,
) -> Result<String, oneshot::error::RecvError> {
    match fault {
        Some(receiver) => receiver.await,
        None => std::future::pending().await,
    }
}

async fn shutdown_server_runtime(
    runtime_state: &RuntimeState,
    mut service_tasks: Vec<ServerServiceTask>,
    connection_grace_period: Duration,
    failed: bool,
) -> ServerShutdownReport {
    runtime_state.begin_draining();

    // Close connection registration first so an accept racing with listener
    // teardown cannot escape the server-level owner.
    runtime_state.close_inbound_connection_tasks();

    // Stop every non-inbound service promptly before waiting for data-plane
    // listener cleanup. InboundManager aborts all listeners before awaiting any
    // one handle, so the process stops accepting across the whole server first.
    for task in &mut service_tasks {
        task.request_shutdown();
    }
    // A zero connection grace period disables connection draining, but
    // listeners and cooperative owners still need time to observe cancellation.
    let service_cleanup_grace_period = if connection_grace_period.is_zero() {
        ZERO_CONNECTION_GRACE_CLEANUP_ALLOWANCE
    } else {
        connection_grace_period
    };
    let service_deadline =
        tokio::time::Instant::now().checked_add(service_cleanup_grace_period);
    let inbound_shutdown = runtime_state
        .inbound_manager()
        .stop_all_tasks_before(service_deadline)
        .await;
    let stopped_inbounds = inbound_shutdown.stopped;
    let mut service_errors = inbound_shutdown
        .timed_out
        .into_iter()
        .map(|(tag, generation)| {
            let message = format!(
                "inbound {tag} generation {generation}: listener did not stop before the deadline; cleanup state is unknown"
            );
            tracing::error!(%message);
            Error::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, message))
        })
        .collect::<Vec<_>>();
    for mut task in service_tasks {
        if !task.joined {
            if task.cancellation.is_some() {
                let label = &task.label;
                let remaining = service_deadline.map_or(Duration::MAX, |deadline| {
                    deadline.saturating_duration_since(tokio::time::Instant::now())
                });
                match tokio::time::timeout(remaining, &mut task.task).await {
                    Ok(result) => {
                        task.joined = true;
                        let result = result.unwrap_or_else(|error| {
                            Err(Error::Io(std::io::Error::other(error)))
                        });
                        if let Err(error) = result {
                            tracing::error!(%label, %error, "cooperative service cleanup failed");
                            service_errors.push(Error::Io(std::io::Error::other(
                                format!("{label}: {error}"),
                            )));
                        }
                    }
                    Err(_) => {
                        tracing::error!(%label,
                            "cooperative service cleanup exceeded the shutdown grace period; kernel resource state is unknown"
                        );
                        service_errors.push(Error::Io(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                format!("{label}: cooperative service cleanup timed out; kernel resource state is unknown"),
                            )));
                    }
                }
            } else {
                let remaining = service_deadline.map_or(Duration::MAX, |deadline| {
                    deadline.saturating_duration_since(tokio::time::Instant::now())
                });
                let result = match tokio::time::timeout(remaining, &mut task.task)
                    .await
                {
                    Ok(result) => result,
                    Err(_) => {
                        let message = format!(
                            "{}: service did not stop after abort before the deadline; cleanup state is unknown",
                            task.label
                        );
                        tracing::error!(%message);
                        service_errors.push(Error::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            message,
                        )));
                        continue;
                    }
                };
                task.joined = true;
                match result {
                    Ok(Ok(())) => {
                        service_errors.push(Error::Io(std::io::Error::other(format!(
                            "{}: server task finished unexpectedly during shutdown",
                            task.label
                        ))));
                    }
                    Ok(Err(error))
                        if !task.shutdown_abort_requested
                            || !is_cancelled_join(&error) =>
                    {
                        service_errors.push(Error::Io(std::io::Error::other(
                            format!("{}: {error}", task.label),
                        )));
                    }
                    Err(error)
                        if !task.shutdown_abort_requested
                            || !error.is_cancelled() =>
                    {
                        service_errors.push(Error::Io(std::io::Error::other(
                            format!("{}: {error}", task.label),
                        )));
                    }
                    _ => {}
                }
            }
        }
    }

    let connection_shutdown = runtime_state
        .drain_inbound_connection_tasks(connection_grace_period)
        .await;
    let stopped_global_xudp_workers =
        crate::session::udp::shutdown_global_xudp_workers().await;
    runtime_state.finish_shutdown(failed || !service_errors.is_empty());

    ServerShutdownReport {
        stopped_inbounds,
        drained_connections: connection_shutdown.drained,
        cancelled_connections: connection_shutdown.cancelled_tasks,
        stopped_global_xudp_workers,
        service_errors,
    }
}

fn is_cancelled_join(error: &Error) -> bool {
    match error {
        Error::Io(error) => error
            .get_ref()
            .and_then(|source| source.downcast_ref::<tokio::task::JoinError>())
            .is_some_and(tokio::task::JoinError::is_cancelled),
        Error::InvalidConfig(_) => false,
    }
}

#[cfg(test)]
mod tests {
    #[cfg(all(
        any(feature = "tun-gateway", feature = "xray-tun"),
        target_os = "linux"
    ))]
    use super::shutdown_server_runtime;
    use super::{ServerServiceTask, wait_for_service_task};
    #[cfg(any(
        feature = "monitoring",
        all(feature = "tun-gateway", target_os = "linux")
    ))]
    use super::{ServerStartupConfig, start_server_resources};
    use crate::runtime::RuntimeState;
    #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
    use crate::tun_gateway::TunGatewayPlan;
    #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
    use crate::{
        address::{BindLocation, NetLocation},
        config::{
            Transport,
            def::TunGatewayConfig,
            server_config::{ServerConfig, ServerProxyConfig, SocksUserStore},
        },
    };
    #[cfg(feature = "monitoring")]
    use crate::{config::def::MetricsConfig, mcp::McpServerConfig};
    #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
    use std::net::IpAddr;
    use std::{
        net::{Ipv4Addr, TcpListener},
        time::Duration,
    };
    #[cfg(all(
        any(feature = "tun-gateway", feature = "xray-tun"),
        target_os = "linux"
    ))]
    use tokio_util::sync::CancellationToken;

    #[cfg(all(
        any(feature = "tun-gateway", feature = "xray-tun"),
        target_os = "linux"
    ))]
    fn test_cooperative(
        task: tokio::task::JoinHandle<
            Result<crate::tun_gateway::TunOwnerExit, crate::Error>,
        >,
        cancellation: CancellationToken,
        label: String,
    ) -> ServerServiceTask {
        let (owner, completion) =
            crate::tun_gateway::spawn_tun_owner(|_| async move {
                task.await.map_err(|error| {
                    crate::Error::Io(std::io::Error::other(error))
                })?
            });
        ServerServiceTask::cooperative(owner, cancellation, label, completion, None)
    }

    #[tokio::test]
    async fn service_supervisor_records_the_joined_task() {
        let completed_task = tokio::spawn(async {});
        let mut services = vec![ServerServiceTask::abort_on_shutdown(
            completed_task,
            "test-service",
        )];

        let error = wait_for_service_task(&mut services).await;
        assert!(error.to_string().contains("test-service"));
        assert!(services[0].joined);
    }

    #[cfg(any(feature = "hysteria", feature = "reality"))]
    fn socks_inbound(tag: &str, port: u16) -> crate::ServerConfig {
        use crate::{
            address::{BindLocation, NetLocation},
            config::{
                Transport,
                server_config::{ServerProxyConfig, SocksUserStore},
            },
        };
        crate::ServerConfig {
            tag: tag.into(),
            bind_location: BindLocation::Address(NetLocation::from_ip_addr(
                Ipv4Addr::LOCALHOST.into(),
                port,
            )),
            protocol: ServerProxyConfig::Socks {
                accounts: SocksUserStore::new(Vec::new()),
                udp_enabled: false,
                udp_response_ip: None,
                user_level: 0,
            },
            transport: Transport::Tcp,
            quic_settings: None,
            sniffing: None,
            tcp_socket_policy: None,
        }
    }

    #[cfg(any(feature = "hysteria", feature = "reality"))]
    #[tokio::test]
    async fn inbound_only_startup_rolls_back_on_second_bind_failure() {
        let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("reserve first listener port");
        let first_address = first.local_addr().expect("first address");
        let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("occupy second listener port");
        let occupied_address = occupied.local_addr().expect("second address");
        drop(first);

        let runtime = RuntimeState::new(
            vec![
                socks_inbound("first", first_address.port()),
                socks_inbound("occupied", occupied_address.port()),
            ],
            Vec::new(),
        );
        let startup =
            super::start_inbound_only_server(&runtime, Duration::from_secs(1)).await;
        assert!(startup.is_err(), "occupied listener must fail startup");
        TcpListener::bind(first_address)
            .expect("the first listener must be released after rollback");
    }

    #[cfg(any(feature = "hysteria", feature = "reality"))]
    #[tokio::test]
    async fn inbound_only_startup_rolls_back_if_runtime_cannot_mark_running() {
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("reserve listener port");
        let address = probe.local_addr().expect("listener address");
        drop(probe);
        let runtime = RuntimeState::new(
            vec![socks_inbound("probe", address.port())],
            Vec::new(),
        );
        assert!(runtime.mark_running());

        let startup =
            super::start_inbound_only_server(&runtime, Duration::from_secs(1)).await;
        assert!(startup.is_err(), "runtime must reject a second transition");
        TcpListener::bind(address)
            .expect("listener must be released when lifecycle publication fails");
    }

    #[cfg(feature = "monitoring")]
    #[tokio::test]
    async fn startup_failure_rolls_back_mcp_listener() {
        let reserved_mcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("reserve MCP listener port");
        let mcp_addr = reserved_mcp.local_addr().expect("MCP address");
        let occupied_metrics = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("occupy metrics listener port");
        let metrics_addr = occupied_metrics.local_addr().expect("metrics address");
        drop(reserved_mcp);

        let runtime_state = RuntimeState::new(Vec::new(), Vec::new());
        let result = start_server_resources(
            &runtime_state,
            ServerStartupConfig {
                monitoring: super::plan::MonitoringPlan {
                    mcp: Some(McpServerConfig {
                        listen: mcp_addr,
                        path: "/mcp".into(),
                        update_interval: Duration::from_millis(20),
                    }),
                    mcp_configured_without_listen: false,
                    metrics: Some(MetricsConfig {
                        listen: Some(metrics_addr.to_string()),
                        tag: None,
                    }),
                    ..Default::default()
                },
                skip_inbound_tag: None,
                api: None,
                #[cfg(feature = "api")]
                api_listen: None,
                #[cfg(feature = "vless-reverse")]
                reverse_bridge_plans: Vec::new(),
                #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
                tun_gateway: None,
                #[cfg(all(feature = "xray-tun", target_os = "linux"))]
                xray_tuns: Vec::new(),
            },
            Duration::from_secs(1),
        )
        .await;
        assert!(
            result.is_err(),
            "occupied metrics listener must fail startup"
        );
        tokio::net::TcpListener::bind(mcp_addr)
            .await
            .expect("MCP listener must be released after startup rollback");
    }

    #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
    #[tokio::test]
    async fn service_supervisor_preserves_a_reported_task_failure() {
        let failed_task = tokio::spawn(async {
            Err(crate::Error::Io(std::io::Error::other(
                "injected TUN device read failure",
            )))
        });
        let cancellation = tokio_util::sync::CancellationToken::new();
        let other_cancellation = CancellationToken::new();
        let other_owner_cancellation = other_cancellation.clone();
        let other_task = tokio::spawn(async move {
            other_owner_cancellation.cancelled().await;
            Ok(crate::tun_gateway::TunOwnerExit::Cancelled)
        });
        let mut services = vec![
            test_cooperative(failed_task, cancellation, "tun-a".into()),
            test_cooperative(other_task, other_cancellation, "tun-b".into()),
        ];

        let error = wait_for_service_task(&mut services).await;
        assert!(error.to_string().contains("tun-a"));
        assert!(
            error
                .to_string()
                .contains("injected TUN device read failure")
        );
        assert!(services[0].joined);
        let runtime = RuntimeState::new(Vec::new(), Vec::new());
        let report = shutdown_server_runtime(
            &runtime,
            services,
            Duration::from_secs(1),
            true,
        )
        .await;
        assert!(report.service_errors.is_empty());
    }

    #[cfg(all(
        any(feature = "tun-gateway", feature = "xray-tun"),
        target_os = "linux"
    ))]
    #[tokio::test]
    async fn service_fault_notifies_supervisor_before_owner_cleanup_finishes() {
        let runtime = RuntimeState::new(Vec::new(), Vec::new());
        assert!(runtime.mark_running());
        let (mut notifier, fault) =
            super::ServiceFailureNotifier::new(runtime.clone());
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let (owner, completion) =
            crate::tun_gateway::spawn_tun_owner(|_| async move {
                let error =
                    crate::Error::Io(std::io::Error::other("injected TUN fault"));
                notifier.notify(&error);
                let _ = release_rx.await;
                Err(error)
            });
        let mut services = vec![ServerServiceTask::cooperative(
            owner,
            CancellationToken::new(),
            "tun-fault".into(),
            completion,
            Some(fault),
        )];
        let error = tokio::time::timeout(
            Duration::from_secs(1),
            wait_for_service_task(&mut services),
        )
        .await
        .expect("supervisor must observe the fault while cleanup is blocked");
        assert!(error.to_string().contains("tun-fault"));
        assert!(error.to_string().contains("injected TUN fault"));
        assert!(!runtime.is_ready());
        assert!(!services[0].joined);
        release_tx.send(()).unwrap();
        let _ = shutdown_server_runtime(
            &runtime,
            services,
            Duration::from_secs(1),
            true,
        )
        .await;
    }

    #[cfg(all(
        any(feature = "tun-gateway", feature = "xray-tun"),
        target_os = "linux"
    ))]
    #[tokio::test]
    async fn startup_does_not_publish_a_tun_that_failed_after_readiness() {
        use tokio::sync::oneshot;

        let (ready_tx, ready_rx) = oneshot::channel();
        let (finish_tx, finish_rx) = oneshot::channel();
        let (failed_tx, failed_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let (owner, completion) =
            crate::tun_gateway::spawn_tun_owner(|completion| async move {
                ready_tx.send(()).unwrap();
                finish_rx.await.unwrap();
                *completion.lock().unwrap() = true;
                failed_tx.send(()).unwrap();
                release_rx.await.unwrap();
                Err(crate::Error::Io(std::io::Error::other(
                    "TUN failed after readiness",
                )))
            });
        let service = ServerServiceTask::cooperative(
            owner,
            CancellationToken::new(),
            "tun-ready-then-failed".into(),
            completion,
            None,
        );
        ready_rx.await.unwrap();
        finish_tx.send(()).unwrap();
        failed_rx.await.unwrap();
        let runtime = RuntimeState::new(Vec::new(), Vec::new());
        let task_runtime = runtime.clone();
        let startup = tokio::spawn(async move {
            super::finish_server_startup(
                &task_runtime,
                vec![service],
                Duration::from_secs(1),
                Ok(()),
            )
            .await
        });
        tokio::task::yield_now().await;
        assert_ne!(runtime.lifecycle_state().as_str(), "running");
        release_tx.send(()).unwrap();
        let error = startup
            .await
            .expect("startup task")
            .err()
            .expect("a failed TUN must prevent publication");
        assert!(error.to_string().contains("tun-ready-then-failed"));
        assert!(error.to_string().contains("TUN failed after readiness"));
        assert_ne!(runtime.lifecycle_state().as_str(), "running");
    }

    #[tokio::test]
    async fn shutdown_reports_preexisting_service_panic_but_not_expected_abort() {
        let crashed = tokio::spawn(async { panic!("injected service panic") });
        while !crashed.is_finished() {
            tokio::task::yield_now().await;
        }
        let pending = tokio::spawn(std::future::pending::<()>());
        let runtime = RuntimeState::new(Vec::new(), Vec::new());
        let report = super::shutdown_server_runtime(
            &runtime,
            vec![
                ServerServiceTask::abort_on_shutdown(crashed, "metrics"),
                ServerServiceTask::abort_on_shutdown(pending, "observer"),
            ],
            Duration::from_secs(1),
            false,
        )
        .await;
        assert_eq!(report.service_errors.len(), 1);
        let error = report.service_errors[0].to_string();
        assert!(error.contains("metrics"));
        assert!(error.contains("injected service panic"));
    }

    #[tokio::test]
    async fn shutdown_reports_normal_completion_even_if_abort_was_requested() {
        let completed = tokio::spawn(async {});
        while !completed.is_finished() {
            tokio::task::yield_now().await;
        }
        let mut service = ServerServiceTask::abort_on_shutdown(completed, "metrics");
        // Model completion after the finished check but before abort takes effect.
        service.shutdown_abort_requested = true;
        let runtime = RuntimeState::new(Vec::new(), Vec::new());
        let report = super::shutdown_server_runtime(
            &runtime,
            vec![service],
            Duration::from_secs(1),
            false,
        )
        .await;
        assert_eq!(report.service_errors.len(), 1);
        assert!(report.service_errors[0].to_string().contains("metrics"));
        assert!(
            report.service_errors[0]
                .to_string()
                .contains("finished unexpectedly")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_times_out_when_aborted_service_does_not_yield() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let stuck = tokio::spawn(async move {
            started_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(400));
        });
        started_rx.await.unwrap();
        let runtime = RuntimeState::new(Vec::new(), Vec::new());
        let report = super::shutdown_server_runtime(
            &runtime,
            vec![ServerServiceTask::abort_on_shutdown(
                stuck,
                "stalled-service",
            )],
            Duration::from_millis(30),
            false,
        )
        .await;
        assert_eq!(report.service_errors.len(), 1);
        let error = report.service_errors[0].to_string();
        assert!(error.contains("stalled-service"));
        assert!(error.contains("cleanup state is unknown"));
    }

    #[cfg(any(feature = "hysteria", feature = "reality"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_times_out_a_stuck_inbound_and_continues_service_cleanup() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let stuck = tokio::task::spawn_blocking(move || {
            started_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
        });
        started_rx.await.unwrap();
        let runtime = RuntimeState::new(
            vec![socks_inbound("stuck-inbound", 10001)],
            Vec::new(),
        );
        runtime
            .inbound_manager()
            .register_tasks("stuck-inbound", vec![stuck]);
        let pending = tokio::spawn(std::future::pending::<()>());
        let report = super::shutdown_server_runtime(
            &runtime,
            vec![ServerServiceTask::abort_on_shutdown(
                pending,
                "other-service",
            )],
            Duration::from_millis(30),
            false,
        )
        .await;
        assert_eq!(report.stopped_inbounds, 0);
        assert!(report.service_errors.iter().any(|error| {
            error.to_string().contains("stuck-inbound")
                && error.to_string().contains("cleanup state is unknown")
        }));
        release_tx.send(()).unwrap();
    }

    #[cfg(any(feature = "hysteria", feature = "reality"))]
    #[tokio::test]
    async fn zero_connection_grace_still_allows_listener_abort_to_finish() {
        let runtime = RuntimeState::new(
            vec![socks_inbound("zero-grace-inbound", 10002)],
            Vec::new(),
        );
        let listener = tokio::spawn(std::future::pending::<()>());
        runtime
            .inbound_manager()
            .register_tasks("zero-grace-inbound", vec![listener]);

        let report = super::shutdown_server_runtime(
            &runtime,
            Vec::new(),
            Duration::ZERO,
            false,
        )
        .await;

        assert_eq!(report.stopped_inbounds, 1);
        assert!(
            report.service_errors.is_empty(),
            "{:?}",
            report.service_errors
        );
    }

    #[cfg(all(
        any(feature = "tun-gateway", feature = "xray-tun"),
        target_os = "linux"
    ))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zero_connection_grace_still_allows_cooperative_service_cleanup() {
        use tokio::sync::oneshot;

        let cancellation = CancellationToken::new();
        let owner_cancellation = cancellation.clone();
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let owner = tokio::spawn(async move {
            started_tx.send(()).unwrap();
            owner_cancellation.cancelled().await;
            release_rx.await.unwrap();
            Ok(crate::tun_gateway::TunOwnerExit::Cancelled)
        });
        started_rx.await.unwrap();
        let delayed_release = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            release_tx.send(()).unwrap();
        });

        let runtime = RuntimeState::new(Vec::new(), Vec::new());
        let report = shutdown_server_runtime(
            &runtime,
            vec![test_cooperative(
                owner,
                cancellation,
                "zero-grace-tun".into(),
            )],
            Duration::ZERO,
            false,
        )
        .await;
        delayed_release.await.unwrap();

        assert!(
            report.service_errors.is_empty(),
            "{:?}",
            report.service_errors
        );
    }

    #[cfg(all(
        any(feature = "tun-gateway", feature = "xray-tun"),
        target_os = "linux"
    ))]
    #[tokio::test]
    async fn shutdown_reports_tun_failure_that_completed_before_cancellation() {
        let owner = tokio::spawn(async {
            Err(crate::Error::Io(std::io::Error::other(
                "TUN packet stack exited before cancellation",
            )))
        });
        while !owner.is_finished() {
            tokio::task::yield_now().await;
        }
        let runtime = RuntimeState::new(Vec::new(), Vec::new());
        let report = shutdown_server_runtime(
            &runtime,
            vec![test_cooperative(
                owner,
                CancellationToken::new(),
                "tun-before-signal".into(),
            )],
            Duration::from_secs(1),
            false,
        )
        .await;
        assert_eq!(report.service_errors.len(), 1);
        let error = report.service_errors[0].to_string();
        assert!(error.contains("tun-before-signal"));
        assert!(error.contains("before cancellation"));
    }

    #[cfg(all(
        any(feature = "tun-gateway", feature = "xray-tun"),
        target_os = "linux"
    ))]
    #[tokio::test]
    async fn dropping_startup_requests_cooperative_cleanup_after_inflight_work() {
        use tokio::sync::oneshot;

        let cancellation = CancellationToken::new();
        let owner_cancellation = cancellation.clone();
        let (started_tx, started_rx) = oneshot::channel();
        let (finish_operation_tx, finish_operation_rx) = oneshot::channel();
        let (cleaned_tx, mut cleaned_rx) = oneshot::channel();
        let owner = tokio::spawn(async move {
            started_tx.send(()).unwrap();
            finish_operation_rx.await.unwrap();
            assert!(owner_cancellation.is_cancelled());
            cleaned_tx.send(()).unwrap();
            Ok(crate::tun_gateway::TunOwnerExit::Cancelled)
        });
        let (registered_tx, registered_rx) = oneshot::channel();
        let startup = tokio::spawn(async move {
            let _service = test_cooperative(owner, cancellation, "test-tun".into());
            registered_tx.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        registered_rx.await.unwrap();
        started_rx.await.unwrap();
        startup.abort();
        let _ = startup.await;
        assert!(cleaned_rx.try_recv().is_err());
        finish_operation_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), cleaned_rx)
            .await
            .expect("owner did not finish cleanup")
            .expect("owner disappeared before cleanup");
    }

    #[cfg(all(
        any(feature = "tun-gateway", feature = "xray-tun"),
        target_os = "linux"
    ))]
    #[tokio::test]
    async fn cooperative_cleanup_timeout_reports_unknown_while_runtime_remains_alive()
     {
        use tokio::sync::oneshot;

        let cancellation = CancellationToken::new();
        let owner_cancellation = cancellation.clone();
        let (cleanup_started_tx, cleanup_started_rx) = oneshot::channel();
        let (finish_cleanup_tx, finish_cleanup_rx) = oneshot::channel();
        let (cleaned_tx, cleaned_rx) = oneshot::channel();
        let owner = tokio::spawn(async move {
            owner_cancellation.cancelled().await;
            cleanup_started_tx.send(()).unwrap();
            finish_cleanup_rx.await.unwrap();
            cleaned_tx.send(()).unwrap();
            Ok(crate::tun_gateway::TunOwnerExit::Cancelled)
        });
        let runtime = RuntimeState::new(Vec::new(), Vec::new());
        let shutdown = tokio::spawn(async move {
            shutdown_server_runtime(
                &runtime,
                vec![test_cooperative(owner, cancellation, "test-tun".into())],
                Duration::from_millis(100),
                false,
            )
            .await
        });
        cleanup_started_rx.await.unwrap();
        let report = tokio::time::timeout(Duration::from_secs(2), shutdown)
            .await
            .expect("shutdown did not respect its deadline")
            .expect("shutdown task panicked");
        assert!(
            report
                .service_errors
                .first()
                .expect("cleanup timeout must be reported")
                .to_string()
                .contains("kernel resource state is unknown")
        );
        finish_cleanup_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), cleaned_rx)
            .await
            .expect("owner was aborted on timeout")
            .expect("cleanup completion sender was lost");
    }

    #[cfg(all(
        any(feature = "tun-gateway", feature = "xray-tun"),
        target_os = "linux"
    ))]
    #[tokio::test]
    async fn startup_error_includes_cooperative_cleanup_failure() {
        let cancellation = CancellationToken::new();
        let owner_cancellation = cancellation.clone();
        let owner = tokio::spawn(async move {
            owner_cancellation.cancelled().await;
            Err(crate::Error::Io(std::io::Error::other(
                "injected route removal failure",
            )))
        });
        let runtime = RuntimeState::new(Vec::new(), Vec::new());
        let error = super::finish_server_startup(
            &runtime,
            vec![test_cooperative(owner, cancellation, "test-tun".into())],
            Duration::from_secs(1),
            Err(crate::Error::InvalidConfig(
                "injected startup failure".into(),
            )),
        )
        .await
        .err()
        .expect("startup must fail");
        let message = error.to_string();
        assert!(message.contains("injected startup failure"));
        assert!(message.contains("injected route removal failure"));
    }

    #[cfg(all(
        any(feature = "tun-gateway", feature = "xray-tun"),
        target_os = "linux"
    ))]
    #[tokio::test]
    async fn shutdown_retains_all_cleanup_failures_and_primary_error() {
        let failing_cancel = CancellationToken::new();
        let failing_owner_cancel = failing_cancel.clone();
        let failing = tokio::spawn(async move {
            failing_owner_cancel.cancelled().await;
            Err(crate::Error::Io(std::io::Error::other(
                "route removal failed",
            )))
        });
        let stalled_cancel = CancellationToken::new();
        let stalled_owner_cancel = stalled_cancel.clone();
        let (release, wait_release) = tokio::sync::oneshot::channel::<()>();
        let stalled = tokio::spawn(async move {
            stalled_owner_cancel.cancelled().await;
            let _ = wait_release.await;
            Ok(crate::tun_gateway::TunOwnerExit::Cancelled)
        });
        let runtime = RuntimeState::new(Vec::new(), Vec::new());
        let report = shutdown_server_runtime(
            &runtime,
            vec![
                test_cooperative(failing, failing_cancel, "tun-a".into()),
                test_cooperative(stalled, stalled_cancel, "tun-b".into()),
            ],
            Duration::from_millis(100),
            true,
        )
        .await;
        assert_eq!(report.service_errors.len(), 2);
        let error = super::append_cleanup_errors(
            crate::Error::Io(std::io::Error::other("injected inbound failure")),
            &report.service_errors,
        );
        let message = error.to_string();
        assert!(message.contains("injected inbound failure"));
        assert!(message.contains("tun-a: route removal failed"));
        assert!(message.contains("tun-b: cooperative service cleanup timed out"));
        assert!(message.contains("kernel resource state is unknown"));
        let _ = release.send(());
    }

    #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
    #[tokio::test]
    async fn tun_device_startup_failure_rolls_back_bound_inbound() {
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("reserve an ephemeral inbound port");
        let listen_address = probe.local_addr().expect("read inbound address");
        drop(probe);

        let inbound = ServerConfig {
            tag: "rollback-probe".into(),
            bind_location: BindLocation::Address(NetLocation::from_ip_addr(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                listen_address.port(),
            )),
            protocol: ServerProxyConfig::Socks {
                accounts: SocksUserStore::new(Vec::new()),
                udp_enabled: false,
                udp_response_ip: None,
                user_level: 0,
            },
            transport: Transport::Tcp,
            quic_settings: None,
            sniffing: None,
            tcp_socket_policy: None,
        };
        let runtime_state = RuntimeState::new(vec![inbound], Vec::new());
        let tun_gateway = TunGatewayPlan::try_from(TunGatewayConfig {
            // `lo` already names Linux's loopback device. TUNSETIFF must reject
            // this incompatible existing device without changing host links.
            name: "lo".into(),
            address: "10.253.0.1/24".into(),
            ipv6_address: None,
            mtu: 1500,
            routes: Vec::new(),
            route_from: Vec::new(),
            route_input_interface: None,
            route_table: None,
            route_rule_priority: None,
            inbound_tag: "tun-gateway".into(),
            user_level: 0,
            max_tcp_connections: 1,
            max_udp_sessions: 1,
        })
        .expect("compile valid TUN gateway plan");

        let startup = start_server_resources(
            &runtime_state,
            ServerStartupConfig {
                #[cfg(feature = "monitoring")]
                monitoring: Default::default(),
                skip_inbound_tag: None,
                api: None,
                #[cfg(feature = "api")]
                api_listen: None,
                #[cfg(feature = "vless-reverse")]
                reverse_bridge_plans: Vec::new(),
                tun_gateway: Some(tun_gateway),
                #[cfg(all(feature = "xray-tun", target_os = "linux"))]
                xray_tuns: Vec::new(),
            },
            Duration::from_secs(1),
        )
        .await;

        let error = match startup {
            Err(error) => error,
            Ok(service_tasks) => {
                shutdown_server_runtime(
                    &runtime_state,
                    service_tasks,
                    Duration::from_secs(1),
                    true,
                )
                .await;
                panic!(
                    "TUN creation with the existing loopback interface name must fail"
                );
            }
        };
        assert!(
            error
                .to_string()
                .contains("failed to create tunGateway device lo"),
            "expected TUN creation failure, got: {error}"
        );
        let crate::Error::Io(io_error) = &error else {
            panic!("TUN creation failure must remain an I/O error: {error}");
        };
        let context = io_error.get_ref().expect(
            "the contextual I/O error should retain the TUN creation context",
        );
        let original_io_error = std::error::Error::source(context)
            .and_then(|source| source.downcast_ref::<std::io::Error>())
            .expect("the contextual error must retain the original operating-system error");
        assert_eq!(
            io_error.kind(),
            original_io_error.kind(),
            "TUN startup must preserve the operating-system error kind"
        );

        TcpListener::bind(listen_address)
            .expect("startup rollback must release the previously bound inbound");
    }
}
