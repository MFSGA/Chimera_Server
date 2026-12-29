use super::proto::chimera::app::sessions::{
    Capabilities, CapabilitiesRequest, DropUsersRequest, Inbound, Operation,
    OperationRequest,
    session_service_server::{SessionService, SessionServiceServer},
};
use crate::{
    inbound::{InboundManager, managed::Panel},
    runtime::RuntimeState,
};
use std::{sync::Arc, time::Duration};
use tonic::{Request, Response, Status};

pub(super) struct Sessions {
    manager: Arc<InboundManager>,
    runtime: RuntimeState,
    permits: tokio::sync::Semaphore,
}

pub(super) fn build_service(
    runtime: RuntimeState,
) -> SessionServiceServer<Sessions> {
    SessionServiceServer::new(Sessions {
        manager: runtime.inbound_manager(),
        runtime,
        permits: tokio::sync::Semaphore::new(16),
    })
    .max_decoding_message_size(16 * 1024)
}

impl Sessions {
    fn panel(&self) -> Result<&Panel, Status> {
        self.manager
            .panel
            .get()
            .ok_or_else(|| Status::failed_precondition("not managed"))
    }

    fn ready(&self, panel: &Panel) -> Result<(), Status> {
        if !self.runtime.is_ready()
            || panel
                .scopes
                .values()
                .flatten()
                .any(|s| self.manager.generation(&s.tag) != Some(s.inbound))
        {
            return Err(Status::failed_precondition("managed listener set changed"));
        }
        Ok(())
    }
}

#[tonic::async_trait]
impl SessionService for Sessions {
    async fn get_capabilities(
        &self,
        _: Request<CapabilitiesRequest>,
    ) -> Result<Response<Capabilities>, Status> {
        let panel = self.panel()?;
        self.ready(panel)?;
        let inbounds = panel
            .scopes
            .iter()
            .map(|(tag, scope)| {
                let mut inbound = Inbound {
                    tag: tag.clone(),
                    ..Inbound::default()
                };
                if let Some(s) = scope {
                    inbound.generation = s.inbound;
                    inbound.protocol = s.protocol.into();
                    inbound.scope = match s.protocol {
                        "hysteria2" => "authenticated-quic",
                        "shadowsocks" => "tcp",
                        _ => "authenticated-stream",
                    }
                    .into();
                }
                inbound
            })
            .collect();
        Ok(Response::new(Capabilities {
            instance: panel.history.instance.clone(),
            version: 1,
            inbounds,
        }))
    }

    async fn drop_users(
        &self,
        req: Request<DropUsersRequest>,
    ) -> Result<Response<Operation>, Status> {
        let _permit = self
            .permits
            .try_acquire()
            .map_err(|_| Status::resource_exhausted("session control busy"))?;
        let panel = self.panel()?;
        let op = {
            let _guard = panel.writes.lock().await;
            self.ready(panel)?;
            panel.history.manual(panel, req.into_inner())?
        };
        Ok(Response::new(
            op.report(&panel.history.instance, Duration::from_secs(1))
                .await,
        ))
    }

    async fn get_operation(
        &self,
        req: Request<OperationRequest>,
    ) -> Result<Response<Operation>, Status> {
        let _permit = self
            .permits
            .try_acquire()
            .map_err(|_| Status::resource_exhausted("session control busy"))?;
        let panel = self.panel()?;
        let key = req.into_inner();
        let op = panel.history.get(&key.instance, &key.operation_id)?;
        Ok(Response::new(
            op.report(&key.instance, Duration::ZERO).await,
        ))
    }
}
