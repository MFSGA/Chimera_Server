//! Couple grant changes to successful store publications, including ordinary
//! Xray AlterInbound calls. Do not change the upstream protobuf response.
use super::{AlterInboundOperation, HandlerServiceImpl, proto};
use crate::session::control::{Scope, panel_id};
use prost::Message;
use proto::xray::app::proxyman::command::AlterInboundResponse;
use std::time::Duration;
use tonic::{Response, Status, metadata::MetadataValue};

pub(super) struct Change<'a> {
    pub scope: &'a Scope,
    id: u64,
    remove: bool,
}

impl HandlerServiceImpl {
    pub(super) fn managed_change<'a>(
        &'a self,
        tag: &str,
        op: &AlterInboundOperation,
    ) -> Result<Option<Change<'a>>, Status> {
        let Some(scope) = self.inbound_manager.scope(tag) else {
            return Ok(None);
        };
        let invalid = || Status::invalid_argument("invalid managed account");
        let (id, remove) = match op {
            AlterInboundOperation::Noop => return Ok(None),
            AlterInboundOperation::AddUser(op) => {
                let user = op.user.as_ref().ok_or_else(invalid)?;
                let id = panel_id(&user.email).ok_or_else(invalid)?;
                self.validate_managed_add(scope, user)?;
                (id, false)
            }
            AlterInboundOperation::RemoveUser(op) => {
                (panel_id(&op.email).ok_or_else(invalid)?, true)
            }
        };
        Ok(Some(Change { scope, id, remove }))
    }

    fn validate_managed_add(
        &self,
        scope: &Scope,
        user: &proto::xray::common::protocol::User,
    ) -> Result<(), Status> {
        let duplicate = || Status::already_exists("ambiguous managed account");
        let missing = || Status::failed_precondition("managed store not available");
        match scope.protocol {
            #[cfg(feature = "vless")]
            "vless" => {
                let new = self.parse_vless_user(user)?;
                if new.reverse.is_some() {
                    return Err(Status::invalid_argument(
                        "managed reverse unsupported",
                    ));
                }
                let credential = crate::outbound::parse_xray_uuid(&new.user_id)
                    .map_err(|_| {
                        Status::invalid_argument("invalid managed account")
                    })?;
                let users = self
                    .runtime
                    .vless_users_snapshot(&scope.tag)
                    .ok_or_else(missing)?;
                if users.find(&credential).is_some() {
                    return Err(duplicate());
                }
            }
            #[cfg(feature = "trojan")]
            "trojan" => {
                let new = self.parse_trojan_user(user)?;
                let store = self
                    .runtime
                    .trojan_user_store(&scope.tag)
                    .ok_or_else(missing)?;
                if new.password.is_empty()
                    || store.snapshot().iter().any(|u| u.password == new.password)
                {
                    return Err(duplicate());
                }
            }
            #[cfg(feature = "shadowsocks")]
            "shadowsocks" => {
                let store = self
                    .runtime
                    .shadowsocks_user_store(&scope.tag)
                    .ok_or_else(missing)?;
                let new = self.parse_shadowsocks_user_with_identity_method(
                    store.identity_method(),
                    user,
                )?;
                if store
                    .snapshot()
                    .iter()
                    .any(|u| u.email == user.email || u.password == new.password)
                {
                    return Err(duplicate());
                }
            }
            #[cfg(feature = "hysteria")]
            "hysteria2" => {
                use crate::handler::hysteria2::connection::xray_uuid_auth_key;
                let new = self.parse_hysteria_client(user)?;
                let masked = xray_uuid_auth_key(&new.password).map(|(k, _)| k);
                let store = self
                    .runtime
                    .hysteria_user_store(&scope.tag)
                    .ok_or_else(missing)?;
                if new.password.is_empty()
                    || store.snapshot().iter().any(|u| {
                        u.email == new.email
                            || u.password == new.password
                            || masked.is_some_and(|key| {
                                xray_uuid_auth_key(&u.password)
                                    .is_some_and(|(k, _)| k == key)
                            })
                    })
                {
                    return Err(duplicate());
                }
            }
            _ => return Err(missing()),
        }
        Ok(())
    }

    pub(super) async fn published(
        &self,
        change: Option<Change<'_>>,
    ) -> Result<Response<AlterInboundResponse>, Status> {
        let mut response = Response::new(AlterInboundResponse {});
        let Some(change) = change else {
            return Ok(response);
        };
        if !change.remove {
            change.scope.add(change.id);
            return Ok(response);
        }
        // No await between publication and invalidation. A racing old
        // handshake is either captured here or rejected on registration.
        let (grant, selected) = change.scope.revoke(change.id);
        if let Some(grant) = grant {
            let panel = self.inbound_manager.panel.get().expect("configured panel");
            let op = panel.history.revoke(grant, selected);
            let receipt = op
                .report(&panel.history.instance, Duration::from_millis(25))
                .await;
            response.metadata_mut().insert_bin(
                "chimera-session-bin",
                MetadataValue::from_bytes(&receipt.encode_to_vec()),
            );
        }
        Ok(response)
    }
}
