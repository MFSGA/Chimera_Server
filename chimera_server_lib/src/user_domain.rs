use std::env;

pub(crate) use chimera_user_domain::{
    UserDomainAccessAuditContext, UserDomainAccessAuditEvent,
    UserDomainAccessFailure, UserDomainAccessPublication, UserDomainAccessRevision,
    UserDomainAccessStatus, UserDomainAccessStore,
};

#[cfg(feature = "api")]
pub(crate) use chimera_user_domain::UserDomainAccessError;

pub(crate) fn parse_publication(
    json_config: &str,
) -> Result<UserDomainAccessPublication, UserDomainAccessFailure> {
    chimera_user_domain::parse_publication_with_node_uuid_provider(
        json_config,
        configured_node_uuid,
    )
}

// Keep the deployment-specific environment lookup at the server boundary.
fn configured_node_uuid() -> Option<String> {
    first_non_empty_node_uuid(
        ["CHIMERA_NODE_UUID", "RNODE_NODE_UUID", "NODE_UUID"]
            .iter()
            .filter_map(|name| env::var(name).ok()),
    )
}

fn first_non_empty_node_uuid(
    values: impl IntoIterator<Item = String>,
) -> Option<String> {
    values
        .into_iter()
        .map(|value| value.trim().to_string())
        .find(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::first_non_empty_node_uuid;

    #[test]
    fn node_uuid_uses_first_non_empty_trimmed_value() {
        assert_eq!(
            first_non_empty_node_uuid([
                "  ".to_string(),
                " node-from-chimera ".to_string(),
                "node-from-rnode".to_string(),
            ]),
            Some("node-from-chimera".to_string())
        );
        assert_eq!(
            first_non_empty_node_uuid([String::new(), " \t".to_string()]),
            None
        );
    }
}
