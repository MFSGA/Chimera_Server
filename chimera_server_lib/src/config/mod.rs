pub use chimera_server_config::config::*;

pub mod internal;
pub mod server_config;

/// Go JSON accepts case variants of known keys. Reject ambiguous variants
/// instead of letting map order select an access policy or a user list.
pub(crate) fn normalize_xray_fields(
    value: &mut serde_json::Value,
    fields: &[&'static str],
) -> Result<(), &'static str> {
    let Some(object) = value.as_object_mut() else {
        return Ok(());
    };
    let aliases = object
        .keys()
        .filter_map(|key| {
            let field = fields
                .iter()
                .copied()
                .find(|field| key.eq_ignore_ascii_case(field))?;
            (key != field).then(|| (key.clone(), field))
        })
        .collect::<Vec<_>>();
    for (key, field) in aliases {
        if object.contains_key(field) {
            return Err(field);
        }
        if let Some(value) = object.remove(&key) {
            object.insert(field.to_owned(), value);
        }
    }
    Ok(())
}
