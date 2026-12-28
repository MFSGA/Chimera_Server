use crate::{ConfigError, LiteralConfig, config::parse_error};

#[derive(Debug, Clone, Copy)]
pub enum ConfigFormat {
    Json,
    Json5,
}

pub fn parse_config_content(
    content: &str,
    format: Option<ConfigFormat>,
) -> Result<LiteralConfig, ConfigError> {
    match format {
        Some(ConfigFormat::Json) => serde_json::from_str(content).map_err(|err| {
            ConfigError::InvalidConfig(format!(
                "could not parse JSON: {}",
                parse_error::json(
                    &err,
                    parse_error::json_field_path::<LiteralConfig>(content),
                )
            ))
        }),
        Some(ConfigFormat::Json5) => json5::from_str(content).map_err(|err| {
            ConfigError::InvalidConfig(format!(
                "could not parse JSON5: {}",
                parse_error::json5(
                    &err,
                    parse_error::json5_field_path::<LiteralConfig>(content),
                )
            ))
        }),
        None => serde_json::from_str(content).or_else(|json_err| {
            json5::from_str(content).map_err(|json5_err| {
                ConfigError::InvalidConfig(format!(
                    "could not parse config as JSON ({}) or JSON5 ({})",
                    parse_error::json(
                        &json_err,
                        parse_error::json_field_path::<LiteralConfig>(content),
                    ),
                    parse_error::json5(
                        &json5_err,
                        parse_error::json5_field_path::<LiteralConfig>(content),
                    )
                ))
            })
        }),
    }
}
