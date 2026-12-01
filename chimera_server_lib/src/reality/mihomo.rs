use serde::Deserialize;

use super::{CipherSuite, RealityClientConfig, decode_public_key, decode_short_id};

/// mihomo (Clash.Meta) reality-opts helper for building a client config.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct MihomoRealityOpts {
    #[serde(rename = "public-key")]
    pub public_key: String,
    #[serde(rename = "short-id", default)]
    pub short_id: Option<String>,
    /// Optional override for SNI; fall back to proxy server host when missing.
    #[serde(default)]
    pub server_name: Option<String>,
    /// Placeholder accepted for compatibility; not used by the handshake.
    #[serde(rename = "spider-x", default)]
    pub spider_x: Option<String>,
    /// TLS 1.3 cipher suites to offer. Empty means use the built-in defaults.
    #[serde(default, alias = "cipherSuites", alias = "cipher_suites")]
    pub cipher_suites: Vec<CipherSuite>,
}

impl MihomoRealityOpts {
    /// Build a Reality client config using a fallback SNI if the mihomo entry omitted it.
    pub fn to_client_config(
        &self,
        default_server_name: &str,
    ) -> Result<RealityClientConfig, crate::Error> {
        let public_key = decode_public_key(&self.public_key).map_err(|e| {
            crate::Error::InvalidConfig(format!("invalid reality public key: {e}"))
        })?;
        let short_id = decode_short_id(self.short_id.as_deref().unwrap_or(""))
            .map_err(|e| {
                crate::Error::InvalidConfig(format!("invalid reality short_id: {e}"))
            })?;
        let server_name = self
            .server_name
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_server_name.to_string());

        Ok(RealityClientConfig {
            public_key,
            short_id,
            server_name,
            cipher_suites: self.cipher_suites.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chimera_reality::reality::generate_keypair;

    #[test]
    fn mihomo_reality_opts_preserve_cipher_suites() {
        let (_, public_key) = generate_keypair().unwrap();
        let opts: MihomoRealityOpts = serde_json::from_value(serde_json::json!({
            "public-key": public_key,
            "short-id": "4ac97aaf8b9b0356",
            "server-name": "www.apple.com",
            "cipher-suites": ["TLS_CHACHA20_POLY1305_SHA256"]
        }))
        .unwrap();

        let config = opts.to_client_config("fallback.example").unwrap();

        assert_eq!(
            config.cipher_suites,
            vec![CipherSuite::CHACHA20_POLY1305_SHA256]
        );
    }
}
