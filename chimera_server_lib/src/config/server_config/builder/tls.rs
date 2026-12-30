use crate::{Error, config::StreamSettings};

#[cfg(feature = "reality")]
use chimera_reality::reality::{decode_private_key, decode_short_id};

#[cfg(feature = "reality")]
use super::super::types::RealityTransportConfig;
use super::super::types::ServerProxyConfig;
#[cfg(feature = "tls")]
use super::super::types::{
    TlsCertificateConfig, TlsCertificateUsage, TlsServerConfig,
};
#[cfg(feature = "reality")]
use crate::address::{Address, NetLocation};

#[cfg(feature = "reality")]
fn parse_version_triplet(
    value: &Option<String>,
    field: &str,
) -> Result<Option<[u8; 3]>, Error> {
    match value {
        None => Ok(None),
        Some(text) if text.trim().is_empty() => Ok(None),
        Some(text) => {
            let components = text.split('.').collect::<Vec<_>>();
            if components.len() != 3
                || components.iter().any(|component| component.is_empty())
            {
                return Err(Error::InvalidConfig(format!(
                    "{field} must use major.minor.patch format"
                )));
            }

            let mut parts = [0u8; 3];
            for (idx, part) in components.iter().enumerate() {
                parts[idx] = part.parse::<u8>().map_err(|_| {
                    Error::InvalidConfig(format!("invalid {field} value: {text}"))
                })?;
            }
            Ok(Some(parts))
        }
    }
}

#[cfg(feature = "reality")]
fn ensure_reality_inbound_supported_fields(
    settings: &crate::config::RealitySettings,
) -> Result<(), Error> {
    if !settings.mldsa65_seed.is_empty()
        || !settings.master_key_log.is_empty()
        || [
            &settings.limit_fallback_download,
            &settings.limit_fallback_upload,
        ]
        .into_iter()
        .flatten()
        .any(|limit| limit != &crate::config::RealityFallbackLimit::default())
    {
        return Err(Error::InvalidConfig(
            "unsupported REALITY mldsa65Seed, fallback limit or key logging".into(),
        ));
    }
    if settings.public_key.is_some() {
        return Err(Error::InvalidConfig(
            "reality publicKey is an outbound/client setting and is not valid for inbound realitySettings"
                .into(),
        ));
    }
    if settings.fingerprint.is_some() {
        return Err(Error::InvalidConfig(
            "reality fingerprint is an outbound/client setting and is not valid for inbound realitySettings"
                .into(),
        ));
    }
    if settings.spider_x.is_some() {
        return Err(Error::InvalidConfig(
            "reality spiderX is an outbound/client setting and is not valid for inbound realitySettings"
                .into(),
        ));
    }
    if settings.xver.unwrap_or_default() != 0 {
        return Err(Error::InvalidConfig(
            "reality xver values other than 0 are not supported yet".into(),
        ));
    }

    Ok(())
}

#[cfg(feature = "reality")]
fn ensure_reality_network_supported(
    stream_settings: &StreamSettings,
) -> Result<(), Error> {
    let network = stream_settings.network.trim().to_ascii_lowercase();
    if matches!(network.as_str(), "" | "tcp" | "raw" | "xhttp" | "grpc") {
        return Ok(());
    }

    Err(Error::InvalidConfig(
        "REALITY only supports RAW, XHTTP and gRPC for now.".into(),
    ))
}

#[cfg(feature = "reality")]
fn build_reality_layer(
    protocol: ServerProxyConfig,
    stream_settings: &StreamSettings,
) -> Result<ServerProxyConfig, Error> {
    ensure_reality_network_supported(stream_settings)?;
    let settings = stream_settings.reality_settings.as_ref().ok_or_else(|| {
        Error::InvalidConfig("reality inbound requires realitySettings".into())
    })?;
    ensure_reality_inbound_supported_fields(settings)?;

    let dest = NetLocation::from_str(&settings.dest, Some(443)).map_err(|_| {
        Error::InvalidConfig(format!(
            "invalid reality.dest value: {}",
            settings.dest
        ))
    })?;

    if !matches!(dest.address(), Address::Hostname(_))
        && settings.server_names.is_empty()
    {
        return Err(Error::InvalidConfig(
            "reality.dest may be an ip address only when realitySettings.serverNames is explicitly configured"
                .into(),
        ));
    }

    let private_key = decode_private_key(&settings.private_key).map_err(|err| {
        Error::InvalidConfig(format!("invalid reality privateKey: {err}"))
    })?;

    if settings.short_ids.is_empty() {
        return Err(Error::InvalidConfig(
            "reality inbound requires at least one shortId".into(),
        ));
    }
    let configured_short_ids = settings
        .short_ids
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let short_ids = configured_short_ids
        .iter()
        .map(|short_id| {
            decode_short_id(short_id).map_err(|err| {
                Error::InvalidConfig(format!(
                    "invalid reality shortId {short_id}: {err}"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    // Keep xray-core style behavior: maxTimeDiff = 0 means disabled.
    let max_time_diff = settings.max_time_diff.filter(|diff| *diff > 0);
    let min_client_version =
        parse_version_triplet(&settings.min_client_ver, "minClientVer")?;
    let max_client_version =
        parse_version_triplet(&settings.max_client_ver, "maxClientVer")?;

    let mut server_names = settings.server_names.clone();
    if server_names.is_empty()
        && let Address::Hostname(hostname) = dest.address()
    {
        server_names.push(hostname.clone());
    }

    Ok(ServerProxyConfig::Reality(RealityTransportConfig {
        dest,
        private_key,
        short_ids,
        cipher_suites: settings.cipher_suites.clone(),
        max_time_diff,
        min_client_version,
        max_client_version,
        server_names,
        inner: Box::new(protocol),
    }))
}

#[cfg(feature = "tls")]
fn pem_lines_to_bytes(lines: &[String]) -> Vec<u8> {
    lines.join("\n").into_bytes()
}

#[cfg(feature = "tls")]
fn parse_certificate_usage(value: Option<&str>) -> TlsCertificateUsage {
    match value
        .unwrap_or("encipherment")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "verify" => TlsCertificateUsage::Verify,
        "issue" => TlsCertificateUsage::Issue,
        _ => TlsCertificateUsage::Encipherment,
    }
}

#[cfg(feature = "tls")]
fn build_tls_certificate(
    certificate: &crate::config::Certificate,
) -> Result<TlsCertificateConfig, Error> {
    if certificate.ocsp_stapling.unwrap_or_default() != 0
        || certificate.build_chain.unwrap_or(false)
    {
        return Err(Error::InvalidConfig(
            "unsupported TLS OCSP or chain construction".into(),
        ));
    }
    let certificate_path = certificate
        .certificate_file
        .as_ref()
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);
    let key_path = certificate
        .key_file
        .as_ref()
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);
    let certificate_pem = pem_lines_to_bytes(&certificate.certificate);
    let key_pem =
        (!certificate.key.is_empty()).then(|| pem_lines_to_bytes(&certificate.key));
    let usage = parse_certificate_usage(certificate.usage.as_deref());
    if !matches!(usage, TlsCertificateUsage::Encipherment) {
        return Err(Error::InvalidConfig(
            "inbound TLS certificate authority usage is unsupported".into(),
        ));
    }

    if certificate_path.is_none() && certificate_pem.is_empty() {
        return Err(Error::InvalidConfig(
            "tls certificate requires certificateFile or certificate".into(),
        ));
    }

    if key_path.is_none() && key_pem.is_none() {
        return Err(Error::InvalidConfig(
            "tls encipherment certificate requires keyFile or key".into(),
        ));
    }

    Ok(TlsCertificateConfig {
        certificate_path,
        certificate_pem,
        key_path,
        key_pem,
        usage,
    })
}

#[cfg(feature = "tls")]
fn build_tls_layer(
    protocol: ServerProxyConfig,
    stream_settings: &StreamSettings,
) -> Result<ServerProxyConfig, Error> {
    let tls_settings = stream_settings.tls_settings.as_ref().ok_or_else(|| {
        Error::InvalidConfig("tls inbound requires tlsSettings configuration".into())
    })?;

    if tls_settings.allow_insecure
        || !tls_settings.curve_preferences.is_empty()
        || !tls_settings.master_key_log.is_empty()
        || !tls_settings.ech_server_keys.is_empty()
        || !tls_settings.pinned_peer_cert_sha256.is_empty()
        || !tls_settings.verify_peer_cert_by_name.is_empty()
        || tls_settings.use_system_ca
        || tls_settings.disable_system_root.unwrap_or(false)
        || tls_settings
            .cipher_suites
            .as_ref()
            .is_some_and(|s| !s.is_empty())
    {
        return Err(Error::InvalidConfig("unsupported inbound TLS key logging, ECH, verification or cipher settings".into()));
    }
    let certificates = tls_settings
        .certificates
        .iter()
        .map(build_tls_certificate)
        .collect::<Result<Vec<_>, _>>()?;

    if certificates.is_empty() {
        return Err(Error::InvalidConfig(
            "tls inbound requires at least one certificate".into(),
        ));
    }

    Ok(ServerProxyConfig::Tls(TlsServerConfig {
        certificates,
        alpn_protocols: tls_settings.alpn.clone(),
        enable_session_resumption: tls_settings
            .enable_session_resumption
            .unwrap_or(false),
        reject_unknown_sni: tls_settings.reject_unknown_sni.unwrap_or(false),
        min_version: tls_settings.min_version.clone(),
        max_version: tls_settings.max_version.clone(),
        server_name: tls_settings.server_name.clone(),
        inner: Box::new(protocol),
    }))
}

pub(super) fn apply_security_layers(
    protocol: ServerProxyConfig,
    stream_settings: &StreamSettings,
) -> Result<ServerProxyConfig, Error> {
    let security = stream_settings
        .security
        .as_deref()
        .map(|value| value.trim().to_ascii_lowercase());

    match security.as_deref() {
        None | Some("") | Some("none") => Ok(protocol),
        #[cfg(feature = "tls")]
        Some("tls") => build_tls_layer(protocol, stream_settings),
        #[cfg(not(feature = "tls"))]
        Some("tls") => Err(Error::InvalidConfig(
            "tls security layer requires the tls feature".into(),
        )),
        #[cfg(feature = "reality")]
        Some("reality") => build_reality_layer(protocol, stream_settings),
        #[cfg(not(feature = "reality"))]
        Some("reality") => Err(Error::InvalidConfig(
            "reality security layer requires the reality feature".into(),
        )),
        Some(unsupported) => Err(Error::InvalidConfig(format!(
            "unsupported streamSettings.security={unsupported}"
        ))),
    }
}

#[cfg(all(test, feature = "reality"))]
mod tests {
    use super::*;
    use crate::config::server_config::SocksUserStore;

    fn socks_protocol() -> ServerProxyConfig {
        ServerProxyConfig::Socks {
            accounts: SocksUserStore::new(Vec::new()),
            udp_enabled: false,
            udp_response_ip: None,
            user_level: 0,
        }
    }

    fn reality_stream_settings(network: &str) -> StreamSettings {
        serde_json::from_value(serde_json::json!({
            "network": network,
            "security": "reality"
        }))
        .expect("stream settings")
    }

    #[test]
    fn reality_rejects_websocket_and_httpupgrade_like_xray_v26_2_6() {
        for network in ["ws", "websocket", "httpupgrade"] {
            let error = apply_security_layers(
                socks_protocol(),
                &reality_stream_settings(network),
            )
            .expect_err("unsupported REALITY transport");
            assert!(
                error
                    .to_string()
                    .contains("REALITY only supports RAW, XHTTP and gRPC for now."),
                "network={network}, error={error}"
            );
        }
    }

    #[test]
    fn reality_allows_xray_v26_2_6_supported_network_names() {
        for network in ["", "tcp", "raw", "xhttp", "grpc"] {
            let error = apply_security_layers(
                socks_protocol(),
                &reality_stream_settings(network),
            )
            .expect_err(
                "missing realitySettings should be the next validation error",
            );
            assert!(
                error
                    .to_string()
                    .contains("reality inbound requires realitySettings"),
                "network={network}, error={error}"
            );
        }
    }
}
