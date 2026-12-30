//! The same checked targets back file settings and HandlerService. Local
//! socket addresses are fixed by the operator before the listener starts.
use crate::address::NetLocation;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "Literal")]
pub struct VlessFallback {
    pub name: String,
    pub alpn: String,
    pub path: String,
    pub dest: VlessFallbackTarget,
    pub xver: u8,
}

#[derive(Debug, Clone)]
pub enum VlessFallbackTarget {
    Tcp(NetLocation),
    #[cfg(unix)]
    Unix {
        address: std::sync::Arc<std::os::unix::net::SocketAddr>,
        /// Xray encodes abstract names with @ and optional NUL padding.
        wire: String,
    },
}

impl From<NetLocation> for VlessFallbackTarget {
    fn from(value: NetLocation) -> Self {
        Self::Tcp(value)
    }
}

impl std::fmt::Display for VlessFallbackTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(dest) => match dest.to_socket_addr_nonblocking() {
                Some(addr) => addr.fmt(f),
                None => dest.fmt(f),
            },
            #[cfg(unix)]
            Self::Unix { wire, .. } => f.write_str(wire),
        }
    }
}

#[derive(Deserialize)]
struct Literal {
    dest: serde_json::Value,
    name: Option<String>,
    alpn: Option<String>,
    path: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    xver: Option<u64>,
}

impl TryFrom<Literal> for VlessFallback {
    type Error = String;

    fn try_from(raw: Literal) -> Result<Self, String> {
        let dest = match raw.dest {
            serde_json::Value::Number(n) if n.is_u64() => n.to_string(),
            serde_json::Value::String(s) => s,
            _ => return Err("vless fallback dest must be a port or endpoint".into()),
        };
        Self::compile(
            raw.name.unwrap_or_default(),
            raw.alpn.unwrap_or_default(),
            raw.path.unwrap_or_default(),
            &raw.kind.unwrap_or_default(),
            dest,
            raw.xver.unwrap_or_default(),
        )
    }
}

impl VlessFallback {
    pub(crate) fn from_json(value: serde_json::Value) -> Result<Self, String> {
        let raw: Literal = serde_json::from_value(value)
            .map_err(|_| "invalid vless fallback settings")?;
        raw.try_into()
    }

    pub(crate) fn compile(
        name: String,
        alpn: String,
        path: String,
        kind: &str,
        dest: String,
        xver: u64,
    ) -> Result<Self, String> {
        if !path.is_empty() && !path.starts_with('/') {
            return Err("vless fallback path must be empty or start with /".into());
        }
        if xver > 2 {
            return Err(format!(
                "vless fallback xver must be 0, 1, or 2; got {xver}"
            ));
        }
        let dest = match kind {
            "" if dest == "serve-ws-none" => {
                return Err(
                    "vless fallback serve-ws-none has no supported dialer".into()
                );
            }
            "unix" => unix_target(dest, false)?,
            "" if dest.starts_with(['/', '@']) => unix_target(dest, true)?,
            "" | "tcp" => {
                let location = tcp_target(&dest, kind.is_empty())
                    .ok_or("invalid vless fallback TCP destination")?;
                VlessFallbackTarget::Tcp(location)
            }
            _ => return Err("vless fallback type must be tcp or unix".into()),
        };
        // Xray lowercases the observed SNI and ALPN only, preserving rule keys.
        Ok(Self {
            name,
            alpn,
            path,
            dest,
            xver: xver as u8,
        })
    }
}

fn tcp_target(dest: &str, auto: bool) -> Option<NetLocation> {
    if dest.is_empty()
        || dest.contains(['/', '@', '\0'])
        || dest.contains(char::is_whitespace)
    {
        return None;
    }
    let addr = if auto && let Ok(port) = dest.parse::<u16>() {
        NetLocation::from_ip_addr(std::net::Ipv4Addr::LOCALHOST.into(), port)
    } else if let Ok(addr) = dest.parse::<std::net::SocketAddr>() {
        NetLocation::from_ip_addr(addr.ip(), addr.port())
    } else {
        let (host, port) = dest.split_once(':')?;
        if host.is_empty() || port.contains(':') {
            return None;
        }
        NetLocation::from_str(dest, None).ok()?
    };
    (addr.port() != 0).then_some(addr)
}

#[cfg(not(unix))]
fn unix_target(_: String, _: bool) -> Result<VlessFallbackTarget, String> {
    Err("vless fallback Unix destination is unavailable on this platform".into())
}

#[cfg(unix)]
fn unix_target(dest: String, auto: bool) -> Result<VlessFallbackTarget, String> {
    if dest.starts_with('@') {
        return abstract_target(dest, auto);
    }
    if !std::path::Path::new(&dest).is_absolute() || dest.contains('\0') {
        return Err("vless fallback requires an absolute Unix socket path".into());
    }
    let address = std::os::unix::net::SocketAddr::from_pathname(&dest)
        .map_err(|_| "invalid vless fallback Unix socket path")?;
    Ok(VlessFallbackTarget::Unix {
        wire: dest,
        address: address.into(),
    })
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn abstract_target(_: String, _: bool) -> Result<VlessFallbackTarget, String> {
    Err("abstract vless fallback requires Linux or Android".into())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn abstract_target(
    mut dest: String,
    auto: bool,
) -> Result<VlessFallbackTarget, String> {
    #[cfg(target_os = "android")]
    use std::os::android::net::SocketAddrExt as _;
    #[cfg(target_os = "linux")]
    use std::os::linux::net::SocketAddrExt as _;
    if auto && dest.starts_with("@@") {
        dest.remove(0);
        // Linux sockaddr_un.sun_path has 108 bytes including the leading
        // NUL. Reject oversized names instead of truncating into another socket.
        if dest.len() < 108 {
            dest.push_str(&"\0".repeat(108 - dest.len()));
        }
    }
    if dest[1..].trim_end_matches('\0').is_empty() {
        return Err("empty abstract vless fallback name".into());
    }
    let address =
        std::os::unix::net::SocketAddr::from_abstract_name(&dest.as_bytes()[1..])
            .map_err(|_| "invalid abstract vless fallback name")?;
    Ok(VlessFallbackTarget::Unix {
        wire: dest,
        address: address.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn vless_fallback_invalid_fields_are_redacted() {
        for data in [
            json!({"dest":"SECRET"}),
            json!({"dest":8080,"type":"SECRET"}),
            json!({"dest":8080,"path":"SECRET"}),
            json!({"dest":8080,"xver":"SECRET"}),
            json!({"dest":"relative/SECRET","type":"unix"}),
            json!({"dest":"/tmp/\0SECRET"}),
            json!({"dest":"serve-ws-none"}),
            json!({"dest":0}),
            json!({"dest":65536}),
        ] {
            assert!(
                !VlessFallback::from_json(data)
                    .unwrap_err()
                    .contains("SECRET")
            );
        }
        let ipv6 = VlessFallback::from_json(json!({"dest":"[::1]:8080"})).unwrap();
        assert_eq!(ipv6.dest.to_string(), "[::1]:8080");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn vless_fallback_abstract_padding_survives_wire_roundtrip() {
        let rule =
            VlessFallback::from_json(json!({"dest":"@@example","xver":2})).unwrap();
        let dest = rule.dest.to_string();
        assert_eq!(dest.len(), 108);
        let again = VlessFallback::compile(
            String::new(),
            String::new(),
            String::new(),
            "unix",
            dest.clone(),
            2,
        )
        .unwrap();
        assert_eq!(again.dest.to_string(), dest);
        assert!(
            VlessFallback::from_json(
                json!({"dest":format!("@@{}","a".repeat(108))})
            )
            .is_err()
        );
    }
}
