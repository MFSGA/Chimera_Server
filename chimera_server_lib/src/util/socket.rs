//! Server configuration adapter for shared socket primitives.

pub use chimera_socket::*;

#[cfg(target_os = "linux")]
pub fn configure_custom_sockopt(
    fd: std::os::fd::RawFd,
    network: &str,
    options: &[crate::config::server_config::CustomSocketOption],
) -> std::io::Result<()> {
    for option in options {
        if !option.system.is_empty() && option.system != "linux" {
            continue;
        }
        if !network.starts_with(&option.network) {
            continue;
        }
        if option.opt.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "customSockopt.opt must not be empty",
            ));
        }
        let level = if option.level.is_empty() {
            libc::IPPROTO_TCP
        } else {
            option.level.parse::<libc::c_int>().map_err(|error| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid customSockopt.level: {error}"),
                )
            })?
        };
        let opt = option.opt.parse::<libc::c_int>().map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid customSockopt.opt: {error}"),
            )
        })?;
        match option.value_type.as_str() {
            "int" => {
                let value =
                    option.value.parse::<libc::c_int>().map_err(|error| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("invalid customSockopt integer value: {error}"),
                        )
                    })?;
                set_socket_option_int(fd, level, opt, value)?;
            }
            "str" => {
                let value =
                    std::ffi::CString::new(option.value.as_str()).map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "customSockopt string value must not contain NUL bytes",
                        )
                    })?;
                // SAFETY: `fd` is borrowed for this call and `value` remains
                // alive for the full setsockopt invocation.
                let result = unsafe {
                    libc::setsockopt(
                        fd,
                        level,
                        opt,
                        value.as_ptr().cast(),
                        value.as_bytes_with_nul().len() as libc::socklen_t,
                    )
                };
                if result == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            other => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unknown customSockopt type: {other}"),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::os::fd::AsRawFd;

    use crate::config::server_config::CustomSocketOption;

    use super::{configure_custom_sockopt, new_socket2_udp_socket};

    #[test]
    fn custom_integer_option_uses_shared_socket_primitive() {
        let socket = new_socket2_udp_socket(false, None, None, false)
            .expect("create UDP socket");
        let option = CustomSocketOption {
            network: "udp".into(),
            level: libc::SOL_SOCKET.to_string(),
            opt: libc::SO_BROADCAST.to_string(),
            value: "1".into(),
            value_type: "int".into(),
            ..Default::default()
        };

        assert!(!socket.broadcast().expect("read initial broadcast option"));
        configure_custom_sockopt(socket.as_raw_fd(), "udp", &[option])
            .expect("apply custom integer socket option");
        assert!(socket.broadcast().expect("read applied broadcast option"));

        let invalid = CustomSocketOption {
            network: "udp".into(),
            ..Default::default()
        };
        let error = configure_custom_sockopt(socket.as_raw_fd(), "udp", &[invalid])
            .expect_err("empty custom socket option must be rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }
}
