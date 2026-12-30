use std::io;

/// Only a host without usable IPv6 may omit the optional loopback subcase.
/// A busy port or exhausted process limit is a test failure.
pub(super) fn loopback<T>(result: io::Result<T>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::AddrNotAvailable
                    | io::ErrorKind::PermissionDenied
                    | io::ErrorKind::Unsupported
            ) && std::env::var_os("REQUIRE_VLESS_IPV6").is_none() =>
        {
            eprintln!("skipping IPv6 loopback subcase: {error}");
            None
        }
        Err(error) => panic!("bind IPv6 loopback listener: {error}"),
    }
}
