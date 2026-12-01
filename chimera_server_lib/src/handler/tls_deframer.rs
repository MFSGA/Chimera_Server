pub(crate) use chimera_tls_wire::TlsDeframer;

#[cfg(feature = "tls")]
pub(crate) use chimera_tls_wire::TLS_MAX_RECORD_SIZE;
