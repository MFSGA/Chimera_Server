use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};

use tokio::{io::AsyncReadExt, net::TcpListener as TokioTcpListener};
use tokio_rustls::TlsAcceptor;

/// Local echo and REALITY destination listeners need no workspace certificate.
pub fn tls_server_config() -> ServerConfig {
    server_config(rustls::crypto::aws_lc_rs::default_provider())
}

fn reality_destination_config() -> ServerConfig {
    // Use a local destination that accepts the initial X25519 share across
    // browser profiles. A HelloRetryRequest exercises fallback instead.
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    server_config(provider)
}

fn server_config(provider: rustls::crypto::CryptoProvider) -> ServerConfig {
    // Use the same RSA profile as the pinned outer test certificates.
    let signing_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256)
        .expect("generate test listener key");
    let cert = rcgen::CertificateParams::new(["localhost".to_string()])
        .expect("build test listener certificate params")
        .self_signed(&signing_key)
        .expect("generate test listener certificate");
    let key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());
    ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("default TLS versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key.into())
        .expect("build test TLS server config")
}

/// Serve the same TLS destination to both reference and local REALITY servers.
pub async fn start_reality_destination() -> (SocketAddr, Arc<AtomicUsize>) {
    let acceptor = TlsAcceptor::from(Arc::new(reality_destination_config()));
    let listener = TokioTcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind REALITY TLS 1.3 destination");
    let addr = listener.local_addr().expect("REALITY destination address");
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_task = accepts.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            accepts_task.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut byte = [0u8; 1];
                let _ = tls.read(&mut byte).await;
            });
        }
    });
    (addr, accepts)
}
