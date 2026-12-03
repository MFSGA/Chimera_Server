//! Shared Shadowsocks cipher and credential parsing.
//!
//! Configuration, management and forwarding use the same parsing rules. This
//! module owns no listeners, user stores, or runtime state.

use std::{io, sync::Arc};

use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Algorithm, CHACHA20_POLY1305};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use md5::{Digest, Md5};

#[derive(Debug, Clone, Copy)]
pub(crate) struct ShadowsocksCipher {
    pub(crate) algorithm: &'static Algorithm,
    pub(crate) salt_len: usize,
    pub(crate) name: &'static str,
    pub(crate) xchacha: bool,
}

impl ShadowsocksCipher {
    pub(crate) fn parse(value: &str) -> io::Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => Ok(Self {
                algorithm: &AES_128_GCM,
                salt_len: 16,
                name: "aes-128-gcm",
                xchacha: false,
            }),
            "aes-256-gcm" | "aead_aes_256_gcm" => Ok(Self {
                algorithm: &AES_256_GCM,
                salt_len: 32,
                name: "aes-256-gcm",
                xchacha: false,
            }),
            "chacha20-poly1305"
            | "aead_chacha20_poly1305"
            | "chacha20-ietf-poly1305" => Ok(Self {
                algorithm: &CHACHA20_POLY1305,
                salt_len: 32,
                name: "chacha20-ietf-poly1305",
                xchacha: false,
            }),
            "xchacha20-poly1305"
            | "aead_xchacha20_poly1305"
            | "xchacha20-ietf-poly1305" => Ok(Self {
                algorithm: &CHACHA20_POLY1305,
                salt_len: 32,
                name: "xchacha20-ietf-poly1305",
                xchacha: true,
            }),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported Shadowsocks cipher method: {other}"),
            )),
        }
    }

    pub(crate) fn key_len(self) -> usize {
        self.algorithm.key_len()
    }

    pub(crate) fn is_xchacha(self) -> bool {
        self.xchacha
    }
}

#[derive(Debug, Clone)]
pub(crate) enum ShadowsocksKeyMaterial {
    Legacy(Arc<[u8]>),
    Aead2022(Arc<[u8]>),
}

impl ShadowsocksKeyMaterial {
    pub(crate) fn is_aead2022(&self) -> bool {
        matches!(self, Self::Aead2022(_))
    }

    pub(crate) fn bytes(&self) -> Arc<[u8]> {
        match self {
            Self::Legacy(key) | Self::Aead2022(key) => key.clone(),
        }
    }
}

pub(crate) fn parse_user_key(
    method: &str,
    password: &str,
) -> io::Result<(ShadowsocksCipher, ShadowsocksKeyMaterial)> {
    if password.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Shadowsocks password is not specified",
        ));
    }
    if let Some(method) = method.strip_prefix("2022-blake3-") {
        let cipher = ShadowsocksCipher::parse(method)?;
        if cipher.is_xchacha() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Shadowsocks 2022 does not support XChaCha20-Poly1305",
            ));
        }
        let key = BASE64.decode(password).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Shadowsocks 2022 base64 key",
            )
        })?;
        if key.len() != cipher.key_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Shadowsocks 2022 key length must be {} bytes, got {}",
                    cipher.key_len(),
                    key.len()
                ),
            ));
        }
        Ok((cipher, ShadowsocksKeyMaterial::Aead2022(key.into())))
    } else {
        let cipher = ShadowsocksCipher::parse(method)?;
        Ok((
            cipher,
            ShadowsocksKeyMaterial::Legacy(
                derive_master_key(password, cipher.key_len()).into(),
            ),
        ))
    }
}

pub(crate) fn validate_user(method: &str, password: &str) -> io::Result<()> {
    parse_user_key(method, password).map(|_| ())
}

pub(crate) fn derive_master_key(password: &str, key_len: usize) -> Vec<u8> {
    let password = password.as_bytes();
    let mut output = Vec::with_capacity(key_len);
    let mut previous = Vec::new();
    while output.len() < key_len {
        let mut digest = Md5::new();
        if !previous.is_empty() {
            digest.update(&previous);
        }
        digest.update(password);
        previous = digest.finalize().to_vec();
        output.extend_from_slice(&previous);
    }
    output.truncate(key_len);
    output
}
