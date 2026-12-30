use std::{fmt, sync::Arc};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ml_kem::{KeyExport, Seed, ml_kem_768::DecapsulationKey};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const MAX_RELAY_KEYS: usize = 16;
const MAX_PADDING_PARTS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    Native,
    XorPublic,
    Random,
}

pub(super) enum Secret {
    X25519(StaticSecret),
    MlKem(Box<DecapsulationKey>),
}

pub(super) struct Relay {
    pub(super) secret: Secret,
    pub(super) public: Vec<u8>,
    pub(super) digest: [u8; 32],
}

pub(super) struct Options {
    pub(super) keys: Vec<Relay>,
    pub(super) relay_len: usize,
    pub(super) mode: Mode,
    pub(super) from: u16,
    pub(super) to: u16,
    pub(super) padding: Vec<[u32; 3]>,
}

/// Immutable, validated per-inbound server options. Secret keys never
/// appear in Debug or parse errors. Ticket state belongs to the live server.
#[derive(Clone)]
pub struct Config(pub(super) Arc<Options>);

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessEncryption")
            .field("mode", &self.0.mode)
            .field("relay_count", &self.0.keys.len())
            .finish_non_exhaustive()
    }
}

impl Config {
    /// Parse an Xray file-format decryption string (excluding "none").
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        let mut parts = text.splitn(4, '.');
        if parts.next() != Some("mlkem768x25519plus") {
            return Err("decryption method is unsupported");
        }
        let mode = match parts.next() {
            Some("native") => 0,
            Some("xorpub") => 1,
            Some("random") => 2,
            _ => return Err("decryption mode is invalid"),
        };
        let time = parts.next().ok_or("decryption ticket time is required")?;
        let mut seconds = time.strip_suffix('s').unwrap_or(time).splitn(2, '-');
        let from = seconds
            .next()
            .unwrap_or_default()
            .parse()
            .map_err(|_| "decryption ticket time is invalid")?;
        let to = seconds
            .next()
            .unwrap_or("0")
            .parse()
            .map_err(|_| "decryption ticket time is invalid")?;
        let remaining = parts.next().ok_or("decryption key is required")?;
        let mut start = 0usize;
        for part in remaining.split('.') {
            if part.len() >= 20 {
                let padding = &remaining[..start.saturating_sub(1)];
                return Self::from_wire(
                    &remaining[start..],
                    mode,
                    from,
                    to,
                    padding,
                );
            }
            if part.is_empty() {
                return Err("decryption padding is invalid");
            }
            start += part.len() + 1;
        }
        Err("decryption key is required")
    }

    /// Compile the already separated Xray inbound protobuf fields.
    pub fn from_wire(
        keys: &str,
        mode: u32,
        from: i64,
        to: i64,
        padding: &str,
    ) -> Result<Self, &'static str> {
        let mode = match mode {
            0 => Mode::Native,
            1 => Mode::XorPublic,
            2 => Mode::Random,
            _ => return Err("decryption xorMode is invalid"),
        };
        let from = u16::try_from(from)
            .map_err(|_| "decryption secondsFrom is out of range")?;
        let to =
            u16::try_from(to).map_err(|_| "decryption secondsTo is out of range")?;
        let padding = padding_plan(padding)?;
        let mut relays = Vec::new();
        let mut relay_len = 0;
        for encoded in keys.split('.') {
            if relays.len() == MAX_RELAY_KEYS {
                return Err("decryption has too many key segments");
            }
            if !matches!(encoded.len(), 43 | 86) {
                return Err("decryption key segment has invalid length");
            }
            let mut decoded = Zeroizing::new([0u8; 64]);
            let size = URL_SAFE_NO_PAD
                .decode_slice(encoded, &mut decoded[..])
                .map_err(|_| "decryption key segment is invalid")?;
            let (secret, public, wire_len) = match size {
                32 => {
                    let secret = StaticSecret::from(
                        <[u8; 32]>::try_from(&decoded[..32])
                            .expect("fixed key width"),
                    );
                    let bytes = PublicKey::from(&secret).as_bytes().to_vec();
                    (Secret::X25519(secret), bytes, 32)
                }
                64 => {
                    let secret =
                        Box::new(DecapsulationKey::from_seed(Seed::from(*decoded)));
                    let bytes = secret.encapsulation_key().to_bytes().to_vec();
                    (Secret::MlKem(secret), bytes, 1088)
                }
                _ => return Err("decryption key segment has invalid length"),
            };
            if !relays.is_empty() {
                relay_len += 32;
            }
            relay_len += wire_len;
            relays.push(Relay {
                secret,
                digest: *blake3::hash(&public).as_bytes(),
                public,
            });
        }
        Ok(Self(Arc::new(Options {
            keys: relays,
            relay_len,
            mode,
            from,
            to,
            padding,
        })))
    }
}

fn padding_plan(text: &str) -> Result<Vec<[u32; 3]>, &'static str> {
    if text.is_empty() {
        return Ok(vec![[100, 111, 1111], [75, 0, 111], [50, 0, 3333]]);
    }
    let mut plan = Vec::new();
    let mut total = 0u64;
    for (i, entry) in text.split('.').enumerate() {
        if i >= MAX_PADDING_PARTS {
            return Err("decryption has too many padding entries");
        }
        let mut parts = entry.split('-');
        let mut part = [0u32; 3];
        for val in &mut part {
            *val = parts
                .next()
                .and_then(|n| n.parse().ok())
                .ok_or("decryption padding entry is invalid")?;
        }
        if parts.next().is_some() {
            return Err("decryption padding entry is invalid");
        }
        if i == 0 && (part[0] < 100 || part[1].min(part[2]) < 35) {
            return Err("decryption first padding length is too small");
        }
        if i % 2 == 0 {
            total += u64::from(part[1].max(part[2]));
        }
        if total > 18 + 65535 {
            return Err("decryption padding exceeds the wire limit");
        }
        plan.push(part);
    }
    Ok(plan)
}

// Xray random intervals use an exclusive upper bound and accept reversed bounds.
fn between(left: u32, right: u32) -> u32 {
    if left == right {
        left
    } else {
        rand::random_range(left.min(right)..left.max(right))
    }
}

impl Options {
    pub(super) fn lifetime(&self) -> u16 {
        let from = u32::from(self.from);
        if self.to == 0 {
            (from * between(50, 100) / 100) as u16
        } else {
            between(from, u32::from(self.to)) as u16
        }
    }
    pub(super) fn sample_padding(&self) -> Vec<usize> {
        self.padding
            .iter()
            .map(|&[pct, a, b]| {
                if pct >= between(0, 100) {
                    between(a, b) as usize
                } else {
                    0
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validate_both_configuration_forms_without_exposing_keys() {
        let key = URL_SAFE_NO_PAD.encode([9; 32]);
        let text = format!("mlkem768x25519plus.random.30-60s.100-35-45.{key}");
        let options = Config::parse(&text).unwrap();
        assert!(!format!("{options:?}").contains(&key));
        assert_eq!(options.0.relay_len, 32);
        assert_eq!(options.0.mode, Mode::Random);
        assert!((30..60).contains(&options.0.lifetime()));
        assert!((35..45).contains(&options.0.sample_padding()[0]));
        for invalid in ["", "100-1-2", "1-70-71", "100-35-70000", "100-35-35.abc"] {
            let bad = format!("mlkem768x25519plus.native.1s.{invalid}.{key}");
            assert!(!Config::parse(&bad).unwrap_err().contains(&key));
        }
        assert!(Config::from_wire(&key, 3, 0, 0, "").is_err());
        assert!(Config::from_wire(&key, 0, -1, 0, "").is_err());
        assert!(Config::from_wire(&key, 0, 0, 65536, "").is_err());
    }
}
