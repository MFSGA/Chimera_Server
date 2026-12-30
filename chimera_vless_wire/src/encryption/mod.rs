//! Xray VLESS Encryption responder. The caller owns the transport, the
//! handshake deadline and all VLESS authentication and routing decisions.
mod config;
mod kdf;
mod mask;
mod record;
mod tickets;

use ml_kem::{
    Decapsulate, Encapsulate,
    ml_kem_768::{Ciphertext, EncapsulationKey},
};
use std::{
    io,
    sync::Mutex,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroizing;

pub use config::Config;
use config::{Mode, Secret};
pub use mask::HeaderMask;
pub use record::Session;
use record::{Cipher, Key, Suite, TAG};
use tickets::{Resume, Tickets};

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
const CLIENT_PUBLIC: usize = 1184 + 32;

/// One responder per live inbound. No process-global ticket namespace or
/// background task survives disposal of the listener.
pub struct Server {
    config: Config,
    tickets: Mutex<Tickets>,
}

/// Hand the optional record-header mask to the underlying transport.
/// Vision Direct bypasses the protected records but preserves this mask.
pub struct Accepted {
    /// Authenticated bidirectional record codec.
    pub session: Session,
    /// Independent receive and transmit masks for random mode.
    pub masks: Option<Box<(HeaderMask, HeaderMask)>>,
    /// True only after a valid single-use key was associated with a live ticket.
    pub resumed: bool,
}

impl Server {
    /// Start with no resumable sessions.
    pub fn new(config: Config) -> Self {
        Self {
            config,
            tickets: Mutex::new(Tickets::default()),
        }
    }

    /// Authenticate the outer exchange before handing the transport to
    /// VLESS. An error always terminates this connection, including on a
    /// client configured for plaintext or a different key chain.
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
        &self,
        io: &mut S,
    ) -> io::Result<Accepted> {
        let options = &self.config.0;
        let mut iv = [0; 16];
        io.read_exact(&mut iv).await?;
        let mut relays = vec![0; options.relay_len];
        io.read_exact(&mut relays).await?;
        let nfs = self.open_relays(&iv, &mut relays)?;
        let mut encrypted_len = [0; 18];
        io.read_exact(&mut encrypted_len).await?;
        let (mut handshake, suite, length) =
            first_length(&iv, &nfs[..], encrypted_len)?;
        if length == 32 {
            if options.from == 0 && options.to == 0 {
                return Err(invalid("VLESS Encryption resumption is disabled"));
            }
            let mut ticket_wire = [0; 32];
            io.read_exact(&mut ticket_wire).await?;
            let mut ticket = ticket_wire;
            handshake.open(&mut ticket, &[])?;
            let ticket =
                <&[u8; 16]>::try_from(&ticket[..16]).expect("fixed ticket width");
            let resume = self
                .tickets
                .lock()
                .map_err(|_| io::Error::other("ticket store unavailable"))?
                .take(ticket, *blake3::hash(&nfs[..]).as_bytes(), Instant::now());
            let pfs = match resume {
                Resume::Replay => {
                    return Err(invalid("replayed VLESS Encryption ticket request"));
                }
                Resume::Expired => {
                    // Xray's client invalidates an expired ticket on a non-record header.
                    let mut reply = vec![0; rand::random_range(1279..2279)];
                    rand::fill(&mut reply[..]);
                    if record::record_len(
                        reply[..5].try_into().expect("minimum reply size"),
                    )
                    .is_ok()
                    {
                        reply[0] = 0;
                    }
                    io.write_all(&reply).await?;
                    io.flush().await?;
                    return Err(invalid("expired VLESS Encryption ticket"));
                }
                Resume::Accepted(pfs) => pfs,
            };
            let key = combine(&pfs, &nfs);
            let prefix: [u8; 16] = rand::random();
            let inbound = Cipher::new(suite, &ticket_wire, &key[..])?;
            let outbound = Cipher::new(suite, &prefix, &key[..])?;
            let masks = self.masks(&key, &iv, &prefix, 16);
            return Ok(Accepted {
                session: Session::new(key, inbound, outbound, Some(prefix)),
                masks,
                resumed: true,
            });
        }

        if length < CLIENT_PUBLIC + TAG {
            return Err(invalid("truncated VLESS Encryption key exchange"));
        }
        let mut client = vec![0; length];
        io.read_exact(&mut client).await?;
        handshake.open(&mut client, &[])?;
        let (pfs, server) = exchange(&client[..CLIENT_PUBLIC])?;
        let key = combine(&pfs, &nfs);
        let inbound = Cipher::new(suite, &client[..CLIENT_PUBLIC], &key[..])?;
        let mut outbound = Cipher::new(suite, &server, &key[..])?;
        let mut ticket: [u8; 16] = rand::random();
        ticket[..2].copy_from_slice(&options.lifetime().to_be_bytes());
        let plan = options.sample_padding();
        let padding_len = plan.iter().step_by(2).sum::<usize>();
        let mut hello = server;
        handshake.seal(&mut hello, 0, &[], true)?;
        let ticket_start = hello.len();
        hello.extend_from_slice(&ticket);
        outbound.seal(&mut hello, ticket_start, &[], false)?;
        let base = hello.len();
        hello.extend_from_slice(&((padding_len - 18) as u16).to_be_bytes());
        outbound.seal(&mut hello, base, &[], false)?;
        let pad_start = hello.len();
        hello.resize(base + padding_len - TAG, 0);
        outbound.seal(&mut hello, pad_start, &[], false)?;

        // The client can resume immediately after reading its ticket, even
        // before the remaining hello fragments or its own padding arrive.
        // Publish first, with the replay state and the same bounded lifetime.
        if ticket[..2] != [0, 0] {
            self.tickets
                .lock()
                .map_err(|_| io::Error::other("ticket store unavailable"))?
                .insert(ticket, pfs, Instant::now());
        }
        let mut offset = 0;
        for (i, part) in plan.chunks(2).enumerate() {
            let end = offset + part[0] + if i == 0 { base } else { 0 };
            if end > offset {
                io.write_all(&hello[offset..end]).await?;
                io.flush().await?;
            }
            offset = end;
            if let Some(&gap) = part.get(1)
                && gap != 0
            {
                tokio::time::sleep(Duration::from_millis(gap as u64)).await;
            }
        }
        io.read_exact(&mut encrypted_len).await?;
        handshake.open(&mut encrypted_len, &[])?;
        let len = u16::from_be_bytes([encrypted_len[0], encrypted_len[1]]) as usize;
        if len < TAG {
            return Err(invalid("truncated VLESS Encryption padding"));
        }
        let mut padding = vec![0; len];
        io.read_exact(&mut padding).await?;
        handshake.open(&mut padding, &[])?;
        let masks = self.masks(&key, &iv, &ticket, 0);
        Ok(Accepted {
            session: Session::new(key, inbound, outbound, None),
            masks,
            resumed: false,
        })
    }

    fn masks(
        &self,
        key: &Key,
        input: &[u8; 16],
        output: &[u8; 16],
        skip: usize,
    ) -> Option<Box<(HeaderMask, HeaderMask)>> {
        (self.config.0.mode == Mode::Random).then(|| {
            Box::new((
                HeaderMask::new(&key[..], input, 0, true),
                HeaderMask::new(&key[..], output, skip, false),
            ))
        })
    }

    fn open_relays(
        &self,
        iv: &[u8; 16],
        mut data: &mut [u8],
    ) -> io::Result<Zeroizing<[u8; 32]>> {
        let options = &self.config.0;
        let mut shared = Zeroizing::new([0; 32]);
        for (index, relay) in options.keys.iter().enumerate() {
            let n = match relay.secret {
                Secret::X25519(_) => 32,
                Secret::MlKem(_) => 1088,
            };
            let (peer, rest) = data.split_at_mut(n);
            if options.mode != Mode::Native {
                mask::apply(&mut mask::ctr(&relay.public, iv), peer)?;
            }
            match &relay.secret {
                Secret::X25519(secret) => {
                    if peer[31] & 0x80 != 0 {
                        return Err(invalid(
                            "invalid VLESS Encryption relay public key",
                        ));
                    }
                    let public = PublicKey::from(
                        <[u8; 32]>::try_from(&peer[..]).expect("fixed X25519 width"),
                    );
                    let secret = secret.diffie_hellman(&public);
                    if !secret.was_contributory() {
                        return Err(invalid("invalid VLESS Encryption shared key"));
                    }
                    shared.copy_from_slice(secret.as_bytes());
                }
                Secret::MlKem(secret) => {
                    let ct = <&Ciphertext>::try_from(&peer[..])
                        .map_err(|_| invalid("invalid ML-KEM relay length"))?;
                    shared.copy_from_slice(&secret.decapsulate(ct));
                }
            }
            if let Some(next) = options.keys.get(index + 1) {
                let mut ctr = mask::ctr(&shared[..], iv);
                // The next digest and the first 32 bytes of the next
                // relay share one continuous CTR stream.
                mask::apply(&mut ctr, &mut rest[..64])?;
                if !bool::from(rest[..32].ct_eq(&next.digest)) {
                    return Err(invalid("VLESS Encryption relay mismatch"));
                }
                data = &mut rest[32..];
            } else {
                return Ok(shared);
            }
        }
        Err(invalid("missing VLESS Encryption relay"))
    }
}

fn first_length(
    iv: &[u8; 16],
    material: &[u8],
    wire: [u8; 18],
) -> io::Result<(Cipher, Suite, usize)> {
    for suite in [Suite::Aes, Suite::ChaCha] {
        let mut cipher = Cipher::new(suite, iv, material)?;
        let mut len = wire;
        if cipher.open(&mut len, &[]).is_ok() {
            return Ok((
                cipher,
                suite,
                u16::from_be_bytes([len[0], len[1]]) as usize,
            ));
        }
    }
    Err(invalid("VLESS Encryption handshake authentication failed"))
}

fn combine(pfs: &[u8; 64], nfs: &[u8; 32]) -> Key {
    let mut key = Zeroizing::new([0; 96]);
    key[..64].copy_from_slice(pfs);
    key[64..].copy_from_slice(nfs);
    key
}

fn exchange(peer: &[u8]) -> io::Result<(Zeroizing<[u8; 64]>, Vec<u8>)> {
    let key = EncapsulationKey::new(
        peer[..1184]
            .try_into()
            .map_err(|_| invalid("invalid ML-KEM key length"))?,
    )
    .map_err(|_| invalid("invalid ML-KEM public key"))?;
    let (ciphertext, secret) = key.encapsulate();
    let public = PublicKey::from(
        <[u8; 32]>::try_from(&peer[1184..]).expect("fixed X25519 width"),
    );
    let ephemeral = EphemeralSecret::random_from_rng(&mut rand::rng());
    let mut server = ciphertext.to_vec();
    server.extend_from_slice(PublicKey::from(&ephemeral).as_bytes());
    let dh = ephemeral.diffie_hellman(&public);
    if !dh.was_contributory() {
        return Err(invalid("invalid VLESS Encryption ephemeral key"));
    }
    let mut pfs = Zeroizing::new([0; 64]);
    pfs[..32].copy_from_slice(&secret);
    pfs[32..].copy_from_slice(dh.as_bytes());
    Ok((pfs, server))
}
