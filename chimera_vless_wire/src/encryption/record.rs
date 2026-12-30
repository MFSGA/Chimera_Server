use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use std::io::{self, Cursor, Read, Write};
use zeroize::Zeroizing;

use super::{invalid, kdf};

pub(super) const TAG: usize = 16;
const HEADER: usize = 5;
const WRITE_CHUNK: usize = 8192;
pub(super) const MAX_NONCE: [u8; 12] = [0xff; 12];
pub(super) type Key = Zeroizing<[u8; 96]>;

#[derive(Clone, Copy)]
pub(super) enum Suite {
    Aes,
    ChaCha,
}

pub(super) struct Cipher {
    suite: Suite,
    key: LessSafeKey,
    nonce: [u8; 12],
}
impl Cipher {
    pub(super) fn new(
        suite: Suite,
        context: &[u8],
        material: &[u8],
    ) -> io::Result<Self> {
        let derived = Zeroizing::new(kdf::derive(context, material));
        let algorithm = match suite {
            Suite::Aes => &aead::AES_256_GCM,
            Suite::ChaCha => &aead::CHACHA20_POLY1305,
        };
        let key = UnboundKey::new(algorithm, &derived[..])
            .map_err(|_| invalid("VLESS Encryption key initialization failed"))?;
        Ok(Self {
            suite,
            key: LessSafeKey::new(key),
            nonce: [0; 12],
        })
    }

    fn next(&mut self) -> Nonce {
        for byte in self.nonce.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
        Nonce::assume_unique_for_key(self.nonce)
    }

    pub(super) fn open(&mut self, data: &mut [u8], aad: &[u8]) -> io::Result<()> {
        let nonce = self.next();
        self.key
            .open_in_place(nonce, Aad::from(aad), data)
            .map(|_| ())
            .map_err(|_| invalid("VLESS Encryption authentication failed"))
    }

    pub(super) fn seal(
        &mut self,
        out: &mut Vec<u8>,
        start: usize,
        aad: &[u8],
        special: bool,
    ) -> io::Result<()> {
        let nonce = if special {
            Nonce::assume_unique_for_key(MAX_NONCE)
        } else {
            self.next()
        };
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(aad), &mut out[start..])
            .map_err(|_| invalid("VLESS Encryption sealing failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    fn rekey(&self, wire: &[u8], material: &[u8]) -> io::Result<Self> {
        Self::new(self.suite, wire, material)
    }
}

pub(super) fn record_len(header: &[u8; HEADER]) -> io::Result<usize> {
    let length = u16::from_be_bytes([header[3], header[4]]) as usize;
    if header[..3] != [23, 3, 3] || !(17..=16640).contains(&length) {
        return Err(invalid("invalid VLESS Encryption record header"));
    }
    Ok(length)
}

/// A single protected record is read at a time. No read-ahead may consume
/// subsequent bytes when Vision changes direction to Direct.
pub struct Session {
    key: Key,
    inbound: Cipher,
    outbound: Cipher,
    header: [u8; HEADER],
    header_len: usize,
    body_read: usize,
    plain: Cursor<Vec<u8>>,
    failed: bool,
    output: Vec<u8>,
    written: usize,
    prefix: Option<[u8; 16]>,
}

impl Session {
    pub(super) fn new(
        key: Key,
        inbound: Cipher,
        outbound: Cipher,
        prefix: Option<[u8; 16]>,
    ) -> Self {
        Self {
            key,
            inbound,
            outbound,
            header: [0; HEADER],
            header_len: 0,
            body_read: 0,
            plain: Cursor::default(),
            failed: false,
            output: Vec::new(),
            written: 0,
            prefix,
        }
    }

    /// Read some ciphertext and authenticate each complete record. Input
    /// state survives WouldBlock. Authentication failures are terminal.
    pub fn read_wire(&mut self, source: &mut dyn Read) -> io::Result<usize> {
        if self.failed {
            return Err(invalid("VLESS Encryption session has failed"));
        }
        if self.available() != 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let res = self.read_part(source);
        if let Err(ref error) = res
            && !matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            )
        {
            self.failed = true;
            self.plain.get_mut().clear();
            self.plain.set_position(0);
        }
        res
    }

    fn read_part(&mut self, source: &mut dyn Read) -> io::Result<usize> {
        if self.header_len < HEADER {
            let n = source.read(&mut self.header[self.header_len..])?;
            if n == 0 && self.header_len != 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.header_len += n;
            if self.header_len == HEADER {
                let length = record_len(&self.header)?;
                self.plain.get_mut().resize(length, 0);
                self.plain.set_position(length as u64);
            }
            return Ok(n);
        }
        let data = self.plain.get_mut();
        let n = source.read(&mut data[self.body_read..])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.body_read += n;
        if self.body_read == data.len() {
            let next = if self.inbound.nonce == MAX_NONCE {
                let mut wire = self.header.to_vec();
                wire.extend_from_slice(data);
                Some(self.inbound.rekey(&wire, &self.key[..])?)
            } else {
                None
            };
            self.inbound.open(data, &self.header)?;
            if let Some(next) = next {
                self.inbound = next;
            }
            data.truncate(data.len() - TAG);
            self.plain.set_position(0);
            self.header_len = 0;
            self.body_read = 0;
        }
        Ok(n)
    }

    /// Authenticated bytes available without further transport reads.
    pub fn available(&self) -> usize {
        self.plain
            .get_ref()
            .len()
            .saturating_sub(self.plain.position() as usize)
    }
    /// Whether the caller must drain a pending encrypted write.
    pub fn wants_write(&self) -> bool {
        self.written < self.output.len()
    }
    /// Drain pending bytes without re-sealing on short transport writes.
    pub fn write_wire(&mut self, sink: &mut dyn Write) -> io::Result<usize> {
        let n = sink.write(&self.output[self.written..])?;
        self.written += n;
        if !self.wants_write() {
            self.output.clear();
            self.written = 0;
        }
        Ok(n)
    }
}

// Expose only authenticated bytes. A reader cannot rewind the cursor
// into the unverified body of a fragmented record.
impl Read for Session {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.plain.read(buf)
    }
}
impl io::BufRead for Session {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.plain.fill_buf()
    }
    fn consume(&mut self, amt: usize) {
        self.plain.consume(amt);
    }
}

impl Write for Session {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.failed {
            return Err(invalid("VLESS Encryption session has failed"));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let n = WRITE_CHUNK.min(buf.len());
        if self.output.len() + HEADER + n + TAG > 65535 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let [hi, lo] = ((n + TAG) as u16).to_be_bytes();
        let header = [23, 3, 3, hi, lo];
        if let Some(prefix) = self.prefix.take() {
            self.output.extend_from_slice(&prefix);
        }
        let start = self.output.len();
        self.output.extend_from_slice(&header);
        self.output.extend_from_slice(&buf[..n]);
        let rekey = self.outbound.nonce == MAX_NONCE;
        self.outbound
            .seal(&mut self.output, start + HEADER, &header, false)?;
        if rekey {
            self.outbound =
                self.outbound.rekey(&self.output[start..], &self.key[..])?;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(suite: Suite, reverse: bool) -> Session {
        let key = Zeroizing::new([42u8; 96]);
        let make =
            |direction| Cipher::new(suite, &[direction; 16], &key[..]).unwrap();
        Session::new(key.clone(), make(reverse as u8), make(!reverse as u8), None)
    }

    fn encode(tx: &mut Session, payload: &[u8]) -> Vec<u8> {
        tx.write_all(payload).unwrap();
        let mut wire = Vec::new();
        while tx.wants_write() {
            let mut small = [0; 3];
            let n = tx.write_wire(&mut &mut small[..]).unwrap();
            wire.extend_from_slice(&small[..n]);
        }
        wire
    }

    #[test]
    fn authenticated_records_survive_partial_io_and_stop_at_direct_boundary() {
        for suite in [Suite::Aes, Suite::ChaCha] {
            let mut tx = peer(suite, false);
            let mut rx = peer(suite, true);
            let mut bytes = encode(&mut tx, &vec![7; WRITE_CHUNK + 41]);
            let encrypted_len = bytes.len();
            bytes.extend_from_slice(b"direct");
            let mut input = &bytes[..];
            let mut recovered = Vec::new();
            while bytes.len() - input.len() < encrypted_len {
                let n = rx.read_wire(&mut input).unwrap();
                assert!(n > 0);
                if rx.available() > 0 {
                    assert!(
                        matches!(rx.read_wire(&mut input),Err(e) if e.kind()==io::ErrorKind::WouldBlock)
                    );
                    rx.read_to_end(&mut recovered).unwrap();
                }
            }
            assert_eq!(input, b"direct");
            assert_eq!(recovered, vec![7; WRITE_CHUNK + 41]);
        }
    }

    #[test]
    fn partial_record_is_never_exposed_before_authentication() {
        struct Pending;
        impl Read for Pending {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::WouldBlock.into())
            }
        }
        for suite in [Suite::Aes, Suite::ChaCha] {
            let wire = encode(&mut peer(suite, false), b"fragmented");
            let mut rx = peer(suite, true);
            for (i, byte) in wire.iter().enumerate() {
                assert_eq!(rx.available(), 0);
                assert!(
                    matches!(rx.read_wire(&mut Pending),Err(e) if e.kind()==io::ErrorKind::WouldBlock)
                );
                assert_eq!(
                    rx.read_wire(&mut std::slice::from_ref(byte)).unwrap(),
                    1
                );
                if i + 1 < wire.len() {
                    assert_eq!(rx.read(&mut [0; 64]).unwrap(), 0);
                }
            }
            let mut payload = Vec::new();
            rx.read_to_end(&mut payload).unwrap();
            assert_eq!(payload, b"fragmented");
        }
    }

    #[test]
    fn truncated_or_changed_records_fail_permanently() {
        for suite in [Suite::Aes, Suite::ChaCha] {
            let good = encode(&mut peer(suite, false), b"no premature output");
            for i in 1..good.len() {
                for change in [true, false] {
                    let mut input = good.clone();
                    if change {
                        input[i] ^= 1;
                    } else {
                        input.truncate(i);
                    }
                    let mut input = &input[..];
                    let mut rx = peer(suite, true);
                    loop {
                        match rx.read_wire(&mut input) {
                            Ok(n) => {
                                assert!(n > 0);
                                assert_eq!(rx.available(), 0);
                            }
                            Err(error) => {
                                assert!(matches!(
                                    error.kind(),
                                    io::ErrorKind::UnexpectedEof
                                        | io::ErrorKind::InvalidData
                                ));
                                break;
                            }
                        }
                    }
                    assert_eq!(rx.available(), 0);
                    assert!(rx.read_wire(&mut &good[..]).is_err());
                    assert!(rx.write_all(b"refuse").is_err());
                }
            }
        }
    }
}
