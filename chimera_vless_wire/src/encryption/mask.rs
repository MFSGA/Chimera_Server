use aes::{
    Aes256,
    cipher::{KeyIvInit, StreamCipher},
};
use std::io;
use zeroize::Zeroizing;

use super::{invalid, record::record_len};

pub(super) type Mask = ctr::Ctr128BE<Aes256>;
pub(super) fn ctr(key: &[u8], iv: &[u8; 16]) -> Mask {
    let k = Zeroizing::new(blake3::derive_key("VLESS", key));
    Mask::new((&*k).into(), iv.into())
}

pub(super) fn apply(mask: &mut Mask, data: &mut [u8]) -> io::Result<()> {
    mask.try_apply_keystream(data)
        .map_err(|_| invalid("VLESS Encryption mask exhausted"))
}

/// Only record headers consume mask bytes. This state also travels with
/// the underlying transport across a Vision Direct transition.
pub struct HeaderMask {
    mask: Mask,
    skip: usize,
    header: [u8; 5],
    have: usize,
    inbound: bool,
}

impl HeaderMask {
    pub(super) fn new(
        key: &[u8],
        iv: &[u8; 16],
        skip: usize,
        inbound: bool,
    ) -> Self {
        Self {
            mask: ctr(key, iv),
            skip,
            header: [0; 5],
            have: 0,
            inbound,
        }
    }

    /// Process exactly the bytes accepted by the transport adapter. A
    /// fragmented header continues the same CTR stream across calls.
    pub fn transform(&mut self, mut data: &mut [u8]) -> io::Result<()> {
        while !data.is_empty() {
            let n = self.skip.min(data.len());
            self.skip -= n;
            data = &mut data[n..];
            if data.is_empty() {
                break;
            }
            let n = (5 - self.have).min(data.len());
            if self.inbound {
                apply(&mut self.mask, &mut data[..n])?;
            }
            self.header[self.have..self.have + n].copy_from_slice(&data[..n]);
            if !self.inbound {
                apply(&mut self.mask, &mut data[..n])?;
            }
            self.have += n;
            data = &mut data[n..];
            if self.have == 5 {
                self.skip = record_len(&self.header)?;
                self.have = 0;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn header_mask_respects_prefix_and_all_split_positions() {
        let mut clear = vec![5; 16];
        for n in [17, 23, 32, 37, 67] {
            clear.extend_from_slice(&[23, 3, 3, 0, n]);
            clear.extend(vec![9; n as usize]);
        }
        let mut encoded = clear.clone();
        HeaderMask::new(&[1; 96], &[2; 16], 16, false)
            .transform(&mut encoded)
            .unwrap();
        assert_eq!(encoded[..16], clear[..16]);
        assert_ne!(encoded[16..21], clear[16..21]);
        assert_eq!(encoded[21..38], clear[21..38]);
        for i in 0..=encoded.len() {
            let mut input = encoded.clone();
            let mut read = HeaderMask::new(&[1; 96], &[2; 16], 16, true);
            read.transform(&mut input[..i]).unwrap();
            read.transform(&mut input[i..]).unwrap();
            assert_eq!(input, clear);
        }
    }
}
