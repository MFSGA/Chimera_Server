use std::io;

#[cfg(test)]
use bytes::Bytes;
use bytes::{BufMut, BytesMut};
use rand::RngExt;

/// Xray proxy.NewVisionWriter uses the first four testseed entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Padding(pub(super) [u32; 4]);
impl Default for Padding {
    fn default() -> Self {
        Self([900, 500, 900, 256])
    }
}
impl Padding {
    pub(super) fn from_seed(seed: &[u32]) -> Self {
        match seed {
            &[threshold, long, base, short, ..] if long != 0 && short != 0 => {
                Self([threshold, long, base, short])
            }
            _ => Self::default(),
        }
    }

    fn length(self, content_len: usize, is_tls: bool) -> usize {
        let [threshold, long, base, short] = self.0;
        let mut rng = rand::rng();
        let n = if is_tls && content_len < threshold as usize {
            (base as usize)
                .saturating_add(rng.random_range(0..long) as usize)
                .saturating_sub(content_len)
        } else {
            rng.random_range(0..short) as usize
        };
        n.min(MAX_PADDING_SIZE.saturating_sub(content_len))
    }
}

const MAX_PADDING_SIZE: usize = 8171;

#[cfg(test)]
pub fn pad_with_uuid_and_command(
    data: &[u8],
    uuid: &[u8; 16],
    command: u8,
    is_tls: bool,
) -> io::Result<Bytes> {
    let mut output = BytesMut::new();
    append_with_uuid_and_command(&mut output, data, uuid, command, is_tls)?;
    Ok(output.freeze())
}

#[cfg(test)]
pub fn pad_with_command(
    data: &[u8],
    command: u8,
    is_tls: bool,
) -> io::Result<Bytes> {
    let mut output = BytesMut::new();
    append_with_command(&mut output, data, command, is_tls)?;
    Ok(output.freeze())
}

#[cfg(test)]
pub fn append_with_uuid_and_command(
    output: &mut BytesMut,
    data: &[u8],
    uuid: &[u8; 16],
    command: u8,
    is_tls: bool,
) -> io::Result<()> {
    append(
        output,
        data,
        Some(uuid),
        command,
        is_tls,
        Padding::default(),
    )
}

#[cfg(test)]
pub fn append_with_command(
    output: &mut BytesMut,
    data: &[u8],
    command: u8,
    is_tls: bool,
) -> io::Result<()> {
    append(output, data, None, command, is_tls, Padding::default())
}

pub(super) fn append(
    output: &mut BytesMut,
    data: &[u8],
    uuid: Option<&[u8; 16]>,
    command: u8,
    is_tls: bool,
    padding: Padding,
) -> io::Result<()> {
    let content_len = u16::try_from(data.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Vision frame content exceeds {} bytes: {}",
                u16::MAX,
                data.len(),
            ),
        )
    })?;
    let padding_len = padding.length(data.len(), is_tls);
    let padding_len_u16 = u16::try_from(padding_len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Vision frame padding exceeds {} bytes", u16::MAX),
        )
    })?;

    let uuid_len = usize::from(uuid.is_some()) * 16;
    let total_size = uuid_len + 1 + 2 + 2 + data.len() + padding_len;
    output.reserve(total_size);

    if let Some(uuid) = uuid {
        output.put_slice(uuid);
    }
    output.put_u8(command);
    output.put_u16(content_len);
    output.put_u16(padding_len_u16);
    output.put_slice(data);

    if padding_len > 0 {
        let padding_start = output.len();
        output.resize(padding_start + padding_len, 0);
        rand::rng().fill(&mut output[padding_start..]);
    }
    Ok(())
}

#[test]
fn custom_padding_is_bounded_and_respects_both_ranges() {
    let custom = Padding::from_seed(&[500, 1, 600, 1, 9000]);
    assert_eq!(custom.length(499, true), 101);
    assert_eq!(custom.length(500, true), 0);
    assert_eq!(custom.length(30, false), 0);
    assert_eq!(Padding::from_seed(&[3, 4]), Padding::default());
    assert_eq!(
        Padding::from_seed(&[10000, 1, 15000, 1]).length(8000, true),
        171
    );
    let mut buf = BytesMut::new();
    append(&mut buf, &[0u8; 100], None, 1, true, custom).unwrap();
    assert_eq!(u16::from_be_bytes([buf[3], buf[4]]), 500);
    assert_eq!(buf.len(), 605);
}

#[cfg(test)]
mod tests {
    use bytes::Buf;

    use super::*;

    #[test]
    fn append_preserves_existing_prefix() {
        let mut output = BytesMut::from(&b"prefix"[..]);
        append_with_command(&mut output, b"payload", 0, false).unwrap();
        assert_eq!(&output[..6], b"prefix");
    }

    #[test]
    fn accepts_maximum_u16_content_length() {
        let payload = vec![0_u8; u16::MAX as usize];
        let encoded = pad_with_command(&payload, 0, false).unwrap();
        let mut header = &encoded[..5];
        assert_eq!(header.get_u8(), 0);
        assert_eq!(header.get_u16(), u16::MAX);
    }

    #[test]
    fn rejects_content_larger_than_u16() {
        let payload = vec![0_u8; u16::MAX as usize + 1];
        let error = pad_with_command(&payload, 0, false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
