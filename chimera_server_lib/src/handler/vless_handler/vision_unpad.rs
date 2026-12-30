#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnpadCommand {
    Continue = 0,
    End = 1,
    Direct = 2,
}

impl TryFrom<u8> for UnpadCommand {
    type Error = std::io::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(UnpadCommand::Continue),
            1 => Ok(UnpadCommand::End),
            2 => Ok(UnpadCommand::Direct),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Invalid padding command: {value}"),
            )),
        }
    }
}

#[derive(Debug, Default)]
pub struct UnpadResult {
    pub content: Vec<u8>,
    pub command: Option<UnpadCommand>,
}

#[derive(Debug, Clone)]
enum UnpadState {
    Initial {
        expected_uuid: [u8; 16],
        received: Vec<u8>,
    },
    ReadingCommand,
    ReadingContentLength {
        command: UnpadCommand,
        first_byte: Option<u8>,
    },
    ReadingPaddingLength {
        command: UnpadCommand,
        content_len: u16,
        first_byte: Option<u8>,
    },
    ReadingContent {
        command: UnpadCommand,
        partial_content: Vec<u8>,
        remaining_content_len: u16,
        padding_len: u16,
    },
    ReadingPadding {
        command: UnpadCommand,
        content: Vec<u8>,
        remaining_padding_len: u16,
    },
    Done,
}

#[derive(Debug, Clone)]
pub struct VisionUnpadder {
    state: UnpadState,
    first_block: bool,
    accumulated_buffer: Vec<u8>,
}

impl VisionUnpadder {
    pub fn new(expected_uuid: [u8; 16]) -> Self {
        Self {
            state: UnpadState::Initial {
                expected_uuid,
                received: Vec::with_capacity(16),
            },
            first_block: true,
            accumulated_buffer: Vec::new(),
        }
    }

    pub fn unpad(&mut self, mut data: &[u8]) -> std::io::Result<UnpadResult> {
        self.accumulated_buffer.clear();

        loop {
            match &mut self.state {
                UnpadState::Initial {
                    expected_uuid,
                    received,
                } => {
                    let needed = 16 - received.len();
                    let take = needed.min(data.len());
                    received.extend_from_slice(&data[..take]);
                    data = &data[take..];
                    if received.len() < 16 {
                        return Ok(UnpadResult::default());
                    }

                    if received.as_slice() != expected_uuid {
                        let mut content = std::mem::take(received);
                        content.extend_from_slice(data);
                        self.state = UnpadState::Done;
                        return Ok(UnpadResult {
                            content,
                            command: None,
                        });
                    }

                    self.state = UnpadState::ReadingCommand;
                }
                UnpadState::ReadingCommand => {
                    if data.is_empty() {
                        if !self.first_block {
                            return Ok(UnpadResult {
                                content: std::mem::take(
                                    &mut self.accumulated_buffer,
                                ),
                                command: Some(UnpadCommand::Continue),
                            });
                        }
                        return Ok(UnpadResult::default());
                    }

                    let command = UnpadCommand::try_from(data[0])?;
                    data = &data[1..];
                    self.state = UnpadState::ReadingContentLength {
                        command,
                        first_byte: None,
                    };
                }
                UnpadState::ReadingContentLength {
                    command,
                    first_byte,
                } => {
                    if data.is_empty() {
                        if !self.first_block {
                            return Ok(UnpadResult {
                                content: std::mem::take(
                                    &mut self.accumulated_buffer,
                                ),
                                command: Some(UnpadCommand::Continue),
                            });
                        }
                        return Ok(UnpadResult::default());
                    }

                    match first_byte {
                        None => {
                            *first_byte = Some(data[0]);
                            data = &data[1..];
                        }
                        Some(high_byte) => {
                            let low_byte = data[0];
                            data = &data[1..];
                            let content_len =
                                ((*high_byte as u16) << 8) | (low_byte as u16);

                            self.state = UnpadState::ReadingPaddingLength {
                                command: *command,
                                content_len,
                                first_byte: None,
                            };
                        }
                    }
                }
                UnpadState::ReadingPaddingLength {
                    command,
                    content_len,
                    first_byte,
                } => {
                    if data.is_empty() {
                        if !self.first_block {
                            return Ok(UnpadResult {
                                content: std::mem::take(
                                    &mut self.accumulated_buffer,
                                ),
                                command: Some(UnpadCommand::Continue),
                            });
                        }
                        return Ok(UnpadResult::default());
                    }

                    match first_byte {
                        None => {
                            *first_byte = Some(data[0]);
                            data = &data[1..];
                        }
                        Some(high_byte) => {
                            let low_byte = data[0];
                            data = &data[1..];
                            let padding_len =
                                ((*high_byte as u16) << 8) | (low_byte as u16);

                            self.state = UnpadState::ReadingContent {
                                command: *command,
                                partial_content: Vec::with_capacity(
                                    (*content_len as usize).min(data.len()),
                                ),
                                remaining_content_len: *content_len,
                                padding_len,
                            };
                        }
                    }
                }
                UnpadState::ReadingContent {
                    command,
                    partial_content,
                    remaining_content_len,
                    padding_len,
                } => {
                    if *remaining_content_len > 0 {
                        if data.is_empty() {
                            self.accumulated_buffer.append(partial_content);
                            if !self.first_block {
                                return Ok(UnpadResult {
                                    content: std::mem::take(
                                        &mut self.accumulated_buffer,
                                    ),
                                    command: Some(UnpadCommand::Continue),
                                });
                            }
                            return Ok(UnpadResult {
                                content: std::mem::take(
                                    &mut self.accumulated_buffer,
                                ),
                                command: None,
                            });
                        }

                        let to_read =
                            (*remaining_content_len as usize).min(data.len());
                        partial_content.extend_from_slice(&data[..to_read]);
                        data = &data[to_read..];
                        *remaining_content_len -= to_read as u16;
                    }

                    if *remaining_content_len == 0 {
                        self.state = UnpadState::ReadingPadding {
                            command: *command,
                            content: std::mem::take(partial_content),
                            remaining_padding_len: *padding_len,
                        };
                    }
                }
                UnpadState::ReadingPadding {
                    command,
                    content,
                    remaining_padding_len,
                } => {
                    if *remaining_padding_len > 0 {
                        let to_skip =
                            (*remaining_padding_len as usize).min(data.len());
                        data = &data[to_skip..];
                        *remaining_padding_len -= to_skip as u16;
                        if *remaining_padding_len > 0 {
                            self.accumulated_buffer.append(content);
                            return Ok(UnpadResult {
                                content: std::mem::take(
                                    &mut self.accumulated_buffer,
                                ),
                                command: Some(UnpadCommand::Continue),
                            });
                        }
                    }

                    self.accumulated_buffer.extend_from_slice(content);
                    let finished_command = *command;
                    self.first_block = false;

                    match finished_command {
                        UnpadCommand::Continue => {
                            self.state = UnpadState::ReadingCommand;
                            if data.is_empty() {
                                return Ok(UnpadResult {
                                    content: std::mem::take(
                                        &mut self.accumulated_buffer,
                                    ),
                                    command: Some(UnpadCommand::Continue),
                                });
                            }
                        }
                        UnpadCommand::End | UnpadCommand::Direct => {
                            self.state = UnpadState::Done;
                            let mut content =
                                std::mem::take(&mut self.accumulated_buffer);
                            if !data.is_empty() {
                                content.extend_from_slice(data);
                            }
                            return Ok(UnpadResult {
                                content,
                                command: Some(finished_command),
                            });
                        }
                    }
                }
                UnpadState::Done => {
                    if data.is_empty() {
                        return Ok(UnpadResult::default());
                    }
                    return Ok(UnpadResult {
                        content: data.to_vec(),
                        command: None,
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{UnpadCommand, VisionUnpadder};

    #[test]
    fn coalesced_content_survives_every_padding_boundary() {
        let id = [0x42; 16];
        let mut wire = id.to_vec();
        wire.extend_from_slice(&[
            0, 0, 1, 0, 2, b'A', 0, 0, 0, 0, 1, 0, 3, b'B', 0, 0, 0, 1, 0, 1, 0, 1,
            b'C', 0, b'D',
        ]);
        for split in 0..=wire.len() {
            let mut unpadder = VisionUnpadder::new(id);
            let mut bytes = unpadder.unpad(&wire[..split]).unwrap().content;
            bytes
                .extend_from_slice(&unpadder.unpad(&wire[split..]).unwrap().content);
            assert_eq!(bytes, b"ABCD", "split at byte {split}");
        }
    }

    #[test]
    fn preserves_a_fragmented_first_uuid() {
        let uuid = [0x2a; 16];
        let mut unpadder = VisionUnpadder::new(uuid);
        assert!(unpadder.unpad(&uuid[..7]).unwrap().content.is_empty());

        let mut remainder = uuid[7..].to_vec();
        remainder.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x00, 0x7f]);
        let result = unpadder.unpad(&remainder).unwrap();

        assert_eq!(result.content, [0x7f]);
        assert_eq!(result.command, Some(UnpadCommand::Continue));
    }
}
