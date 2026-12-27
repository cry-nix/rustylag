use bytes::{BufMut, Bytes, BytesMut};
use thiserror::Error;

pub const MAGIC: [u8; 2] = *b"RL";
pub const PROTOCOL_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    Data = 1,
    Probe = 2,
    ProbeAck = 3,
}

impl TryFrom<u8> for FrameKind {
    type Error = FrameError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Data),
            2 => Ok(Self::Probe),
            3 => Ok(Self::ProbeAck),
            other => Err(FrameError::UnknownKind(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub kind: FrameKind,
    pub session_id: u64,
    pub sequence: u32,
    pub payload: &'a [u8],
}

impl<'a> Frame<'a> {
    pub fn new(kind: FrameKind, session_id: u64, sequence: u32, payload: &'a [u8]) -> Self {
        Self {
            kind,
            session_id,
            sequence,
            payload,
        }
    }

    pub fn decode(input: &'a [u8]) -> Result<Self, FrameError> {
        if input.len() < HEADER_LEN {
            return Err(FrameError::TooShort);
        }
        if input[0..2] != MAGIC {
            return Err(FrameError::InvalidMagic);
        }
        if input[2] != PROTOCOL_VERSION {
            return Err(FrameError::UnsupportedVersion(input[2]));
        }

        let kind = FrameKind::try_from(input[3])?;
        let session_id = u64::from_be_bytes(
            input[4..12].try_into().map_err(|_| FrameError::TooShort)?,
        );
        let sequence = u32::from_be_bytes(
            input[12..16].try_into().map_err(|_| FrameError::TooShort)?,
        );

        Ok(Self {
            kind,
            session_id,
            sequence,
            payload: &input[HEADER_LEN..],
        })
    }

    pub fn encode(self) -> Bytes {
        let mut output = BytesMut::with_capacity(HEADER_LEN + self.payload.len());
        output.put_slice(&MAGIC);
        output.put_u8(PROTOCOL_VERSION);
        output.put_u8(self.kind as u8);
        output.put_u64(self.session_id);
        output.put_u32(self.sequence);
        output.put_slice(self.payload);
        output.freeze()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("frame is shorter than the fixed 16-byte header")]
    TooShort,
    #[error("invalid RustyLag protocol magic")]
    InvalidMagic,
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("unknown frame kind: {0}")]
    UnknownKind(u8),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_is_exactly_sixteen_bytes() {
        let encoded = Frame::new(FrameKind::Probe, 7, 11, &[]).encode();
        assert_eq!(encoded.len(), HEADER_LEN);
    }

    #[test]
    fn round_trip_preserves_header_and_payload() {
        let payload = [1, 2, 3, 4, 5];
        let encoded =
            Frame::new(FrameKind::Data, 0x0102_0304_0506_0708, 42, &payload).encode();
        let decoded = Frame::decode(&encoded).expect("valid frame");

        assert_eq!(decoded.kind, FrameKind::Data);
        assert_eq!(decoded.session_id, 0x0102_0304_0506_0708);
        assert_eq!(decoded.sequence, 42);
        assert_eq!(decoded.payload, payload);
    }

    #[test]
    fn rejects_short_frames() {
        assert_eq!(
            Frame::decode(&[0; HEADER_LEN - 1]),
            Err(FrameError::TooShort)
        );
    }

    #[test]
    fn rejects_unknown_frame_kinds() {
        let mut encoded = Frame::new(FrameKind::Probe, 1, 1, &[]).encode().to_vec();
        encoded[3] = 0xff;
        assert_eq!(Frame::decode(&encoded), Err(FrameError::UnknownKind(0xff)));
    }

    #[test]
    fn rejects_unknown_protocol_versions() {
        let mut encoded = Frame::new(FrameKind::Probe, 1, 1, &[]).encode().to_vec();
        encoded[2] = PROTOCOL_VERSION + 1;
        assert_eq!(
            Frame::decode(&encoded),
            Err(FrameError::UnsupportedVersion(PROTOCOL_VERSION + 1))
        );
    }
}
