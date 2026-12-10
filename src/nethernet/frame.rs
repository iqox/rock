use bytes::{BufMut, Bytes, BytesMut};

use crate::nethernet::NetherNetError;

pub const MAX_SEGMENTS: usize = 255;
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_DATACHANNEL_CHUNK: usize = 10_000;

/// Reassembles NetherNet DataChannel binary segments prefixed with `remaining_segments: u8`.
pub struct SegmentAssembler {
    buf: BytesMut,
    expected_remaining: Option<u8>,
}

impl SegmentAssembler {
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(4096),
            expected_remaining: None,
        }
    }

    pub fn push(&mut self, unreliable: bool, frame: &[u8]) -> Result<Option<Bytes>, NetherNetError> {
        if frame.len() < 2 {
            self.reset();
            return Err(NetherNetError::TruncatedFrame);
        }

        let remaining = frame[0];
        let payload = &frame[1..];
        if unreliable && remaining > 0 {
            self.reset();
            return Err(NetherNetError::UnreliableFragment);
        }

        if let Some(expected) = self.expected_remaining
            && remaining != expected
        {
            self.reset();
            return Err(NetherNetError::SegmentSequenceMismatch {
                expected,
                got: remaining,
            });
        }

        let new_len = self.buf.len().saturating_add(payload.len());
        if new_len > MAX_MESSAGE_BYTES {
            self.reset();
            return Err(NetherNetError::PayloadLimitExceeded);
        }

        self.buf.put_slice(payload);
        if remaining == 0 {
            self.expected_remaining = None;
            Ok(Some(self.buf.split().freeze()))
        } else {
            self.expected_remaining = Some(remaining - 1);
            Ok(None)
        }
    }

    fn reset(&mut self) {
        self.buf.clear();
        self.expected_remaining = None;
    }
}

/// Splits an outbound payload into DataChannel frames capped at `max_chunk` bytes per payload.
pub fn encode_segments(
    payload: &[u8],
    max_chunk: usize,
    out: &mut Vec<Bytes>,
) -> Result<(), NetherNetError> {
    out.clear();
    if payload.is_empty() {
        return Err(NetherNetError::TruncatedFrame);
    }
    if payload.len() > MAX_MESSAGE_BYTES {
        return Err(NetherNetError::PayloadLimitExceeded);
    }

    let step = max_chunk.clamp(1, MAX_DATACHANNEL_CHUNK);
    let count = payload.len().div_ceil(step);
    if count > MAX_SEGMENTS {
        return Err(NetherNetError::PayloadLimitExceeded);
    }

    for (idx, chunk) in payload.chunks(step).enumerate() {
        let remaining = (count - 1 - idx) as u8;
        let mut frame = BytesMut::with_capacity(1 + chunk.len());
        frame.put_u8(remaining);
        frame.put_slice(chunk);
        out.push(frame.freeze());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_and_multi_segment_roundtrip() {
        let mut encoded = Vec::new();
        let data = vec![0x5Au8; 25_000];
        encode_segments(&data, MAX_DATACHANNEL_CHUNK, &mut encoded).expect("encode");
        assert_eq!(encoded.len(), 3);
        assert_eq!(encoded[0][0], 2);
        assert_eq!(encoded[1][0], 1);
        assert_eq!(encoded[2][0], 0);

        let mut asm = SegmentAssembler::new();
        assert!(asm.push(false, &encoded[0]).expect("s0").is_none());
        assert!(asm.push(false, &encoded[1]).expect("s1").is_none());
        let done = asm.push(false, &encoded[2]).expect("s2").expect("complete");
        assert_eq!(&done[..], &data[..]);
    }

    #[test]
    fn rejects_unreliable_fragments_truncated_and_oversized() {
        let mut asm = SegmentAssembler::new();
        assert!(matches!(
            asm.push(true, &[1, 0xAA]),
            Err(NetherNetError::UnreliableFragment)
        ));
        assert!(matches!(
            asm.push(false, &[0]),
            Err(NetherNetError::TruncatedFrame)
        ));

        let mut out = Vec::new();
        let huge = vec![0u8; MAX_MESSAGE_BYTES + 1];
        assert!(matches!(
            encode_segments(&huge, MAX_DATACHANNEL_CHUNK, &mut out),
            Err(NetherNetError::PayloadLimitExceeded)
        ));
    }
}
