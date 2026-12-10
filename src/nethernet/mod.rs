pub mod edge;
pub mod frame;
pub mod identity;
pub mod rtc;
pub mod sdp;

use thiserror::Error;

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct SessionId(pub u64);

#[derive(Debug, Error)]
pub enum NetherNetError {
    #[error("truncated datachannel frame")]
    TruncatedFrame,
    #[error("unreliable channel forbids fragmented payloads")]
    UnreliableFragment,
    #[error("reassembled payload exceeds 16 MiB cap")]
    PayloadLimitExceeded,
    #[error("segment countdown mismatch: expected {expected}, got {got}")]
    SegmentSequenceMismatch { expected: u8, got: u8 },
    #[error("invalid SDP: {0}")]
    InvalidSdp(String),
    #[error("identity assertion error: {0}")]
    Identity(String),
    #[error("webrtc session error: {0}")]
    Rtc(String),
}
