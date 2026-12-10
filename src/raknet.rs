use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

use bytes::{BufMut, Bytes, BytesMut};

use crate::config::{Mtu, ServerGuid};
use crate::wire::{Reader, U24, WireError, write_rak_addr, write_u24_le};

pub const PROTOCOL_VERSION: u8 = 11;
pub const MAX_FRAMES_PER_DATAGRAM: usize = 512;
pub const MAX_ACK_RECORDS: usize = 4096;
pub const MAX_ACK_EXPAND: usize = 8192;
pub const ORDER_CHANNELS: usize = 32;

pub const ID_CONNECTED_PING: u8 = 0x00;
pub const ID_UNCONNECTED_PING: u8 = 0x01;
pub const ID_UNCONNECTED_PING_OPEN: u8 = 0x02;
pub const ID_CONNECTED_PONG: u8 = 0x03;
pub const ID_OPEN_CONN_REQ_1: u8 = 0x05;
pub const ID_OPEN_CONN_REP_1: u8 = 0x06;
pub const ID_OPEN_CONN_REQ_2: u8 = 0x07;
pub const ID_OPEN_CONN_REP_2: u8 = 0x08;
pub const ID_CONN_REQUEST: u8 = 0x09;
pub const ID_CONN_REQUEST_ACCEPTED: u8 = 0x10;
pub const ID_NEW_INCOMING_CONN: u8 = 0x13;
pub const ID_DISCONNECT_NOTIFICATION: u8 = 0x15;
pub const ID_INCOMPATIBLE_PROTOCOL: u8 = 0x19;
pub const ID_UNCONNECTED_PONG: u8 = 0x1C;

pub const DATAGRAM_VALID: u8 = 0x80;
pub const DATAGRAM_ACK: u8 = 0xC0;
pub const DATAGRAM_NACK: u8 = 0xA0;

pub const MAGIC: [u8; 16] = [
    0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56,
    0x78,
];

const UNSPECIFIED_V4: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum PacketKind {
    Ack,
    Nack,
    Datagram,
    Offline,
}

#[must_use]
pub const fn classify_udp(first_byte: u8) -> PacketKind {
    if (first_byte & 0xE0) == DATAGRAM_ACK {
        PacketKind::Ack
    } else if (first_byte & 0xE0) == DATAGRAM_NACK {
        PacketKind::Nack
    } else if (first_byte & DATAGRAM_VALID) != 0 {
        PacketKind::Datagram
    } else {
        PacketKind::Offline
    }
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub enum OfflinePacket {
    UnconnectedPing {
        time: i64,
        client_guid: i64,
    },
    OpenConnectionRequest1 {
        protocol: u8,
        mtu: Mtu,
    },
    OpenConnectionRequest2 {
        server_addr: SocketAddr,
        mtu: Mtu,
        client_guid: i64,
    },
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub enum OutgoingOffline<'a> {
    UnconnectedPong {
        time: i64,
        server_guid: ServerGuid,
        motd: &'a str,
    },
    OpenConnectionReply1 {
        server_guid: ServerGuid,
        mtu: Mtu,
    },
    OpenConnectionReply2 {
        server_guid: ServerGuid,
        client_addr: SocketAddr,
        mtu: Mtu,
    },
    IncompatibleProtocol {
        protocol: u8,
        server_guid: ServerGuid,
    },
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum Reliability {
    Unreliable = 0,
    UnreliableSequenced = 1,
    Reliable = 2,
    ReliableOrdered = 3,
    ReliableSequenced = 4,
    UnreliableAcked = 5,
    ReliableAcked = 6,
    ReliableOrderedAcked = 7,
}

impl Reliability {
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x07 {
            0 => Self::Unreliable,
            1 => Self::UnreliableSequenced,
            2 => Self::Reliable,
            3 => Self::ReliableOrdered,
            4 => Self::ReliableSequenced,
            5 => Self::UnreliableAcked,
            6 => Self::ReliableAcked,
            _ => Self::ReliableOrderedAcked,
        }
    }

    #[must_use]
    pub const fn is_reliable(self) -> bool {
        matches!(
            self,
            Self::Reliable
                | Self::ReliableOrdered
                | Self::ReliableSequenced
                | Self::ReliableAcked
                | Self::ReliableOrderedAcked
        )
    }

    #[must_use]
    pub const fn is_sequenced(self) -> bool {
        matches!(self, Self::UnreliableSequenced | Self::ReliableSequenced)
    }

    #[must_use]
    pub const fn is_ordered(self) -> bool {
        matches!(
            self,
            Self::UnreliableSequenced
                | Self::ReliableOrdered
                | Self::ReliableSequenced
                | Self::ReliableOrderedAcked
        )
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SplitMeta {
    pub count: u32,
    pub id: u16,
    pub index: u32,
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct Frame {
    pub reliability: Reliability,
    pub reliable_index: Option<U24>,
    pub sequence_index: Option<U24>,
    pub order: Option<(U24, u8)>,
    pub split: Option<SplitMeta>,
    pub payload: Bytes,
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct Datagram {
    pub seq: U24,
    pub frames: Vec<Frame>,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum AckRecord {
    Range(U24, U24),
    Single(U24),
}

pub fn decode_offline(src: &[u8]) -> Result<OfflinePacket, WireError> {
    let mut r = Reader::new(src);
    let id = r.read_u8()?;
    match id {
        ID_UNCONNECTED_PING | ID_UNCONNECTED_PING_OPEN => {
            let time = r.read_i64_be()?;
            read_magic(&mut r)?;
            let client_guid = r.read_i64_be()?;
            Ok(OfflinePacket::UnconnectedPing { time, client_guid })
        }
        ID_OPEN_CONN_REQ_1 => {
            read_magic(&mut r)?;
            let protocol = r.read_u8()?;
            let proposed = u16::try_from(src.len())
                .unwrap_or(u16::MAX)
                .saturating_add(Mtu::UDP_IP_OVERHEAD);
            Ok(OfflinePacket::OpenConnectionRequest1 {
                protocol,
                mtu: Mtu::clamp(proposed),
            })
        }
        ID_OPEN_CONN_REQ_2 => {
            read_magic(&mut r)?;
            let server_addr = r.read_rak_addr()?;
            let mtu = Mtu::clamp(r.read_u16_be()?);
            let client_guid = r.read_i64_be()?;
            Ok(OfflinePacket::OpenConnectionRequest2 {
                server_addr,
                mtu,
                client_guid,
            })
        }
        _ => Err(WireError::LimitExceeded("unknown offline packet")),
    }
}

pub fn encode_offline(pkt: &OutgoingOffline<'_>, dst: &mut BytesMut) {
    dst.clear();
    match pkt {
        OutgoingOffline::UnconnectedPong {
            time,
            server_guid,
            motd,
        } => {
            dst.put_u8(ID_UNCONNECTED_PONG);
            dst.put_i64(*time);
            dst.put_i64(server_guid.0);
            dst.put_slice(&MAGIC);
            let len = u16::try_from(motd.len()).unwrap_or(u16::MAX);
            dst.put_u16(len);
            dst.put_slice(&motd.as_bytes()[..usize::from(len)]);
        }
        OutgoingOffline::OpenConnectionReply1 { server_guid, mtu } => {
            dst.put_u8(ID_OPEN_CONN_REP_1);
            dst.put_slice(&MAGIC);
            dst.put_i64(server_guid.0);
            dst.put_u8(0);
            dst.put_u16(mtu.raw());
        }
        OutgoingOffline::OpenConnectionReply2 {
            server_guid,
            client_addr,
            mtu,
        } => {
            dst.put_u8(ID_OPEN_CONN_REP_2);
            dst.put_slice(&MAGIC);
            dst.put_i64(server_guid.0);
            write_rak_addr(dst, *client_addr);
            dst.put_u16(mtu.raw());
            dst.put_u8(0);
        }
        OutgoingOffline::IncompatibleProtocol {
            protocol,
            server_guid,
        } => {
            dst.put_u8(ID_INCOMPATIBLE_PROTOCOL);
            dst.put_u8(*protocol);
            dst.put_slice(&MAGIC);
            dst.put_i64(server_guid.0);
        }
    }
}

/// Decodes a RakNet datagram without copying frame payloads (`Bytes::slice`).
pub fn decode_datagram(src: Bytes) -> Result<Datagram, WireError> {
    let mut r = Reader::new(&src);
    let flags = r.read_u8()?;
    if (flags & DATAGRAM_VALID) == 0 || (flags & 0x60) != 0 {
        return Err(WireError::LimitExceeded("invalid datagram header"));
    }
    let seq = r.read_u24_le()?;
    let mut frames = Vec::with_capacity(4);

    while !r.is_empty() {
        if frames.len() >= MAX_FRAMES_PER_DATAGRAM {
            return Err(WireError::LimitExceeded("too many frames in datagram"));
        }
        let header = r.read_u8()?;
        let reliability = Reliability::from_bits(header >> 5);
        let has_split = (header & 0x10) != 0;

        let bit_len = r.read_u16_be()?;
        if bit_len == 0 || (bit_len % 8) != 0 {
            return Err(WireError::InvalidBitLength(bit_len));
        }
        let payload_len = usize::from(bit_len >> 3);

        let reliable_index = if reliability.is_reliable() {
            Some(r.read_u24_le()?)
        } else {
            None
        };
        let sequence_index = if reliability.is_sequenced() {
            Some(r.read_u24_le()?)
        } else {
            None
        };
        let order = if reliability.is_ordered() {
            let idx = r.read_u24_le()?;
            let ch = r.read_u8()?;
            if usize::from(ch) >= ORDER_CHANNELS {
                return Err(WireError::LimitExceeded("invalid order channel"));
            }
            Some((idx, ch))
        } else {
            None
        };
        let split = if has_split {
            let count = r.read_u32_be()?;
            let id = r.read_u16_be()?;
            let index = r.read_u32_be()?;
            if count == 0 || index >= count {
                return Err(WireError::LimitExceeded("invalid split indices"));
            }
            Some(SplitMeta { count, id, index })
        } else {
            None
        };

        let start = r.position();
        let _ = r.take(payload_len)?;
        let payload = src.slice(start..start + payload_len);

        frames.push(Frame {
            reliability,
            reliable_index,
            sequence_index,
            order,
            split,
            payload,
        });
    }

    Ok(Datagram { seq, frames })
}

pub fn encode_datagram<'a>(
    seq: U24,
    frames: impl IntoIterator<Item = &'a Frame>,
    dst: &mut BytesMut,
) {
    dst.clear();
    dst.put_u8(DATAGRAM_VALID);
    write_u24_le(dst, seq);

    for frame in frames {
        let mut header = (frame.reliability as u8) << 5;
        if frame.split.is_some() {
            header |= 0x10;
        }
        dst.put_u8(header);
        let bit_len = u16::try_from(frame.payload.len().saturating_mul(8)).unwrap_or(u16::MAX);
        dst.put_u16(bit_len);

        if let Some(idx) = frame.reliable_index {
            write_u24_le(dst, idx);
        }
        if let Some(seq_idx) = frame.sequence_index {
            write_u24_le(dst, seq_idx);
        }
        if let Some((order_idx, ch)) = frame.order {
            write_u24_le(dst, order_idx);
            dst.put_u8(ch);
        }
        if let Some(split) = frame.split {
            dst.put_u32(split.count);
            dst.put_u16(split.id);
            dst.put_u32(split.index);
        }
        dst.put_slice(&frame.payload);
    }
}

pub fn decode_ack_nack(src: &[u8]) -> Result<Vec<AckRecord>, WireError> {
    let mut r = Reader::new(src);
    let _flags = r.read_u8()?;
    let count = usize::from(r.read_u16_be()?);
    if count > MAX_ACK_RECORDS {
        return Err(WireError::LimitExceeded("ack record count"));
    }

    let mut records = Vec::with_capacity(count);
    let mut expanded = 0usize;
    for _ in 0..count {
        let record_type = r.read_u8()?;
        if record_type == 0 {
            let min = r.read_u24_le()?;
            let max = r.read_u24_le()?;
            if min.as_u32() > max.as_u32() {
                return Err(WireError::InvalidAckRange {
                    min: min.as_u32(),
                    max: max.as_u32(),
                });
            }
            let span = (max.as_u32() - min.as_u32() + 1) as usize;
            expanded = expanded.saturating_add(span);
            if expanded > MAX_ACK_EXPAND {
                return Err(WireError::LimitExceeded("ack range expansion"));
            }
            records.push(AckRecord::Range(min, max));
        } else {
            let seq = r.read_u24_le()?;
            expanded = expanded.saturating_add(1);
            if expanded > MAX_ACK_EXPAND {
                return Err(WireError::LimitExceeded("ack expansion"));
            }
            records.push(AckRecord::Single(seq));
        }
    }
    Ok(records)
}

pub fn encode_ack_nack(is_ack: bool, sorted_seqs: &[U24], dst: &mut BytesMut) {
    dst.clear();
    dst.put_u8(if is_ack { DATAGRAM_ACK } else { DATAGRAM_NACK });
    if sorted_seqs.is_empty() {
        dst.put_u16(0);
        return;
    }

    let count_pos = dst.len();
    dst.put_u16(0);

    let mut records = 0u16;
    let mut i = 0usize;
    while i < sorted_seqs.len() && records < u16::MAX {
        let start = sorted_seqs[i];
        let mut end = start;
        while i + 1 < sorted_seqs.len()
            && sorted_seqs[i + 1].as_u32() == end.as_u32().wrapping_add(1)
        {
            i += 1;
            end = sorted_seqs[i];
        }
        if start == end {
            dst.put_u8(1);
            write_u24_le(dst, start);
        } else {
            dst.put_u8(0);
            write_u24_le(dst, start);
            write_u24_le(dst, end);
        }
        records += 1;
        i += 1;
    }

    let count_bytes = records.to_be_bytes();
    dst[count_pos] = count_bytes[0];
    dst[count_pos + 1] = count_bytes[1];
}

pub fn decode_connection_request(src: &[u8]) -> Result<(i64, i64), WireError> {
    let mut r = Reader::new(src);
    let _id = r.read_u8()?;
    let client_guid = r.read_i64_be()?;
    let request_time = r.read_i64_be()?;
    let _use_security = r.read_u8()?;
    Ok((client_guid, request_time))
}

pub fn encode_connection_request_accepted(
    client_addr: SocketAddr,
    request_time: i64,
    pong_time: i64,
    dst: &mut BytesMut,
) {
    dst.clear();
    dst.put_u8(ID_CONN_REQUEST_ACCEPTED);
    write_rak_addr(dst, client_addr);
    dst.put_u16(0);
    let local_loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19132);
    write_rak_addr(dst, local_loopback);
    for _ in 1..20 {
        write_rak_addr(dst, UNSPECIFIED_V4);
    }
    dst.put_i64(request_time);
    dst.put_i64(pong_time);
}

pub fn decode_new_incoming_connection(src: &[u8]) -> Result<(i64, i64), WireError> {
    let mut r = Reader::new(src);
    let _id = r.read_u8()?;
    let _server_addr = r.read_rak_addr()?;
    // Bedrock sends 20 system addresses, though some clients send 10 before the 16-byte timestamps.
    for _ in 0..20 {
        if r.remaining() <= 16 {
            break;
        }
        let _sys = r.read_rak_addr()?;
    }
    let ping_time = r.read_i64_be()?;
    let pong_time = r.read_i64_be()?;
    Ok((ping_time, pong_time))
}

pub fn decode_connected_ping(src: &[u8]) -> Result<i64, WireError> {
    let mut r = Reader::new(src);
    let _id = r.read_u8()?;
    r.read_i64_be()
}

pub fn encode_connected_pong(ping_time: i64, pong_time: i64, dst: &mut BytesMut) {
    dst.clear();
    dst.put_u8(ID_CONNECTED_PONG);
    dst.put_i64(ping_time);
    dst.put_i64(pong_time);
}

fn read_magic(r: &mut Reader<'_>) -> Result<(), WireError> {
    if r.take(16)? == MAGIC {
        Ok(())
    } else {
        Err(WireError::InvalidMagic)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_ping_and_ocr1_roundtrip() {
        let mut raw = BytesMut::new();
        raw.put_u8(ID_UNCONNECTED_PING);
        raw.put_i64(12345);
        raw.put_slice(&MAGIC);
        raw.put_i64(-99);
        assert_eq!(
            decode_offline(&raw).expect("ping"),
            OfflinePacket::UnconnectedPing {
                time: 12345,
                client_guid: -99,
            }
        );

        let mut ocr1 = BytesMut::new();
        ocr1.put_u8(ID_OPEN_CONN_REQ_1);
        ocr1.put_slice(&MAGIC);
        ocr1.put_u8(PROTOCOL_VERSION);
        ocr1.resize(1200, 0);
        assert_eq!(
            decode_offline(&ocr1).expect("ocr1"),
            OfflinePacket::OpenConnectionRequest1 {
                protocol: PROTOCOL_VERSION,
                mtu: Mtu::clamp(1228),
            }
        );
    }

    #[test]
    fn datagram_slices_payload_zero_copy_and_rejects_bad_bit_length() {
        let frame = Frame {
            reliability: Reliability::ReliableOrdered,
            reliable_index: Some(U24::new(7)),
            sequence_index: None,
            order: Some((U24::new(2), 0)),
            split: None,
            payload: Bytes::from_static(b"\xFEhello"),
        };
        let mut wire = BytesMut::new();
        encode_datagram(U24::new(42), std::slice::from_ref(&frame), &mut wire);

        let decoded = decode_datagram(wire.freeze()).expect("valid datagram");
        assert_eq!(decoded.seq, U24::new(42));
        assert_eq!(decoded.frames, vec![frame]);

        let mut bad = BytesMut::from(&[DATAGRAM_VALID, 0, 0, 0, 0x00, 0x00, 0x05][..]);
        bad.put_u8(1);
        assert_eq!(
            decode_datagram(bad.freeze()),
            Err(WireError::InvalidBitLength(5))
        );
    }

    #[test]
    fn ack_rejects_expansion_bomb_and_coalesces_ranges() {
        let seqs = [U24::new(1), U24::new(2), U24::new(3), U24::new(7)];
        let mut buf = BytesMut::new();
        encode_ack_nack(true, &seqs, &mut buf);
        assert_eq!(
            decode_ack_nack(&buf).expect("ack"),
            vec![AckRecord::Range(U24::new(1), U24::new(3)), AckRecord::Single(U24::new(7))]
        );

        let mut bomb = BytesMut::new();
        bomb.put_u8(DATAGRAM_NACK);
        bomb.put_u16(1);
        bomb.put_u8(0);
        write_u24_le(&mut bomb, U24::new(0));
        write_u24_le(&mut bomb, U24::new(20_000));
        assert_eq!(
            decode_ack_nack(&bomb),
            Err(WireError::LimitExceeded("ack range expansion"))
        );
    }
}
