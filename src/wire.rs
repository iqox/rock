use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use bytes::{BufMut, BytesMut};
use thiserror::Error;

const MAX_VAR_U32_BYTES: usize = 5;
const MAX_VAR_U64_BYTES: usize = 10;
const RAKNET_AF_INET6_WINDOWS: u16 = 23;

#[derive(Debug, Error, Eq, PartialEq)]
pub enum WireError {
    #[error("unexpected end of packet buffer")]
    Truncated,
    #[error("varint exceeded byte limit")]
    VarIntOverflow,
    #[error("invalid utf-8 string in packet")]
    InvalidUtf8,
    #[error("invalid raknet bit length: {0}")]
    InvalidBitLength(u16),
    #[error("invalid raknet address version: {0}")]
    InvalidAddressVersion(u8),
    #[error("invalid raknet offline magic")]
    InvalidMagic,
    #[error("invalid ack range {min}..={max}")]
    InvalidAckRange { min: u32, max: u32 },
    #[error("protocol limit exceeded: {0}")]
    LimitExceeded(&'static str),
}

/// 24-bit unsigned integer encoded little-endian on RakNet datagrams and ACK/NACK records.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct U24(u32);

impl U24 {
    pub const MASK: u32 = 0x00FF_FFFF;

    #[must_use]
    pub const fn new(value: u32) -> Self {
        Self(value & Self::MASK)
    }

    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn wrapping_add(self, delta: u32) -> Self {
        Self(self.0.wrapping_add(delta) & Self::MASK)
    }

    /// Signed distance in modular 24-bit space (`> 0` means `self` is ahead of `other`).
    #[must_use]
    pub const fn signed_diff(self, other: Self) -> i32 {
        let raw = self.0.wrapping_sub(other.0) & Self::MASK;
        if raw >= 0x0080_0000 {
            (raw | 0xFF00_0000) as i32
        } else {
            raw as i32
        }
    }
}

/// Zero-copy cursor over an immutable packet slice.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn take(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(len).ok_or(WireError::Truncated)?;
        let slice = self.buf.get(self.pos..end).ok_or(WireError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    pub fn read_u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    pub fn read_bool(&mut self) -> Result<bool, WireError> {
        Ok(self.read_u8()? != 0)
    }

    pub fn read_u16_be(&mut self) -> Result<u16, WireError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn read_u16_le(&mut self) -> Result<u16, WireError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn read_i16_le(&mut self) -> Result<i16, WireError> {
        Ok(self.read_u16_le()? as i16)
    }

    pub fn read_u24_le(&mut self) -> Result<U24, WireError> {
        let b = self.take(3)?;
        Ok(U24::new(u32::from_le_bytes([b[0], b[1], b[2], 0])))
    }

    pub fn read_u32_be(&mut self) -> Result<u32, WireError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_i32_be(&mut self) -> Result<i32, WireError> {
        let b = self.take(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_i32_le(&mut self) -> Result<i32, WireError> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_i64_le(&mut self) -> Result<i64, WireError> {
        let b = self.take(8)?;
        Ok(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn read_u32_le(&mut self) -> Result<u32, WireError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_f32_le(&mut self) -> Result<f32, WireError> {
        let b = self.take(4)?;
        Ok(f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_i64_be(&mut self) -> Result<i64, WireError> {
        let b = self.take(8)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn read_var_u32(&mut self) -> Result<u32, WireError> {
        let mut out = 0u32;
        for shift in 0..MAX_VAR_U32_BYTES {
            let byte = self.read_u8()?;
            out |= u32::from(byte & 0x7F) << (shift * 7);
            if (byte & 0x80) == 0 {
                return Ok(out);
            }
        }
        Err(WireError::VarIntOverflow)
    }

    pub fn read_var_i32(&mut self) -> Result<i32, WireError> {
        let raw = self.read_var_u32()?;
        Ok(((raw >> 1) as i32) ^ -((raw & 1) as i32))
    }

    pub fn read_var_u64(&mut self) -> Result<u64, WireError> {
        let mut out = 0u64;
        for shift in 0..MAX_VAR_U64_BYTES {
            let byte = self.read_u8()?;
            out |= u64::from(byte & 0x7F) << (shift * 7);
            if (byte & 0x80) == 0 {
                return Ok(out);
            }
        }
        Err(WireError::VarIntOverflow)
    }

    pub fn read_bytes_var_u32(&mut self, max_len: usize) -> Result<&'a [u8], WireError> {
        let len = self.read_var_u32()? as usize;
        if len > max_len {
            return Err(WireError::LimitExceeded("byte slice length"));
        }
        self.take(len)
    }

    pub fn read_string_var_u32(&mut self, max_len: usize) -> Result<&'a str, WireError> {
        let bytes = self.read_bytes_var_u32(max_len)?;
        std::str::from_utf8(bytes).map_err(|_| WireError::InvalidUtf8)
    }

    /// Reads RakNet IPv4 (inverted octets, version 4 or 0) or IPv6 (29 bytes).
    pub fn read_rak_addr(&mut self) -> Result<SocketAddr, WireError> {
        match self.read_u8()? {
            4 | 0 => {
                let raw = self.take(4)?;
                let ip = Ipv4Addr::new(!raw[0], !raw[1], !raw[2], !raw[3]);
                let port = self.read_u16_be()?;
                Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            6 => {
                let _family = self.read_u16_le()?;
                let port = self.read_u16_be()?;
                let flowinfo = self.read_u32_be()?;
                let octets = self.take(16)?;
                let mut ip_bytes = [0u8; 16];
                ip_bytes.copy_from_slice(octets);
                let scope_id = self.read_u32_be()?;
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(ip_bytes),
                    port,
                    flowinfo,
                    scope_id,
                )))
            }
            other => Err(WireError::InvalidAddressVersion(other)),
        }
    }
}

pub fn write_u24_le(dst: &mut BytesMut, value: U24) {
    let bytes = value.as_u32().to_le_bytes();
    dst.put_slice(&bytes[..3]);
}

pub fn write_var_u32(dst: &mut BytesMut, mut value: u32) {
    while value >= 0x80 {
        dst.put_u8(((value as u8) & 0x7F) | 0x80);
        value >>= 7;
    }
    dst.put_u8(value as u8);
}

pub fn write_var_i32(dst: &mut BytesMut, value: i32) {
    let zz = ((value << 1) ^ (value >> 31)) as u32;
    write_var_u32(dst, zz);
}

pub fn write_var_u64(dst: &mut BytesMut, mut value: u64) {
    while value >= 0x80 {
        dst.put_u8(((value as u8) & 0x7F) | 0x80);
        value >>= 7;
    }
    dst.put_u8(value as u8);
}

pub fn write_var_i64(dst: &mut BytesMut, value: i64) {
    let zz = ((value << 1) ^ (value >> 63)) as u64;
    write_var_u64(dst, zz);
}

pub fn write_string_var_u32(dst: &mut BytesMut, s: &str) {
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    write_var_u32(dst, len);
    dst.put_slice(&s.as_bytes()[..len as usize]);
}

pub fn write_bedrock_uuid(dst: &mut BytesMut, uuid: [u8; 16]) {
    let mut wire = [0u8; 16];
    for i in 0..8 {
        wire[i] = uuid[7 - i];
        wire[8 + i] = uuid[15 - i];
    }
    dst.put_slice(&wire);
}

pub fn write_rak_addr(dst: &mut BytesMut, addr: SocketAddr) {
    match addr.ip() {
        IpAddr::V4(ip) => {
            dst.put_u8(4);
            for octet in ip.octets() {
                dst.put_u8(!octet);
            }
            dst.put_u16(addr.port());
        }
        IpAddr::V6(ip) => {
            dst.put_u8(6);
            dst.put_u16_le(RAKNET_AF_INET6_WINDOWS);
            dst.put_u16(addr.port());
            dst.put_u32(0);
            dst.put_slice(&ip.octets());
            dst.put_u32(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u24_wraps_and_compares_modulo_24_bits() {
        let a = U24::new(0x00FF_FFFE);
        let b = a.wrapping_add(4);
        assert_eq!(b.as_u32(), 2);
        assert_eq!(b.signed_diff(a), 4);
        assert_eq!(a.signed_diff(b), -4);
    }

    #[test]
    fn rak_addr_v4_and_v6_roundtrip() {
        let mut buf = BytesMut::new();
        let v4: SocketAddr = "192.168.1.70:19132".parse().expect("valid v4");
        let v6: SocketAddr = "[2001:db8::1]:19133".parse().expect("valid v6");
        write_rak_addr(&mut buf, v4);
        assert_eq!(buf.len(), 7);
        write_rak_addr(&mut buf, v6);
        assert_eq!(buf.len(), 7 + 29);

        let mut reader = Reader::new(&buf);
        assert_eq!(reader.read_rak_addr().expect("v4"), v4);
        assert_eq!(reader.read_rak_addr().expect("v6"), v6);
        assert!(reader.is_empty());
    }

    #[test]
    fn varint_zigzag_bounds_and_bedrock_uuid_wire_order() {
        let mut buf = BytesMut::new();
        write_var_i32(&mut buf, -42);
        write_var_i64(&mut buf, i64::MIN / 2);
        write_string_var_u32(&mut buf, "rock");
        let uuid = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        write_bedrock_uuid(&mut buf, uuid);

        let mut r = Reader::new(&buf);
        assert_eq!(r.read_var_i32().expect("i32"), -42);
        let raw_zz = r.read_var_u64().expect("zz");
        assert_eq!(((raw_zz >> 1) as i64) ^ -((raw_zz & 1) as i64), i64::MIN / 2);
        assert_eq!(r.read_string_var_u32(64).expect("str"), "rock");
        assert_eq!(
            r.take(16).expect("uuid"),
            &[7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8]
        );
        assert!(r.is_empty());

        let overflow = [0x80u8; 6];
        assert_eq!(Reader::new(&overflow).read_var_u32(), Err(WireError::VarIntOverflow));
    }
}
