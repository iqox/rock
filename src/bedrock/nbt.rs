use std::collections::BTreeMap;

use bytes::{BufMut, BytesMut};

use crate::bedrock::BedrockError;
use crate::wire::{write_var_i32, write_var_u32};

pub const MAX_NBT_DEPTH: usize = 512;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum NbtEncoding {
    LittleEndian,
    NetworkLittleEndian,
}

#[derive(Clone, PartialEq, Debug)]
pub enum NbtTag {
    Byte(i8),
    String(String),
    List(Vec<NbtTag>),
    Compound(BTreeMap<String, NbtTag>),
}

impl NbtTag {
    #[must_use]
    pub const fn tag_id(&self) -> u8 {
        match self {
            Self::Byte(_) => 1,
            Self::String(_) => 8,
            Self::List(_) => 9,
            Self::Compound(_) => 10,
        }
    }
}

pub fn encode_root(
    dst: &mut BytesMut,
    enc: NbtEncoding,
    name: &str,
    root: &NbtTag,
) -> Result<(), BedrockError> {
    dst.put_u8(root.tag_id());
    write_nbt_string(dst, enc, name);
    encode_payload(dst, enc, root, 0)
}

fn encode_payload(
    dst: &mut BytesMut,
    enc: NbtEncoding,
    tag: &NbtTag,
    depth: usize,
) -> Result<(), BedrockError> {
    if depth > MAX_NBT_DEPTH {
        return Err(BedrockError::NbtDepthExceeded);
    }
    match tag {
        NbtTag::Byte(v) => dst.put_i8(*v),
        NbtTag::String(s) => write_nbt_string(dst, enc, s),
        NbtTag::List(items) => {
            let elem_id = items.first().map_or(0, NbtTag::tag_id);
            dst.put_u8(elem_id);
            match enc {
                NbtEncoding::LittleEndian => {
                    dst.put_i32_le(i32::try_from(items.len()).unwrap_or(i32::MAX));
                }
                NbtEncoding::NetworkLittleEndian => {
                    write_var_i32(dst, i32::try_from(items.len()).unwrap_or(i32::MAX));
                }
            }
            for item in items {
                encode_payload(dst, enc, item, depth + 1)?;
            }
        }
        NbtTag::Compound(map) => {
            for (k, v) in map {
                dst.put_u8(v.tag_id());
                write_nbt_string(dst, enc, k);
                encode_payload(dst, enc, v, depth + 1)?;
            }
            dst.put_u8(0);
        }
    }
    Ok(())
}

fn write_nbt_string(dst: &mut BytesMut, enc: NbtEncoding, s: &str) {
    match enc {
        NbtEncoding::LittleEndian => {
            let len = u16::try_from(s.len()).unwrap_or(u16::MAX);
            dst.put_u16_le(len);
            dst.put_slice(&s.as_bytes()[..usize::from(len)]);
        }
        NbtEncoding::NetworkLittleEndian => {
            let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
            write_var_u32(dst, len);
            dst.put_slice(&s.as_bytes()[..len as usize]);
        }
    }
}

/// Computes Dragonfly/Bedrock canonical `FNV-1a-32` block runtime hash.
#[must_use]
pub fn block_runtime_hash(name: &str, states: &BTreeMap<String, NbtTag>) -> u32 {
    if name == "minecraft:unknown" {
        return 0xFFFF_FFFE;
    }
    let mut root = BTreeMap::new();
    root.insert("name".to_owned(), NbtTag::String(name.to_owned()));
    root.insert("states".to_owned(), NbtTag::Compound(states.clone()));

    let mut buf = BytesMut::with_capacity(64);
    if encode_root(&mut buf, NbtEncoding::LittleEndian, "", &NbtTag::Compound(root)).is_err() {
        return 0;
    }
    fnv1a_32(&buf)
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn air_block_hash_matches_dragonfly_and_depth_limit_is_enforced() {
        let empty = BTreeMap::new();
        let mut expected_bytes = vec![10, 0, 0, 8, 4, 0, b'n', b'a', b'm', b'e', 13, 0];
        expected_bytes.extend_from_slice(b"minecraft:air");
        expected_bytes.extend_from_slice(&[10, 6, 0, b's', b't', b'a', b't', b'e', b's', 0, 0]);
        assert_eq!(block_runtime_hash("minecraft:air", &empty), fnv1a_32(&expected_bytes));
        assert_eq!(block_runtime_hash("minecraft:unknown", &empty), 0xFFFF_FFFE);

        let mut bedrock_states = BTreeMap::new();
        bedrock_states.insert("infiniburn_bit".to_owned(), NbtTag::Byte(0));
        let bedrock_with_state = block_runtime_hash("minecraft:bedrock", &bedrock_states);
        assert_ne!(bedrock_with_state, block_runtime_hash("minecraft:bedrock", &empty));
        assert_ne!(bedrock_with_state, block_runtime_hash("minecraft:air", &empty));

        let mut deep = NbtTag::String("leaf".into());
        for _ in 0..=MAX_NBT_DEPTH {
            let mut m = BTreeMap::new();
            m.insert("n".into(), deep);
            deep = NbtTag::Compound(m);
        }
        let mut out = BytesMut::new();
        assert!(matches!(
            encode_root(&mut out, NbtEncoding::NetworkLittleEndian, "", &deep),
            Err(BedrockError::NbtDepthExceeded)
        ));
    }
}
