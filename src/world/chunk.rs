use std::collections::HashMap;

use bytes::{BufMut, Bytes, BytesMut};

use crate::bedrock::{PacketHeader, packet_id};
use crate::wire::{write_var_i32, write_var_u32};
use crate::world::{BlockId, BlockPalette, BlockPos, ChunkPos};

pub const SUBCHUNKS_PER_CHUNK: usize = 24;
const PLAINS_BIOME_ID: i32 = 1;

#[derive(Clone)]
pub enum SubChunk {
    Uniform(BlockId),
    Dense(Box<[BlockId; 4096]>),
}

impl SubChunk {
    #[must_use]
    pub fn get(&self, voxel_idx: usize) -> BlockId {
        match self {
            Self::Uniform(id) => *id,
            Self::Dense(cells) => cells[voxel_idx],
        }
    }

    pub fn set(&mut self, voxel_idx: usize, next: BlockId) -> BlockId {
        match self {
            Self::Uniform(cur) if *cur == next => next,
            Self::Uniform(cur) => {
                let prev = *cur;
                let mut dense = Box::new([prev; 4096]);
                dense[voxel_idx] = next;
                *self = Self::Dense(dense);
                prev
            }
            Self::Dense(cells) => {
                let prev = cells[voxel_idx];
                cells[voxel_idx] = next;
                prev
            }
        }
    }

    const fn is_uniform(&self, id: BlockId) -> bool {
        matches!(self, Self::Uniform(cur) if cur.0 == id.0)
    }

    fn encode_v9(&self, sub_y: i8, dst: &mut BytesMut) {
        dst.put_u8(9);
        dst.put_u8(1);
        dst.put_i8(sub_y);

        match self {
            Self::Uniform(id) => {
                dst.put_u8(0x01);
                write_var_i32(dst, id.0 as i32);
            }
            Self::Dense(cells) => {
                let mut palette = Vec::with_capacity(8);
                let mut to_idx = HashMap::with_capacity(8);
                let mut indices = [0u32; 4096];

                for (i, &block) in cells.iter().enumerate() {
                    let pal_idx = match to_idx.get(&block) {
                        Some(&idx) => idx,
                        None => {
                            let idx = palette.len() as u32;
                            palette.push(block);
                            to_idx.insert(block, idx);
                            idx
                        }
                    };
                    indices[i] = pal_idx;
                }

                let bits = bits_for_palette(palette.len());
                if bits == 0 {
                    dst.put_u8(0x01);
                    write_var_i32(dst, palette[0].0 as i32);
                    return;
                }

                dst.put_u8((bits << 1) | 1);
                let per_word = 32usize / usize::from(bits);
                let word_count = 4096usize.div_ceil(per_word);
                let mut words = vec![0u32; word_count];
                for (block_idx, &pal_idx) in indices.iter().enumerate() {
                    let word_idx = block_idx / per_word;
                    let shift = (block_idx % per_word) * usize::from(bits);
                    words[word_idx] |= pal_idx << shift;
                }
                for word in words {
                    dst.put_u32_le(word);
                }

                write_var_i32(dst, palette.len() as i32);
                for entry in palette {
                    write_var_i32(dst, entry.0 as i32);
                }
            }
        }
    }
}

pub struct Chunk {
    subchunks: [SubChunk; SUBCHUNKS_PER_CHUNK],
    cached_wire: Option<Bytes>,
}

impl Chunk {
    #[must_use]
    pub fn flat(palette: &BlockPalette) -> Self {
        let mut cells = Box::new([palette.air; 4096]);
        for x in 0..16usize {
            for z in 0..16usize {
                for y in 0..4usize {
                    let block = match y {
                        0 => palette.bedrock,
                        1..=2 => palette.dirt,
                        _ => palette.grass,
                    };
                    cells[(x << 8) | (z << 4) | y] = block;
                }
            }
        }
        let mut subchunks = std::array::from_fn(|_| SubChunk::Uniform(palette.air));
        subchunks[0] = SubChunk::Dense(cells);
        Self {
            subchunks,
            cached_wire: None,
        }
    }

    #[must_use]
    pub fn block_at(&self, pos: BlockPos, air: BlockId) -> BlockId {
        let Some(idx) = pos.subchunk_index() else {
            return air;
        };
        self.subchunks[idx].get(pos.voxel_index())
    }

    pub fn set_block(&mut self, pos: BlockPos, id: BlockId) -> Option<BlockId> {
        let idx = pos.subchunk_index()?;
        let prev = self.subchunks[idx].set(pos.voxel_index(), id);
        if prev != id {
            self.cached_wire = None;
        }
        Some(prev)
    }

    pub fn level_chunk_packet(&mut self, pos: ChunkPos, air: BlockId) -> Bytes {
        if let Some(cached) = &self.cached_wire {
            return cached.clone();
        }

        let top = self
            .subchunks
            .iter()
            .rposition(|s| !s.is_uniform(air))
            .unwrap_or(0);
        let sub_count = top + 1;

        let mut payload = BytesMut::with_capacity(sub_count * 1024);
        for (i, sub) in self.subchunks[..sub_count].iter().enumerate() {
            sub.encode_v9((i as i8) - 4, &mut payload);
        }
        payload.put_u8(0x01);
        write_var_i32(&mut payload, PLAINS_BIOME_ID);
        for _ in 1..SUBCHUNKS_PER_CHUNK {
            payload.put_u8((0x7F << 1) | 1);
        }
        payload.put_u8(0); // border blocks count = 0

        let mut pkt = BytesMut::with_capacity(32 + payload.len());
        PacketHeader::new(packet_id::LEVEL_CHUNK).encode(&mut pkt);
        write_var_i32(&mut pkt, pos.x);
        write_var_i32(&mut pkt, pos.z);
        write_var_i32(&mut pkt, 0); // Overworld
        write_var_u32(&mut pkt, sub_count as u32);
        pkt.put_u8(0); // sub_chunk_limit absent
        pkt.put_u8(0); // cache_enabled = false
        write_var_u32(&mut pkt, 0); // blob_hashes empty
        write_var_u32(&mut pkt, payload.len() as u32);
        pkt.put_slice(&payload);
        pkt.put_u8(0); // client_biome_update

        let frozen = pkt.freeze();
        self.cached_wire = Some(frozen.clone());
        frozen
    }
}

const fn bits_for_palette(len: usize) -> u8 {
    match len {
        0 | 1 => 0,
        2 => 1,
        3..=4 => 2,
        5..=8 => 3,
        9..=16 => 4,
        17..=32 => 5,
        33..=64 => 6,
        65..=256 => 8,
        _ => 16,
    }
}
