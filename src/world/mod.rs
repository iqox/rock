pub mod chunk;
pub mod space;
pub mod storage;

pub use chunk::Chunk;

pub use space::World;

use std::collections::BTreeMap;

use crate::bedrock::nbt::{NbtTag, block_runtime_hash};

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct BlockId(pub u32);

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct ChunkPos {
    pub x: i32,
    pub z: i32,
}

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct BlockPos {
    pub x: i32,
    pub y: i32,
    pub z: i32,
}

impl BlockPos {
    pub const MIN_Y: i32 = -64;
    pub const MAX_Y: i32 = 319;

    #[must_use]
    pub const fn new(x: i32, y: i32, z: i32) -> Self {
        Self { x, y, z }
    }

    #[must_use]
    pub const fn chunk_pos(self) -> ChunkPos {
        ChunkPos {
            x: self.x.div_euclid(16),
            z: self.z.div_euclid(16),
        }
    }

    #[must_use]
    pub const fn subchunk_index(self) -> Option<usize> {
        if self.y < Self::MIN_Y || self.y > Self::MAX_Y {
            None
        } else {
            Some(((self.y - Self::MIN_Y) / 16) as usize)
        }
    }

    /// Native Bedrock SubChunk v9 voxel index: `(x << 8) | (z << 4) | y`.
    #[must_use]
    pub const fn voxel_index(self) -> usize {
        let lx = self.x.rem_euclid(16) as usize;
        let ly = self.y.rem_euclid(16) as usize;
        let lz = self.z.rem_euclid(16) as usize;
        (lx << 8) | (lz << 4) | ly
    }

    #[must_use]
    pub const fn offset_face(self, face: u8) -> Self {
        match face {
            0 => Self::new(self.x, self.y - 1, self.z),
            1 => Self::new(self.x, self.y + 1, self.z),
            2 => Self::new(self.x, self.y, self.z - 1),
            3 => Self::new(self.x, self.y, self.z + 1),
            4 => Self::new(self.x - 1, self.y, self.z),
            5 => Self::new(self.x + 1, self.y, self.z),
            _ => self,
        }
    }
}

pub struct BlockPalette {
    pub air: BlockId,
    pub bedrock: BlockId,
    pub dirt: BlockId,
    pub grass: BlockId,
}

impl BlockPalette {
    #[must_use]
    pub fn canonical() -> Self {
        let empty = BTreeMap::new();
        let mut bedrock_states = BTreeMap::new();
        bedrock_states.insert("infiniburn_bit".to_owned(), NbtTag::Byte(0));
        Self {
            air: BlockId(block_runtime_hash("minecraft:air", &empty)),
            bedrock: BlockId(block_runtime_hash("minecraft:bedrock", &bedrock_states)),
            dirt: BlockId(block_runtime_hash("minecraft:dirt", &empty)),
            grass: BlockId(block_runtime_hash("minecraft:grass_block", &empty)),
        }
    }

    #[must_use]
    pub const fn flat_default(&self, y: i32) -> BlockId {
        match y {
            -64 => self.bedrock,
            -63..=-62 => self.dirt,
            -61 => self.grass,
            _ => self.air,
        }
    }
}
