use std::collections::{HashMap, HashSet};

use bytes::Bytes;

use crate::world::chunk::Chunk;
use crate::world::{BlockId, BlockPalette, BlockPos, ChunkPos};

/// Exclusive owner of loaded chunks and canonical palette (zero locks).
pub struct World {
    palette: BlockPalette,
    chunks: HashMap<ChunkPos, Chunk>,
    dirty: HashSet<ChunkPos>,
}

impl World {
    #[must_use]
    pub fn new() -> Self {
        Self {
            palette: BlockPalette::canonical(),
            chunks: HashMap::with_capacity(256),
            dirty: HashSet::new(),
        }
    }

    #[must_use]
    pub const fn palette(&self) -> &BlockPalette {
        &self.palette
    }

    #[must_use]
    pub fn block_at(&self, pos: BlockPos) -> BlockId {
        match self.chunks.get(&pos.chunk_pos()) {
            Some(chunk) => chunk.block_at(pos, self.palette.air),
            None => self.palette.flat_default(pos.y),
        }
    }

    pub fn set_block(&mut self, pos: BlockPos, id: BlockId) -> Option<BlockId> {
        pos.subchunk_index()?;
        let palette = &self.palette;
        let chunk = self
            .chunks
            .entry(pos.chunk_pos())
            .or_insert_with(|| Chunk::flat(palette));
        let prev = chunk.set_block(pos, id)?;
        if prev != id {
            self.dirty.insert(pos.chunk_pos());
        }
        Some(prev)
    }

    pub fn chunk_packet(&mut self, pos: ChunkPos) -> Bytes {
        let air = self.palette.air;
        let palette = &self.palette;
        let chunk = self
            .chunks
            .entry(pos)
            .or_insert_with(|| Chunk::flat(palette));
        chunk.level_chunk_packet(pos, air)
    }

    /// Replaces the in-memory chunk with one restored from disk (engine cold load).
    pub fn install_chunk(&mut self, pos: ChunkPos, chunk: Chunk) {
        self.chunks.insert(pos, chunk);
    }

    /// Drains the edited chunks pending persistence; chunks stay loaded in memory.
    #[must_use]
    pub fn take_dirty(&mut self) -> Vec<(ChunkPos, Chunk)> {
        let mut drained: Vec<(ChunkPos, Chunk)> = Vec::with_capacity(self.dirty.len());
        for pos in self.dirty.drain() {
            if let Some(chunk) = self.chunks.get(&pos) {
                drained.push((pos, chunk.clone()));
            }
        }
        drained
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flat_defaults_and_set_block_invalidate_cached_wire_bytes() {
        let mut world = World::new();
        let p = world.palette();
        let bedrock = p.bedrock;
        let dirt = p.dirt;
        let grass = p.grass;
        let air = p.air;

        assert_eq!(world.block_at(BlockPos::new(0, -64, 0)), bedrock);
        assert_eq!(world.block_at(BlockPos::new(0, -63, 0)), dirt);
        assert_eq!(world.block_at(BlockPos::new(0, -61, 0)), grass);
        assert_eq!(world.block_at(BlockPos::new(0, -60, 0)), air);

        let wire1 = world.chunk_packet(ChunkPos { x: 0, z: 0 });
        let wire2 = world.chunk_packet(ChunkPos { x: 0, z: 0 });
        assert_eq!(wire1.as_ptr(), wire2.as_ptr());

        let prev = world.set_block(BlockPos::new(3, 5, 4), dirt).expect("in bounds");
        assert_eq!(prev, air);
        assert_eq!(world.block_at(BlockPos::new(3, 5, 4)), dirt);

        let dirty = world.take_dirty();
        assert_eq!(dirty.len(), 1);
        assert_eq!(dirty[0].0, ChunkPos { x: 0, z: 0 });
        assert!(world.take_dirty().is_empty());

        let wire3 = world.chunk_packet(ChunkPos { x: 0, z: 0 });
        assert_ne!(wire1.as_ptr(), wire3.as_ptr());
        assert!(wire3.len() > wire1.len());
    }
}
