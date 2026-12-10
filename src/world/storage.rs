use std::io::Read;
use std::io::Write;
use std::num::NonZeroU32;
use std::path::PathBuf;

use bytes::{BufMut, BytesMut};
use flate2::Compression;
use thiserror::Error;
use tracing::warn;

use crate::wire::{Reader, WireError, write_var_u32};
use crate::world::chunk::{SUBCHUNKS_PER_CHUNK, Chunk, SubChunk, SubChunkData};
use crate::world::{BlockId, ChunkPos};

pub const MAX_CHUNK_FILE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_DECOMPRESSED_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_PALETTE_ENTRIES: usize = 4096;
pub const MAX_PACKED_WORDS: usize = 4096;
pub const MAX_SAVED_CHUNK_FILES: usize = 65_536;
const MAX_LEVEL_DAT_BYTES: usize = 4 * 1024;
const MAX_LEVEL_NAME_BYTES: usize = 128;
const CHUNK_MAGIC: &[u8; 4] = b"RKC1";
const LEVEL_MAGIC: &[u8; 4] = b"RKLD";
const FORMAT_VERSION: u8 = 1;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("chunk file is corrupt: {0}")]
    Corrupt(&'static str),
    #[error("file exceeds {limit} bytes")]
    TooLarge { limit: usize },
    #[error("decompressed body exceeds {limit} bytes")]
    DecompressedTooLarge { limit: usize },
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Wire(#[from] WireError),
}

/// Identity metadata persisted alongside chunk edits; the seed is deterministic flat
/// generation for now, so it is deliberately not stored.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct LevelDat {
    pub name: String,
    pub saved_at_unix: i64,
}

/// Disk edge for the `World`: `world/chunks/<x>_<z>.rkchunk` + `world/level.dat`.
///
/// Writes are atomic (temp file + rename); reads are zero-trust (size, decompressed
/// length, palette, word counts, CRC32). Any corrupt file yields a typed error and the
/// caller regenerates the chunk flat — a bad save can never wedge the server.
#[derive(Clone)]
pub struct ChunkStore {
    dir: PathBuf,
}

impl ChunkStore {
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Decodes every intact saved chunk; corrupt files are logged and skipped so the
    /// engine regenerates them flat instead of refusing to boot.
    pub fn load_all(&self) -> Result<Vec<(ChunkPos, Chunk)>, StorageError> {
        let chunks_dir = self.dir.join("chunks");
        let entries = match std::fs::read_dir(&chunks_dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut loaded = Vec::new();
        for entry in entries.take(MAX_SAVED_CHUNK_FILES) {
            let Ok(entry) = entry else { continue };
            let path = entry.path();
            if path.extension().is_none_or(|ext| ext != "rkchunk") {
                continue;
            }
            let size_ok = std::fs::metadata(&path)
                .map(|meta| meta.len() <= MAX_CHUNK_FILE_BYTES as u64)
                .unwrap_or(false);
            if !size_ok {
                warn!(path = %path.display(), "oversized chunk file skipped");
                continue;
            }
            let Ok(raw) = std::fs::read(&path) else {
                warn!(path = %path.display(), "unreadable chunk file skipped");
                continue;
            };
            match decode_chunk(&raw) {
                Ok((pos, chunk)) => loaded.push((pos, chunk)),
                Err(e) => warn!(
                    path = %path.display(),
                    error = %e,
                    "corrupt chunk file; chunk regenerates flat"
                ),
            }
        }
        Ok(loaded)
    }

    /// Encodes and atomically persists a batch of edited chunks.
    pub fn save_batch(&self, batch: &[(ChunkPos, Chunk)]) -> Result<(), StorageError> {
        let chunks_dir = self.dir.join("chunks");
        std::fs::create_dir_all(&chunks_dir)?;
        for (pos, chunk) in batch {
            let raw = encode_chunk(*pos, chunk)?;
            let final_path = chunks_dir.join(format!("{}_{}.rkchunk", pos.x, pos.z));
            let tmp_path = chunks_dir.join(format!("{}_{}.rkchunk.tmp", pos.x, pos.z));
            std::fs::write(&tmp_path, &raw)?;
            std::fs::rename(&tmp_path, &final_path)?;
        }
        Ok(())
    }

    pub fn save_level_dat(&self, level: &LevelDat) -> Result<(), StorageError> {
        std::fs::create_dir_all(&self.dir)?;
        let mut body = BytesMut::with_capacity(16 + level.name.len());
        body.put_u8(FORMAT_VERSION);
        write_var_u32(&mut body, u32::try_from(level.name.len()).unwrap_or(u32::MAX));
        body.put_slice(level.name.as_bytes());
        body.put_i64_le(level.saved_at_unix);

        let mut file = Vec::with_capacity(body.len() + 8);
        file.extend_from_slice(LEVEL_MAGIC);
        file.extend_from_slice(&body);
        file.extend_from_slice(&crc32(&body).to_le_bytes());

        let final_path = self.dir.join("level.dat");
        let tmp_path = self.dir.join("level.dat.tmp");
        std::fs::write(&tmp_path, &file)?;
        std::fs::rename(&tmp_path, &final_path)?;
        Ok(())
    }

    /// `None` when no level.dat exists yet; `Err` only for unreadable/corrupt files.
    pub fn load_level_dat(&self) -> Result<Option<LevelDat>, StorageError> {
        let path = self.dir.join("level.dat");
        let Ok(meta) = std::fs::metadata(&path) else {
            return Ok(None);
        };
        if meta.len() > MAX_LEVEL_DAT_BYTES as u64 {
            return Err(StorageError::TooLarge {
                limit: MAX_LEVEL_DAT_BYTES,
            });
        }
        let raw = std::fs::read(&path)?;
        decode_level_dat(&raw).map(Some)
    }
}

/// `RKC1 | version | x LE | z LE | raw_len var | deflate(body) | crc32(body) LE`, where
/// `body` packs all 24 subchunks as `Uniform` or `Dense(paleta + índices)`.
pub fn encode_chunk(pos: ChunkPos, chunk: &Chunk) -> Result<Vec<u8>, StorageError> {
    let mut body = BytesMut::with_capacity(1024);
    body.put_u8(u8::try_from(chunk.subchunks().len()).unwrap_or(u8::MAX));
    for (idx, sub) in chunk.subchunks().iter().enumerate() {
        body.put_u8(idx as u8);
        match sub.to_storage() {
            SubChunkData::Uniform(id) => {
                body.put_u8(0);
                body.put_u32_le(id.0);
            }
            SubChunkData::Dense(packed) => {
                body.put_u8(1);
                write_var_u32(&mut body, u32::try_from(packed.palette.len()).unwrap_or(u32::MAX));
                for block in &packed.palette {
                    body.put_u32_le(block.0);
                }
                body.put_u8(packed.bits);
                write_var_u32(&mut body, u32::try_from(packed.words.len()).unwrap_or(u32::MAX));
                for word in &packed.words {
                    body.put_u32_le(*word);
                }
            }
        }
    }

    let compressed = deflate(&body)?;
    let mut file = BytesMut::with_capacity(16 + compressed.len() + 4);
    file.put_slice(CHUNK_MAGIC);
    file.put_u8(FORMAT_VERSION);
    file.put_i32_le(pos.x);
    file.put_i32_le(pos.z);
    write_var_u32(&mut file, u32::try_from(body.len()).unwrap_or(u32::MAX));
    file.put_slice(&compressed);
    file.put_u32_le(crc32(&body));
    Ok(file.to_vec())
}

pub fn decode_chunk(raw: &[u8]) -> Result<(ChunkPos, Chunk), StorageError> {
    if raw.len() > MAX_CHUNK_FILE_BYTES {
        return Err(StorageError::TooLarge {
            limit: MAX_CHUNK_FILE_BYTES,
        });
    }
    let mut r = Reader::new(raw);
    if r.take(4)? != CHUNK_MAGIC {
        return Err(StorageError::Corrupt("magic"));
    }
    if r.read_u8()? != FORMAT_VERSION {
        return Err(StorageError::Corrupt("version"));
    }
    let x = r.read_i32_le()?;
    let z = r.read_i32_le()?;
    let expected_len = r.read_var_u32()? as usize;
    if expected_len > MAX_DECOMPRESSED_BYTES {
        return Err(StorageError::DecompressedTooLarge {
            limit: MAX_DECOMPRESSED_BYTES,
        });
    }
    let trailer = raw.len().checked_sub(4).ok_or(StorageError::Corrupt("trailer"))?;
    if r.position() > trailer {
        return Err(StorageError::Corrupt("truncated"));
    }
    let compressed = &raw[r.position()..trailer];
    let stored_crc = u32::from_le_bytes(
        raw[trailer..]
            .try_into()
            .map_err(|_| StorageError::Corrupt("trailer"))?,
    );
    let body = inflate(compressed, expected_len)?;
    if crc32(&body) != stored_crc {
        return Err(StorageError::Corrupt("checksum"));
    }

    let mut br = Reader::new(&body);
    let sub_count = br.read_u8()?;
    if usize::from(sub_count) != SUBCHUNKS_PER_CHUNK {
        return Err(StorageError::Corrupt("subchunk count"));
    }
    let mut subchunks = std::array::from_fn(|_| SubChunk::Uniform(BlockId(0)));
    for _ in 0..sub_count {
        let idx = br.read_u8()? as usize;
        if idx >= SUBCHUNKS_PER_CHUNK {
            return Err(StorageError::Corrupt("subchunk index"));
        }
        subchunks[idx] = match br.read_u8()? {
            0 => SubChunk::Uniform(BlockId(br.read_u32_le()?)),
            1 => {
                let palette_len = br.read_var_u32()? as usize;
                if palette_len == 0 || palette_len > MAX_PALETTE_ENTRIES {
                    return Err(StorageError::Corrupt("palette length"));
                }
                let mut palette = Vec::with_capacity(palette_len);
                for _ in 0..palette_len {
                    palette.push(BlockId(br.read_u32_le()?));
                }
                let bits = br.read_u8()?;
                if bits == 0 || bits > 16 {
                    return Err(StorageError::Corrupt("bits per index"));
                }
                let word_count = br.read_var_u32()? as usize;
                if word_count > MAX_PACKED_WORDS {
                    return Err(StorageError::Corrupt("packed word count"));
                }
                let mut words = Vec::with_capacity(word_count);
                for _ in 0..word_count {
                    words.push(br.read_u32_le()?);
                }
                SubChunk::from_packed(&palette, bits, &words)
                    .ok_or(StorageError::Corrupt("packed indices"))?
            }
            _ => return Err(StorageError::Corrupt("subchunk kind")),
        };
    }
    if !br.is_empty() {
        return Err(StorageError::Corrupt("trailing body bytes"));
    }
    Ok((ChunkPos { x, z }, Chunk::from_subchunks(subchunks)))
}

fn decode_level_dat(raw: &[u8]) -> Result<LevelDat, StorageError> {
    if raw.len() > MAX_LEVEL_DAT_BYTES {
        return Err(StorageError::TooLarge {
            limit: MAX_LEVEL_DAT_BYTES,
        });
    }
    let mut r = Reader::new(raw);
    if r.take(4)? != LEVEL_MAGIC {
        return Err(StorageError::Corrupt("level.dat magic"));
    }
    let body = &raw[4..raw.len().saturating_sub(4)];
    let stored_crc = u32::from_le_bytes(
        raw[raw.len() - 4..]
            .try_into()
            .map_err(|_| StorageError::Corrupt("level.dat trailer"))?,
    );
    if crc32(body) != stored_crc {
        return Err(StorageError::Corrupt("level.dat checksum"));
    }
    let mut br = Reader::new(body);
    if br.read_u8()? != FORMAT_VERSION {
        return Err(StorageError::Corrupt("level.dat version"));
    }
    let name = br.read_string_var_u32(MAX_LEVEL_NAME_BYTES)?.to_owned();
    let saved_at_unix = br.read_i64_le()?;
    if !br.is_empty() {
        return Err(StorageError::Corrupt("level.dat trailing bytes"));
    }
    Ok(LevelDat {
        name,
        saved_at_unix,
    })
}

fn deflate(data: &[u8]) -> Result<Vec<u8>, StorageError> {
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::with_capacity(data.len() / 2), Compression::new(6));
    encoder.write_all(data)?;
    Ok(encoder.finish()?)
}

/// Inflates exactly `expected` bytes; `flate2`'s decoder is wrapped in `take` so a zip
/// bomb cannot allocate beyond the declared bound before the length check fires.
fn inflate(data: &[u8], expected: usize) -> Result<Vec<u8>, StorageError> {
    let decoder = flate2::read::DeflateDecoder::new(data);
    let mut limited = decoder.take(expected as u64 + 1);
    let mut out = Vec::new();
    // The input is an in-memory slice: any decoder failure means corruption.
    limited
        .read_to_end(&mut out)
        .map_err(|_| StorageError::Corrupt("deflate stream"))?;
    if out.len() != expected {
        return Err(StorageError::Corrupt("decompressed length"));
    }
    Ok(out)
}

/// Bitwise CRC-32 (IEEE 802.3), implemented locally to keep the dependency tree flat.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Autosave cadence in milliseconds derived from the configured seconds.
#[must_use]
pub const fn autosave_interval_ms(secs: NonZeroU32) -> u64 {
    secs.get() as u64 * 1000
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::world::BlockPalette;
    use crate::world::BlockPos;

    fn temp_store(tag: &str) -> (ChunkStore, PathBuf) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rock_storage_{tag}_{nanos}"));
        (ChunkStore::new(dir.clone()), dir)
    }

    fn edited_chunk(palette: &BlockPalette) -> Chunk {
        let mut chunk = Chunk::flat(palette);
        chunk
            .set_block(BlockPos::new(3, -60, 4), palette.dirt)
            .expect("in bounds");
        chunk
            .set_block(BlockPos::new(5, -59, 6), palette.grass)
            .expect("in bounds");
        chunk
    }

    #[test]
    fn edited_chunk_roundtrips_through_encode_decode() {
        let palette = BlockPalette::canonical();
        let chunk = edited_chunk(&palette);
        let raw = encode_chunk(ChunkPos { x: -7, z: 12 }, &chunk).expect("encodes");
        assert!(raw.len() <= MAX_CHUNK_FILE_BYTES);
        let (pos, decoded) = decode_chunk(&raw).expect("decodes");
        assert_eq!(pos, ChunkPos { x: -7, z: 12 });
        assert_eq!(decoded.block_at(BlockPos::new(3, -60, 4), palette.air), palette.dirt);
        assert_eq!(
            decoded.block_at(BlockPos::new(5, -59, 6), palette.air),
            palette.grass
        );
        assert_eq!(decoded.block_at(BlockPos::new(0, -64, 0), palette.air), palette.bedrock);
        assert_eq!(
            decoded.block_at(BlockPos::new(9, 100, 9), palette.air),
            palette.air
        );
    }

    #[test]
    fn truncated_and_bit_flipped_files_are_typed_errors() {
        let palette = BlockPalette::canonical();
        let chunk = edited_chunk(&palette);
        let raw = encode_chunk(ChunkPos { x: 0, z: 0 }, &chunk).expect("encodes");

        let truncated = &raw[..raw.len() / 2];
        assert!(matches!(
            decode_chunk(truncated),
            Err(StorageError::Corrupt(_) | StorageError::Wire(WireError::Truncated))
        ));

        let mut flipped = raw.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0xFF;
        assert!(decode_chunk(&flipped).is_err());

        let mut bad_magic = raw.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            decode_chunk(&bad_magic),
            Err(StorageError::Corrupt("magic"))
        ));
    }

    #[test]
    fn save_batch_is_atomic_and_restarts_reconstruct_edits() {
        let (store, dir) = temp_store("restart");
        let palette = BlockPalette::canonical();

        let mut world = crate::world::World::new();
        world.install_chunk(ChunkPos { x: 2, z: -3 }, edited_chunk(&palette));
        // Restored chunks are clean; a fresh edit inside chunk (2, -3) marks it dirty.
        world
            .set_block(BlockPos::new(35, -60, -40), palette.dirt)
            .expect("in bounds");
        let dirty = world.take_dirty();
        assert_eq!(dirty.len(), 1);
        assert_eq!(dirty[0].0, ChunkPos { x: 2, z: -3 });
        store.save_batch(&dirty).expect("save");
        assert!(dir.join("chunks").join("2_-3.rkchunk").exists());
        assert!(!dir.join("chunks").join("2_-3.rkchunk.tmp").exists());

        // Simulated restart: a brand-new world restores the edit from disk.
        let restored = store.load_all().expect("load");
        assert_eq!(restored.len(), 1);
        let (pos, chunk) = &restored[0];
        assert_eq!(*pos, ChunkPos { x: 2, z: -3 });
        assert_eq!(chunk.block_at(BlockPos::new(35, -60, -40), palette.air), palette.dirt);
        assert_eq!(chunk.block_at(BlockPos::new(3, -60, 4), palette.air), palette.dirt);

        // Corrupt one byte on disk: the next load skips the file instead of failing.
        let path = dir.join("chunks").join("2_-3.rkchunk");
        let mut raw = std::fs::read(&path).expect("read");
        let mid = raw.len() / 2;
        raw[mid] ^= 0xFF;
        std::fs::write(&path, raw).expect("write");
        assert!(store.load_all().expect("load skips corrupt").is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn level_dat_roundtrips_and_detects_corruption() {
        let (store, dir) = temp_store("leveldat");
        assert!(store.load_level_dat().expect("empty").is_none());

        let level = LevelDat {
            name: "world".to_owned(),
            saved_at_unix: 1_765_000_000,
        };
        store.save_level_dat(&level).expect("save");
        assert_eq!(store.load_level_dat().expect("load"), Some(level));

        let mut raw = std::fs::read(dir.join("level.dat")).expect("read");
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        std::fs::write(dir.join("level.dat"), raw).expect("write");
        assert!(store.load_level_dat().is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crc32_matches_known_vectors() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }
}
