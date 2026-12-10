use std::sync::OnceLock;

use bytes::{BufMut, BytesMut};
use thiserror::Error;

use crate::wire::{Reader, WireError, write_var_i32, write_var_u32};

/// Embedded, wire-ready Bedrock `1.26.70` item catalog (`data/catalog.rki`).
///
/// Format `RKIC` v1: `magic[4] | version:u8 | counts + entries`, where every entry
/// stores already-encoded wire bytes (NetworkLittleEndian NBT roots, `itemUserData`
/// trailers) so encoders copy slices verbatim instead of re-encoding NBT.
static CATALOG_BYTES: &[u8] = include_bytes!("data/catalog.rki");

pub const MAX_VANILLA_ITEMS: usize = 8192;
pub const MAX_CREATIVE_GROUPS: usize = 1024;
pub const MAX_CREATIVE_ITEMS: usize = 8192;
const MAX_NAME_BYTES: usize = 256;
const MAX_ITEM_NBT: usize = 256 * 1024;
const MAX_ITEM_EXTRA: usize = 64 * 1024;

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CatalogError {
    #[error("catalog magic or version mismatch")]
    UnsupportedFormat,
    #[error("catalog limit exceeded: {0}")]
    LimitExceeded(&'static str),
    #[error(transparent)]
    Wire(#[from] WireError),
}

/// One `ItemRegistry` entry; `nbt_payload` is the verbatim NetworkLittleEndian root.
pub struct ItemEntry {
    pub name: &'static str,
    pub runtime_id: i16,
    pub component_based: bool,
    pub version: i32,
    pub nbt_payload: &'static [u8],
}

/// Wire `protocol.ItemStack` body shared by creative group icons and creative items.
pub struct WireStack {
    pub network_id: i32,
    pub count: u16,
    pub metadata: u32,
    pub block_runtime_id: i32,
    pub extra_data: &'static [u8],
}

impl WireStack {
    pub fn write(&self, dst: &mut BytesMut) {
        write_var_i32(dst, self.network_id);
        dst.put_u16_le(self.count);
        write_var_u32(dst, self.metadata);
        write_var_i32(dst, self.block_runtime_id);
        write_var_u32(dst, u32::try_from(self.extra_data.len()).unwrap_or(u32::MAX));
        dst.put_slice(self.extra_data);
    }
}

pub struct CreativeGroup {
    pub category: u8,
    pub name: &'static str,
    pub icon: WireStack,
}

pub struct CreativeEntry {
    pub creative_item_network_id: u32,
    pub group_index: u32,
    pub item: WireStack,
}

/// Canonical item registry + creative inventory catalog, borrowed from the binary.
pub struct Catalog {
    items: Vec<ItemEntry>,
    groups: Vec<CreativeGroup>,
    creative: Vec<CreativeEntry>,
}

impl Catalog {
    /// Decodes the embedded catalog once; a corrupt asset surfaces at startup instead
    /// of poisoning every later spawn.
    pub fn embedded() -> Result<&'static Self, CatalogError> {
        static CATALOG: OnceLock<Catalog> = OnceLock::new();
        match CATALOG.get() {
            Some(catalog) => Ok(catalog),
            None => {
                let catalog = Self::decode(CATALOG_BYTES)?;
                Ok(CATALOG.get_or_init(|| catalog))
            }
        }
    }

    pub fn decode(bytes: &'static [u8]) -> Result<Self, CatalogError> {
        let mut r = Reader::new(bytes);
        if r.take(4)? != b"RKIC" || r.read_u8()? != 1 {
            return Err(CatalogError::UnsupportedFormat);
        }

        let vanilla = usize::try_from(r.read_var_u32()?)
            .map_err(|_| CatalogError::LimitExceeded("vanilla items"))?;
        if vanilla > MAX_VANILLA_ITEMS {
            return Err(CatalogError::LimitExceeded("vanilla items"));
        }
        let mut items = Vec::with_capacity(vanilla);
        for _ in 0..vanilla {
            let name = r.read_string_var_u32(MAX_NAME_BYTES)?;
            let runtime_id = r.read_i16_le()?;
            let component_based = r.read_bool()?;
            let version = r.read_var_i32()?;
            let nbt_payload = r.read_bytes_var_u32(MAX_ITEM_NBT)?;
            items.push(ItemEntry {
                name,
                runtime_id,
                component_based,
                version,
                nbt_payload,
            });
        }

        let group_count = usize::try_from(r.read_var_u32()?)
            .map_err(|_| CatalogError::LimitExceeded("creative groups"))?;
        if group_count > MAX_CREATIVE_GROUPS {
            return Err(CatalogError::LimitExceeded("creative groups"));
        }
        let mut groups = Vec::with_capacity(group_count);
        for _ in 0..group_count {
            let category = r.read_u8()?;
            let name = r.read_string_var_u32(MAX_NAME_BYTES)?;
            let icon = read_wire_stack(&mut r)?;
            groups.push(CreativeGroup {
                category,
                name,
                icon,
            });
        }

        let creative_count = usize::try_from(r.read_var_u32()?)
            .map_err(|_| CatalogError::LimitExceeded("creative items"))?;
        if creative_count > MAX_CREATIVE_ITEMS {
            return Err(CatalogError::LimitExceeded("creative items"));
        }
        let mut creative = Vec::with_capacity(creative_count);
        for _ in 0..creative_count {
            let creative_item_network_id = r.read_var_u32()?;
            let group_index = r.read_var_u32()?;
            if usize::try_from(group_index)
                .map(|idx| idx >= groups.len())
                .unwrap_or(true)
            {
                return Err(CatalogError::UnsupportedFormat);
            }
            let item = read_wire_stack(&mut r)?;
            if item.network_id == 0 || item.count == 0 {
                return Err(CatalogError::UnsupportedFormat);
            }
            creative.push(CreativeEntry {
                creative_item_network_id,
                group_index,
                item,
            });
        }
        if !r.is_empty() {
            return Err(CatalogError::UnsupportedFormat);
        }

        Ok(Self {
            items,
            groups,
            creative,
        })
    }

    #[must_use]
    pub fn items(&self) -> &[ItemEntry] {
        &self.items
    }

    #[must_use]
    pub fn groups(&self) -> &[CreativeGroup] {
        &self.groups
    }

    #[must_use]
    pub fn creative(&self) -> &[CreativeEntry] {
        &self.creative
    }

    /// Creative ids are 1-based and contiguous, so the index is a checked subtract.
    #[must_use]
    pub fn creative_item(&self, creative_item_network_id: u32) -> Option<&CreativeEntry> {
        let idx = creative_item_network_id.checked_sub(1)? as usize;
        self.creative.get(idx)
    }
}

fn read_wire_stack(r: &mut Reader<'static>) -> Result<WireStack, CatalogError> {
    let network_id = r.read_var_i32()?;
    let count = r.read_u16_le()?;
    let metadata = r.read_var_u32()?;
    let block_runtime_id = r.read_var_i32()?;
    let extra_data = r.read_bytes_var_u32(MAX_ITEM_EXTRA)?;
    Ok(WireStack {
        network_id,
        count,
        metadata,
        block_runtime_id,
        extra_data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalog_decodes_with_realistic_counts() {
        let catalog = Catalog::embedded().expect("embedded asset is valid");
        assert!(catalog.items().len() > 1000);
        assert!(catalog.groups().len() > 100);
        assert!(catalog.creative().len() > 1000);
        assert!(catalog
            .items()
            .iter()
            .any(|item| item.name == "minecraft:stone"));
    }

    #[test]
    fn creative_ids_are_one_based_contiguous_and_blocks_carry_runtime_hashes() {
        let catalog = Catalog::embedded().expect("embedded asset is valid");
        for (pos, entry) in catalog.creative().iter().enumerate() {
            assert_eq!(entry.creative_item_network_id, (pos + 1) as u32);
            assert_eq!(entry.item.count, 1);
            assert!(
                entry.item.extra_data.len() >= 10,
                "non-empty items carry at least the 10-byte itemUserData trailer"
            );
        }
        assert!(catalog.creative().iter().any(|e| e.item.extra_data.len() == 10));
        assert!(catalog.creative().iter().any(|e| e.item.extra_data.len() == 18));
        assert!(catalog.creative().iter().any(|e| e.item.block_runtime_id != 0));
        assert!(catalog.creative().iter().any(|e| e.item.block_runtime_id == 0));

        let first = catalog.creative_item(1).expect("creative id 1");
        assert_eq!(first.creative_item_network_id, 1);
        assert!(catalog.creative_item(0).is_none());
        let out_of_range = u32::try_from(catalog.creative().len() + 1).expect("fits u32");
        assert!(catalog.creative_item(out_of_range).is_none());
    }
}
