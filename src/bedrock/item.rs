use std::num::{NonZeroI16, NonZeroI32, NonZeroU8};

use bytes::{BufMut, Bytes, BytesMut};

use crate::wire::{Reader, WireError, write_var_i32, write_var_u32};
use crate::world::BlockId;

/// Bedrock item runtime id; zero marks an empty slot and is unrepresentable here.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct ItemId(NonZeroI16);

impl ItemId {
    #[must_use]
    pub fn new(raw: i32) -> Option<Self> {
        let id = i16::try_from(raw).ok()?;
        NonZeroI16::new(id).map(Self)
    }

    #[must_use]
    pub const fn raw(self) -> i16 {
        self.0.get()
    }
}

/// Server-assigned or client-predicted `stack_network_id`.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct NetworkStackId(NonZeroI32);

impl NetworkStackId {
    #[must_use]
    pub fn new(raw: i32) -> Option<Self> {
        NonZeroI32::new(raw).map(Self)
    }

    #[must_use]
    pub const fn raw(self) -> i32 {
        self.0.get()
    }
}

/// A slot's contents; `Empty` cannot carry an id, count, or user data.
#[derive(Clone, Eq, PartialEq, Debug)]
pub enum ItemStack {
    Empty,
    Stack {
        id: ItemId,
        count: NonZeroU8,
        meta: u32,
        block: Option<BlockId>,
        net_id: Option<NetworkStackId>,
        user_data: Bytes,
    },
}

impl ItemStack {
    /// Builds a non-empty stack; `None` means the inputs describe an empty slot.
    #[must_use]
    pub fn new(
        id: i32,
        count: u8,
        meta: u32,
        block: Option<BlockId>,
        user_data: Bytes,
    ) -> Option<Self> {
        let id = ItemId::new(id)?;
        let count = NonZeroU8::new(count)?;
        Some(Self::Stack {
            id,
            count,
            meta,
            block,
            net_id: None,
            user_data,
        })
    }

    #[must_use]
    pub const fn empty() -> Self {
        Self::Empty
    }

    #[must_use]
    pub const fn count(&self) -> u16 {
        match self {
            Self::Empty => 0,
            Self::Stack { count, .. } => count.get() as u16,
        }
    }

    #[must_use]
    pub const fn block(&self) -> Option<BlockId> {
        match self {
            Self::Empty => None,
            Self::Stack { block, .. } => *block,
        }
    }

    #[must_use]
    pub const fn net_id(&self) -> Option<NetworkStackId> {
        match self {
            Self::Empty => None,
            Self::Stack { net_id, .. } => *net_id,
        }
    }

    pub fn set_net_id(&mut self, net_id: NetworkStackId) {
        if let Self::Stack { net_id: slot, .. } = self {
            *slot = Some(net_id);
        }
    }

    /// Same item identity, ignoring counts and network ids.
    #[must_use]
    pub fn can_stack_with(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Stack {
                    id: a,
                    meta: am,
                    block: ab,
                    user_data: au,
                    ..
                },
                Self::Stack {
                    id: b,
                    meta: bm,
                    block: bb,
                    user_data: bu,
                    ..
                },
            ) => a == b && am == bm && ab == bb && au == bu,
            _ => false,
        }
    }

    /// Same stack with a different count; `None` when the count reaches zero.
    #[must_use]
    pub fn with_count(&self, count: u8) -> Option<Self> {
        match self {
            Self::Empty => None,
            Self::Stack {
                id,
                meta,
                block,
                net_id,
                user_data,
                ..
            } => Some(Self::Stack {
                id: *id,
                count: NonZeroU8::new(count)?,
                meta: *meta,
                block: *block,
                net_id: *net_id,
                user_data: user_data.clone(),
            }),
        }
    }
}

/// Writes wire `protocol.ItemInstance`: every field is unconditional, even for empty
/// stacks, and non-empty stacks carry the precomputed `itemUserData` trailer (10 or 18
/// bytes) baked into the catalog.
pub fn write_item_instance(stack: &ItemStack, dst: &mut BytesMut) {
    match stack {
        ItemStack::Empty => {
            dst.put_i16_le(0);
            dst.put_u16_le(0);
            write_var_u32(dst, 0);
            dst.put_u8(0);
            write_var_u32(dst, 0);
            write_var_u32(dst, 0);
        }
        ItemStack::Stack {
            id,
            count,
            meta,
            block,
            net_id,
            user_data,
        } => {
            dst.put_i16_le(id.raw());
            dst.put_u16_le(u16::from(count.get()));
            write_var_u32(dst, *meta);
            match net_id {
                Some(net) => {
                    dst.put_u8(1);
                    write_var_i32(dst, net.raw());
                }
                None => dst.put_u8(0),
            }
            write_var_u32(dst, block.map_or(0, |b| b.0));
            write_var_u32(dst, u32::try_from(user_data.len()).unwrap_or(u32::MAX));
            dst.put_slice(user_data);
        }
    }
}

/// Raw fields of a client-sent `ItemInstance`; extra/user-data bytes are validated but
/// never trusted.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct WireItem {
    pub network_id: i32,
    pub count: u16,
    pub metadata: u32,
    pub stack_network_id: i32,
    pub block_runtime_id: u32,
}

pub fn read_wire_item(r: &mut Reader<'_>, max_extra: usize) -> Result<WireItem, WireError> {
    let network_id = i32::from(r.read_i16_le()?);
    let count = r.read_u16_le()?;
    let metadata = r.read_var_u32()?;
    let stack_network_id = if r.read_bool()? { r.read_var_i32()? } else { 0 };
    let block_runtime_id = r.read_var_u32()?;
    let _extra = r.read_bytes_var_u32(max_extra)?;
    Ok(WireItem {
        network_id,
        count,
        metadata,
        stack_network_id,
        block_runtime_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_USER_DATA: &[u8] = &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    #[test]
    fn new_rejects_zero_id_and_zero_count() {
        assert!(ItemStack::new(0, 1, 0, None, Bytes::new()).is_none());
        assert!(ItemStack::new(1, 0, 0, None, Bytes::new()).is_none());
        assert!(ItemStack::new(1, 1, 0, None, Bytes::new()).is_some());
    }

    #[test]
    fn item_instance_roundtrip_keeps_unconditional_wire_fields() {
        let mut buf = BytesMut::new();
        write_item_instance(&ItemStack::empty(), &mut buf);
        let mut r = Reader::new(&buf);
        assert_eq!(r.read_i16_le().expect("id"), 0);
        assert_eq!(r.read_u16_le().expect("count"), 0);
        assert_eq!(r.read_var_u32().expect("meta"), 0);
        assert!(!r.read_bool().expect("has_net"));
        assert_eq!(r.read_var_u32().expect("block"), 0);
        assert_eq!(r.read_var_u32().expect("extra len"), 0);
        assert!(r.is_empty());

        let stack = ItemStack::new(745, 64, 3, Some(BlockId(4242)), Bytes::from_static(SAMPLE_USER_DATA))
            .expect("valid stack");
        buf.clear();
        write_item_instance(&stack, &mut buf);
        let wire = read_wire_item(&mut Reader::new(&buf), 1024).expect("decodes");
        assert_eq!(wire.network_id, 745);
        assert_eq!(wire.count, 64);
        assert_eq!(wire.metadata, 3);
        assert_eq!(wire.stack_network_id, 0);
        assert_eq!(wire.block_runtime_id, 4242);
    }

    #[test]
    fn with_count_drops_to_none_at_zero_and_keeps_identity() {
        let stack =
            ItemStack::new(5, 2, 0, None, Bytes::from_static(SAMPLE_USER_DATA)).expect("valid");
        let one = stack.with_count(1).expect("one left");
        assert_eq!(one.count(), 1);
        assert!(one.can_stack_with(&stack));
        assert!(stack.with_count(0).is_none());
    }
}
