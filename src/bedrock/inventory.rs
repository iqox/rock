use thiserror::Error;

use crate::bedrock::catalog::Catalog;
use crate::bedrock::item::{ItemStack, NetworkStackId};
use crate::world::BlockId;

pub const MAIN_SLOTS: usize = 36;
pub const ARMOR_SLOTS: usize = 4;
pub const HOTBAR_SLOTS: usize = 9;
pub const MAX_STACK_COUNT: u8 = 64;
pub const CREATED_OUTPUT_SLOT: u8 = 50;
const MAX_PREDICTIONS: usize = 128;
const MAX_UPDATES_PER_REQUEST: usize = 128;

/// Exact Bedrock `FullContainerName.container_id` values (off-by-one trap: barrel 58).
pub const CONTAINER_ARMOR: u8 = 6;
pub const CONTAINER_COMBINED_HOTBAR_AND_INVENTORY: u8 = 12;
pub const CONTAINER_HOTBAR: u8 = 28;
pub const CONTAINER_INVENTORY: u8 = 29;
pub const CONTAINER_OFFHAND: u8 = 34;
pub const CONTAINER_CURSOR: u8 = 59;
pub const CONTAINER_CREATED_OUTPUT: u8 = 60;

#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum InventoryError {
    #[error("invalid container {container} or slot {slot}")]
    InvalidSlot { container: u8, slot: u8 },
    #[error("stack network id mismatch: expected {expected}, got {got}")]
    NetIdMismatch { expected: i32, got: i32 },
    #[error("source slot is empty")]
    EmptySource,
    #[error("stacks cannot be combined")]
    IncompatibleStack,
    #[error("transfer of {requested} exceeds stack limit {max}")]
    CountLimit { requested: u8, max: u8 },
    #[error("client prediction id {request_id} is unknown")]
    UnknownPrediction { request_id: i32 },
    #[error("too many pending client predictions or slot updates")]
    Overflow,
    #[error("action requires {0}, which rock does not implement yet")]
    Unsupported(&'static str),
    #[error("creative craft requires creative mode")]
    NotCreative,
    #[error("creative item {creative_id} does not exist")]
    CreativeItemRange { creative_id: u32 },
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ContainerKind {
    Armor,
    CombinedHotbarAndInventory,
    Hotbar,
    Inventory,
    Offhand,
    Cursor,
    CreatedOutput,
}

impl ContainerKind {
    #[must_use]
    pub const fn from_wire(raw: u8) -> Option<Self> {
        match raw {
            CONTAINER_ARMOR => Some(Self::Armor),
            CONTAINER_COMBINED_HOTBAR_AND_INVENTORY => Some(Self::CombinedHotbarAndInventory),
            CONTAINER_HOTBAR => Some(Self::Hotbar),
            CONTAINER_INVENTORY => Some(Self::Inventory),
            CONTAINER_OFFHAND => Some(Self::Offhand),
            CONTAINER_CURSOR => Some(Self::Cursor),
            CONTAINER_CREATED_OUTPUT => Some(Self::CreatedOutput),
            _ => None,
        }
    }

    #[must_use]
    pub const fn wire(self) -> u8 {
        match self {
            Self::Armor => CONTAINER_ARMOR,
            Self::CombinedHotbarAndInventory => CONTAINER_COMBINED_HOTBAR_AND_INVENTORY,
            Self::Hotbar => CONTAINER_HOTBAR,
            Self::Inventory => CONTAINER_INVENTORY,
            Self::Offhand => CONTAINER_OFFHAND,
            Self::Cursor => CONTAINER_CURSOR,
            Self::CreatedOutput => CONTAINER_CREATED_OUTPUT,
        }
    }
}

/// Wire `FullContainerName`; player containers carry no dynamic id.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct FullContainerName {
    pub kind: ContainerKind,
    pub dynamic_id: Option<u32>,
}

impl FullContainerName {
    #[must_use]
    pub const fn new(kind: ContainerKind) -> Self {
        Self {
            kind,
            dynamic_id: None,
        }
    }
}

/// Client-sent slot pointer inside a stack request action.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SlotRef {
    pub container: FullContainerName,
    pub slot: u8,
    pub stack_network_id: i32,
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub enum StackRequestAction {
    Take {
        count: u8,
        source: SlotRef,
        destination: SlotRef,
    },
    Place {
        count: u8,
        source: SlotRef,
        destination: SlotRef,
    },
    Swap {
        source: SlotRef,
        destination: SlotRef,
    },
    Drop {
        count: u8,
        source: SlotRef,
        randomly: bool,
    },
    Destroy {
        count: u8,
        source: SlotRef,
    },
    Consume {
        count: u8,
        source: SlotRef,
    },
    Create {
        results_slot: u8,
    },
    MineBlock {
        hotbar_slot: i32,
        predicted_durability: i32,
        stack_network_id: i32,
    },
    CraftRecipe {
        recipe_network_id: u32,
        number_of_crafts: u8,
    },
    CraftCreative {
        creative_item_network_id: u32,
        number_of_crafts: u8,
    },
    CraftResultsDeprecated,
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct StackRequestEntry {
    pub request_id: i32,
    pub actions: Vec<StackRequestAction>,
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct SlotUpdate {
    pub container: FullContainerName,
    pub slot: u8,
    pub item: ItemStack,
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct ContainerUpdates {
    pub container: FullContainerName,
    pub slots: Vec<SlotUpdate>,
}

/// Groups slot updates by container preserving first-seen order.
#[must_use]
pub fn group_by_container(updates: &[SlotUpdate]) -> Vec<ContainerUpdates> {
    let mut groups: Vec<ContainerUpdates> = Vec::new();
    for update in updates {
        match groups.last_mut() {
            Some(group) if group.container == update.container => {
                group.slots.push(update.clone());
            }
            _ => groups.push(ContainerUpdates {
                container: update.container,
                slots: vec![update.clone()],
            }),
        }
    }
    groups
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum Cell {
    Main(usize),
    Armor(usize),
    Offhand,
    Cursor,
    CreatedOutput,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct Prediction {
    request_id: i32,
    container: ContainerKind,
    slot: u8,
    net_id: i32,
}

/// Player inventory state (36 main + 4 armor + offhand + cursor + created output).
///
/// `apply_request` is ACID: a rejected entry leaves the inventory untouched, and the
/// caller serializes response entries from the returned [`SlotUpdate`]s.
#[derive(Clone)]
pub struct Inventory {
    main: [ItemStack; MAIN_SLOTS],
    armor: [ItemStack; ARMOR_SLOTS],
    offhand: ItemStack,
    cursor: ItemStack,
    created_output: ItemStack,
    held_slot: u8,
    opened: bool,
    next_net_id: i32,
    predictions: Vec<Prediction>,
}

impl Default for Inventory {
    fn default() -> Self {
        Self::new()
    }
}

impl Inventory {
    #[must_use]
    pub fn new() -> Self {
        Self {
            main: std::array::from_fn(|_| ItemStack::empty()),
            armor: std::array::from_fn(|_| ItemStack::empty()),
            offhand: ItemStack::empty(),
            cursor: ItemStack::empty(),
            created_output: ItemStack::empty(),
            held_slot: 0,
            opened: false,
            next_net_id: 1,
            predictions: Vec::new(),
        }
    }

    #[must_use]
    pub const fn held_slot(&self) -> u8 {
        self.held_slot
    }

    #[must_use]
    pub const fn main(&self) -> &[ItemStack; MAIN_SLOTS] {
        &self.main
    }

    #[must_use]
    pub fn held_item(&self) -> &ItemStack {
        &self.main[self.held_slot as usize]
    }

    #[must_use]
    pub const fn armor(&self) -> &[ItemStack; ARMOR_SLOTS] {
        &self.armor
    }

    #[must_use]
    pub const fn offhand(&self) -> &ItemStack {
        &self.offhand
    }

    pub fn set_opened(&mut self, opened: bool) {
        self.opened = opened;
    }

    #[must_use]
    pub const fn is_opened(&self) -> bool {
        self.opened
    }

    /// Switches the hotbar selection; the client may only pick 0..9.
    pub fn select_hotbar(&mut self, slot: u8) -> Result<(), InventoryError> {
        if usize::from(slot) >= HOTBAR_SLOTS {
            return Err(InventoryError::InvalidSlot {
                container: CONTAINER_HOTBAR,
                slot,
            });
        }
        self.held_slot = slot;
        Ok(())
    }

    /// Consumes one unit of the held stack (survival placement). Returns whether the
    /// held slot changed.
    pub fn consume_held(&mut self) -> bool {
        let cell = Cell::Main(self.held_slot as usize);
        let held = self.get(cell).clone();
        let Some(count) = held.count().checked_sub(1) else {
            return false;
        };
        let rest = if count == 0 {
            ItemStack::empty()
        } else {
            held.with_count(count as u8).unwrap_or(ItemStack::empty())
        };
        *self.get_mut(cell) = rest;
        true
    }

    /// Applies one decoded stack request. Mutations are staged and committed only when
    /// every action validates; errors leave the inventory untouched.
    pub fn apply_request(
        &mut self,
        catalog: &Catalog,
        entry: &StackRequestEntry,
        creative: bool,
    ) -> Result<Vec<SlotUpdate>, InventoryError> {
        let mut staged = self.clone();
        let updates = staged.process(catalog, entry, creative)?;
        *self = staged;
        Ok(updates)
    }

    fn process(
        &mut self,
        catalog: &Catalog,
        entry: &StackRequestEntry,
        creative: bool,
    ) -> Result<Vec<SlotUpdate>, InventoryError> {
        let mut updates = Vec::new();
        for action in &entry.actions {
            self.apply_action(catalog, entry.request_id, action, creative, &mut updates)?;
            if updates.len() > MAX_UPDATES_PER_REQUEST || self.predictions.len() > MAX_PREDICTIONS
            {
                return Err(InventoryError::Overflow);
            }
        }
        Ok(updates)
    }

    fn apply_action(
        &mut self,
        catalog: &Catalog,
        request_id: i32,
        action: &StackRequestAction,
        creative: bool,
        updates: &mut Vec<SlotUpdate>,
    ) -> Result<(), InventoryError> {
        match action {
            StackRequestAction::Take {
                count,
                source,
                destination,
            }
            | StackRequestAction::Place {
                count,
                source,
                destination,
            } => {
                if *count == 0 {
                    return Err(InventoryError::CountLimit {
                        requested: 0,
                        max: MAX_STACK_COUNT,
                    });
                }
                self.transfer(*count, source, destination, request_id, updates)
            }
            StackRequestAction::Swap {
                source,
                destination,
            } => self.swap(source, destination, updates),
            StackRequestAction::Destroy { count, source }
            | StackRequestAction::Consume { count, source } => {
                if *count == 0 {
                    return Err(InventoryError::CountLimit {
                        requested: 0,
                        max: MAX_STACK_COUNT,
                    });
                }
                self.consume_slot(*count, source, updates)
            }
            StackRequestAction::Drop { .. } => {
                Err(InventoryError::Unsupported("item entities"))
            }
            StackRequestAction::Create { .. } => Err(InventoryError::Unsupported("crafting results")),
            StackRequestAction::CraftRecipe { .. } => {
                Err(InventoryError::Unsupported("crafting recipes"))
            }
            StackRequestAction::MineBlock { .. } | StackRequestAction::CraftResultsDeprecated => Ok(()),
            StackRequestAction::CraftCreative {
                creative_item_network_id,
                ..
            } => self.craft_creative(
                catalog,
                *creative_item_network_id,
                request_id,
                creative,
                updates,
            ),
        }
    }

    fn transfer(
        &mut self,
        count: u8,
        source: &SlotRef,
        destination: &SlotRef,
        request_id: i32,
        updates: &mut Vec<SlotUpdate>,
    ) -> Result<(), InventoryError> {
        let src_cell = self.resolve_cell(source)?;
        let dst_cell = self.resolve_cell(destination)?;
        self.check_ref(source, src_cell)?;
        self.check_ref(destination, dst_cell)?;

        let src = self.get(src_cell).clone();
        let ItemStack::Stack { count: have, .. } = &src else {
            return Err(InventoryError::EmptySource);
        };
        if u16::from(count) > u16::from(have.get()) {
            return Err(InventoryError::CountLimit {
                requested: count,
                max: have.get(),
            });
        }

        let dst = self.get(dst_cell).clone();
        let moved = match &dst {
            ItemStack::Empty => {
                let mut stack = src
                    .with_count(count)
                    .ok_or(InventoryError::EmptySource)?;
                let net_id = self.alloc_net_id();
                stack.set_net_id(NetworkStackId::new(net_id).ok_or(InventoryError::Overflow)?);
                self.record(
                    request_id,
                    destination.container.kind,
                    destination.slot,
                    net_id,
                );
                stack
            }
            ItemStack::Stack { count: filled, .. } => {
                if !src.can_stack_with(&dst) {
                    return Err(InventoryError::IncompatibleStack);
                }
                let capacity = MAX_STACK_COUNT.saturating_sub(filled.get());
                if count > capacity {
                    return Err(InventoryError::CountLimit {
                        requested: count,
                        max: MAX_STACK_COUNT,
                    });
                }
                dst.with_count(filled.get() + count)
                    .ok_or(InventoryError::Overflow)?
            }
        };

        let remaining = have.get() - count;
        let src_after = if remaining == 0 {
            ItemStack::empty()
        } else {
            src.with_count(remaining).ok_or(InventoryError::Overflow)?
        };
        *self.get_mut(src_cell) = src_after;
        *self.get_mut(dst_cell) = moved;
        self.push_update(source, src_cell, updates);
        self.push_update(destination, dst_cell, updates);
        Ok(())
    }

    fn swap(
        &mut self,
        source: &SlotRef,
        destination: &SlotRef,
        updates: &mut Vec<SlotUpdate>,
    ) -> Result<(), InventoryError> {
        let src_cell = self.resolve_cell(source)?;
        let dst_cell = self.resolve_cell(destination)?;
        self.check_ref(source, src_cell)?;
        self.check_ref(destination, dst_cell)?;

        let src = self.get(src_cell).clone();
        let dst = self.get(dst_cell).clone();
        *self.get_mut(src_cell) = dst;
        *self.get_mut(dst_cell) = src;
        self.push_update(source, src_cell, updates);
        self.push_update(destination, dst_cell, updates);
        Ok(())
    }

    fn consume_slot(
        &mut self,
        count: u8,
        source: &SlotRef,
        updates: &mut Vec<SlotUpdate>,
    ) -> Result<(), InventoryError> {
        let src_cell = self.resolve_cell(source)?;
        self.check_ref(source, src_cell)?;
        let src = self.get(src_cell).clone();
        let ItemStack::Stack { count: have, .. } = &src else {
            return Err(InventoryError::EmptySource);
        };
        if count > have.get() {
            return Err(InventoryError::CountLimit {
                requested: count,
                max: have.get(),
            });
        }
        let remaining = have.get() - count;
        let src_after = if remaining == 0 {
            ItemStack::empty()
        } else {
            src.with_count(remaining).ok_or(InventoryError::Overflow)?
        };
        *self.get_mut(src_cell) = src_after;
        self.push_update(source, src_cell, updates);
        Ok(())
    }

    fn craft_creative(
        &mut self,
        catalog: &Catalog,
        creative_item_network_id: u32,
        request_id: i32,
        creative: bool,
        updates: &mut Vec<SlotUpdate>,
    ) -> Result<(), InventoryError> {
        if !creative {
            return Err(InventoryError::NotCreative);
        }
        let entry = catalog
            .creative_item(creative_item_network_id)
            .ok_or(InventoryError::CreativeItemRange {
                creative_id: creative_item_network_id,
            })?;
        let block = u32::try_from(entry.item.block_runtime_id)
            .ok()
            .filter(|&rt| rt != 0)
            .map(BlockId);
        let mut stack = ItemStack::new(
            entry.item.network_id,
            MAX_STACK_COUNT,
            entry.item.metadata,
            block,
            bytes::Bytes::from_static(entry.item.extra_data),
        )
        .ok_or(InventoryError::CreativeItemRange {
            creative_id: creative_item_network_id,
        })?;
        let net_id = self.alloc_net_id();
        stack.set_net_id(NetworkStackId::new(net_id).ok_or(InventoryError::Overflow)?);
        self.created_output = stack.clone();
        self.record(
            request_id,
            ContainerKind::CreatedOutput,
            CREATED_OUTPUT_SLOT,
            net_id,
        );
        updates.push(SlotUpdate {
            container: FullContainerName::new(ContainerKind::CreatedOutput),
            slot: CREATED_OUTPUT_SLOT,
            item: stack,
        });
        Ok(())
    }

    fn resolve_cell(&self, r: &SlotRef) -> Result<Cell, InventoryError> {
        let slot = r.slot;
        match r.container.kind {
            ContainerKind::CombinedHotbarAndInventory
            | ContainerKind::Hotbar
            | ContainerKind::Inventory => {
                if usize::from(slot) >= MAIN_SLOTS {
                    return Err(InventoryError::InvalidSlot {
                        container: r.container.kind.wire(),
                        slot,
                    });
                }
                Ok(Cell::Main(slot as usize))
            }
            ContainerKind::Armor => {
                if usize::from(slot) >= ARMOR_SLOTS {
                    return Err(InventoryError::InvalidSlot {
                        container: CONTAINER_ARMOR,
                        slot,
                    });
                }
                Ok(Cell::Armor(slot as usize))
            }
            ContainerKind::Offhand => {
                if slot <= 1 {
                    Ok(Cell::Offhand)
                } else {
                    Err(InventoryError::InvalidSlot {
                        container: CONTAINER_OFFHAND,
                        slot,
                    })
                }
            }
            ContainerKind::Cursor => {
                if slot == 0 {
                    Ok(Cell::Cursor)
                } else {
                    Err(InventoryError::InvalidSlot {
                        container: CONTAINER_CURSOR,
                        slot,
                    })
                }
            }
            ContainerKind::CreatedOutput => {
                if slot == CREATED_OUTPUT_SLOT {
                    Ok(Cell::CreatedOutput)
                } else {
                    Err(InventoryError::InvalidSlot {
                        container: CONTAINER_CREATED_OUTPUT,
                        slot,
                    })
                }
            }
        }
    }

    /// Positive ids must match the server slot; negative ids are client predictions
    /// resolved against the slots this session produced earlier in the same packet.
    fn check_ref(&self, r: &SlotRef, cell: Cell) -> Result<(), InventoryError> {
        let server_id = self.get(cell).net_id().map_or(0, NetworkStackId::raw);
        let claimed = r.stack_network_id;
        if claimed >= 0 {
            if claimed != server_id {
                return Err(InventoryError::NetIdMismatch {
                    expected: server_id,
                    got: claimed,
                });
            }
            return Ok(());
        }
        let resolved = self
            .predictions
            .iter()
            .rev()
            .find(|p| {
                p.request_id == claimed
                    && p.container == r.container.kind
                    && p.slot == r.slot
            })
            .map(|p| p.net_id)
            .ok_or(InventoryError::UnknownPrediction {
                request_id: claimed,
            })?;
        if resolved != server_id {
            return Err(InventoryError::NetIdMismatch {
                expected: server_id,
                got: resolved,
            });
        }
        Ok(())
    }

    fn record(&mut self, request_id: i32, container: ContainerKind, slot: u8, net_id: i32) {
        self.predictions.push(Prediction {
            request_id,
            container,
            slot,
            net_id,
        });
    }

    fn alloc_net_id(&mut self) -> i32 {
        let id = self.next_net_id;
        self.next_net_id = self.next_net_id.checked_add(1).unwrap_or(1);
        id
    }

    fn get(&self, cell: Cell) -> &ItemStack {
        match cell {
            Cell::Main(idx) => &self.main[idx],
            Cell::Armor(idx) => &self.armor[idx],
            Cell::Offhand => &self.offhand,
            Cell::Cursor => &self.cursor,
            Cell::CreatedOutput => &self.created_output,
        }
    }

    fn get_mut(&mut self, cell: Cell) -> &mut ItemStack {
        match cell {
            Cell::Main(idx) => &mut self.main[idx],
            Cell::Armor(idx) => &mut self.armor[idx],
            Cell::Offhand => &mut self.offhand,
            Cell::Cursor => &mut self.cursor,
            Cell::CreatedOutput => &mut self.created_output,
        }
    }

    fn push_update(&mut self, r: &SlotRef, cell: Cell, updates: &mut Vec<SlotUpdate>) {
        updates.push(SlotUpdate {
            container: r.container,
            slot: r.slot,
            item: self.get(cell).clone(),
        });
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;
    use crate::bedrock::catalog::Catalog;

    const USER_DATA: &[u8] = &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    fn catalog() -> &'static Catalog {
        Catalog::embedded().expect("embedded asset is valid")
    }

    fn stack(id: i32, count: u8) -> ItemStack {
        ItemStack::new(id, count, 0, None, Bytes::from_static(USER_DATA)).expect("valid stack")
    }

    fn slot_ref(kind: ContainerKind, slot: u8, net_id: i32) -> SlotRef {
        SlotRef {
            container: FullContainerName::new(kind),
            slot,
            stack_network_id: net_id,
        }
    }

    fn seed_main(inv: &mut Inventory, idx: usize, item: ItemStack) -> i32 {
        let net_id = 1_000 + idx as i32;
        let mut item = item;
        item.set_net_id(NetworkStackId::new(net_id).expect("non-zero"));
        inv.main[idx] = item;
        net_id
    }

    #[test]
    fn take_moves_counts_between_slots_and_rejects_mismatched_ids() {
        let mut inv = Inventory::new();
        let net_id = seed_main(&mut inv, 0, stack(5, 64));

        let bad = inv.apply_request(
            catalog(),
            &StackRequestEntry {
                request_id: -1,
                actions: vec![StackRequestAction::Take {
                    count: 16,
                    source: slot_ref(ContainerKind::Hotbar, 0, net_id + 7),
                    destination: slot_ref(ContainerKind::Cursor, 0, 0),
                }],
            },
            false,
        );
        assert!(matches!(bad, Err(InventoryError::NetIdMismatch { .. })));

        let updates = inv
            .apply_request(
                catalog(),
                &StackRequestEntry {
                    request_id: -1,
                    actions: vec![StackRequestAction::Take {
                        count: 16,
                        source: slot_ref(ContainerKind::Hotbar, 0, net_id),
                        destination: slot_ref(ContainerKind::Cursor, 0, 0),
                    }],
                },
                false,
            )
            .expect("valid transfer");
        assert_eq!(inv.main[0].count(), 48);
        assert_eq!(inv.cursor.count(), 16);
        assert_eq!(updates.len(), 2);
        assert_eq!(updates[0].item.count(), 48);
        assert_eq!(updates[1].item.count(), 16);
        assert!(updates[1].item.net_id().is_some());
    }

    #[test]
    fn creative_craft_then_take_places_items_in_hotbar() {
        let mut inv = Inventory::new();
        let entry = StackRequestEntry {
            request_id: -7,
            actions: vec![
                StackRequestAction::CraftCreative {
                    creative_item_network_id: 1,
                    number_of_crafts: 1,
                },
                StackRequestAction::Take {
                    count: 64,
                    source: slot_ref(ContainerKind::CreatedOutput, CREATED_OUTPUT_SLOT, -7),
                    destination: slot_ref(ContainerKind::Hotbar, 2, 0),
                },
            ],
        };
        let updates = inv
            .apply_request(catalog(), &entry, true)
            .expect("creative craft flow");
        assert_eq!(inv.main[2].count(), 64);
        assert_eq!(inv.created_output, ItemStack::empty());
        assert_eq!(updates.len(), 3);
        assert_eq!(updates[0].container.kind, ContainerKind::CreatedOutput);
        assert_eq!(updates[0].slot, CREATED_OUTPUT_SLOT);
        assert_eq!(updates[0].item.count(), 64);
        assert_eq!(updates[1].container.kind, ContainerKind::CreatedOutput);
        assert_eq!(updates[1].item, ItemStack::empty());
        assert_eq!(updates[2].container.kind, ContainerKind::Hotbar);
        assert_eq!(updates[2].item.count(), 64);
        assert!(updates[2].item.net_id().is_some());
    }

    #[test]
    fn survival_only_craft_and_out_of_range_creative_ids_reject() {
        let mut inv = Inventory::new();
        let entry = StackRequestEntry {
            request_id: -1,
            actions: vec![StackRequestAction::CraftCreative {
                creative_item_network_id: 1,
                number_of_crafts: 1,
            }],
        };
        assert!(matches!(
            inv.apply_request(catalog(), &entry, false),
            Err(InventoryError::NotCreative)
        ));

        let out_of_range = StackRequestEntry {
            request_id: -2,
            actions: vec![StackRequestAction::CraftCreative {
                creative_item_network_id: 99_999,
                number_of_crafts: 1,
            }],
        };
        assert!(matches!(
            inv.apply_request(catalog(), &out_of_range, true),
            Err(InventoryError::CreativeItemRange { .. })
        ));
    }

    #[test]
    fn rejected_entries_leave_the_inventory_untouched() {
        let mut inv = Inventory::new();
        seed_main(&mut inv, 0, stack(5, 64));
        let entry = StackRequestEntry {
            request_id: -3,
            actions: vec![
                StackRequestAction::Take {
                    count: 10,
                    source: slot_ref(ContainerKind::Hotbar, 0, 0),
                    destination: slot_ref(ContainerKind::Cursor, 0, 0),
                },
                StackRequestAction::Swap {
                    source: slot_ref(ContainerKind::Hotbar, 0, 0),
                    destination: slot_ref(ContainerKind::Hotbar, 200, 0),
                },
            ],
        };
        assert!(inv.apply_request(catalog(), &entry, false).is_err());
        assert_eq!(inv.main[0].count(), 64);
        assert_eq!(inv.cursor, ItemStack::empty());
    }

    #[test]
    fn consume_held_decrements_and_empties_the_selected_slot() {
        let mut inv = Inventory::new();
        inv.main[4] = stack(745, 2);
        inv.select_hotbar(4).expect("hotbar slot");
        assert!(inv.consume_held());
        assert_eq!(inv.main[4].count(), 1);
        assert!(inv.consume_held());
        assert_eq!(inv.main[4], ItemStack::empty());
        assert!(!inv.consume_held());
        assert!(inv.select_hotbar(9).is_err());
    }

    #[test]
    fn group_by_container_keeps_first_seen_order() {
        let updates = vec![
            SlotUpdate {
                container: FullContainerName::new(ContainerKind::CreatedOutput),
                slot: CREATED_OUTPUT_SLOT,
                item: stack(1, 64),
            },
            SlotUpdate {
                container: FullContainerName::new(ContainerKind::Hotbar),
                slot: 2,
                item: stack(1, 64),
            },
        ];
        let groups = group_by_container(&updates);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].container.kind, ContainerKind::CreatedOutput);
        assert_eq!(groups[1].container.kind, ContainerKind::Hotbar);
    }
}
