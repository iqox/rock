use std::collections::BTreeMap;

use bytes::{BufMut, Bytes, BytesMut};

use crate::bedrock::catalog::Catalog;
use crate::bedrock::inventory::{
    ContainerUpdates, FullContainerName, SlotRef, StackRequestAction, StackRequestEntry,
};
use crate::bedrock::item::{ItemStack, read_wire_item, write_item_instance};
use crate::bedrock::nbt::{NbtEncoding, NbtTag, encode_root};
use crate::bedrock::{BEDROCK_VERSION, BedrockError, PacketHeader, packet_id};
use crate::wire::{
    Reader, write_bedrock_uuid, write_string_var_u32, write_var_i32, write_var_i64, write_var_u32,
    write_var_u64,
};
use crate::world::{BlockId, BlockPos};

const MAX_STR: usize = 65_535;
const MAX_LOGIN_BLOB: usize = 4 * 1024 * 1024;
const MAX_INPUT_FLAGS: usize = 66;
const MAX_BLOCK_ACTIONS: usize = 64;
const MAX_TX_ACTIONS: usize = 256;
const MAX_ITEM_EXTRA: usize = 64 * 1024;
const MAX_STACK_REQUESTS: usize = 64;
const MAX_STACK_ACTIONS: usize = 64;
const MAX_FILTER_STRINGS: usize = 16;
const MAX_FILTER_STR: usize = 256;

pub const PLAY_STATUS_LOGIN_SUCCESS: i32 = 0;
pub const PLAY_STATUS_PLAYER_SPAWN: i32 = 3;

pub const PACK_REFUSED: u32 = 0;
pub const PACK_SEND_PACKS: u32 = 1;
pub const PACK_ALL_DOWNLOADED: u32 = 2;
pub const PACK_COMPLETED: u32 = 3;

pub const INPUT_FLAG_START_FLYING: i32 = 51;
pub const INPUT_FLAG_STOP_FLYING: i32 = 52;

pub const INTERACT_OPEN_INVENTORY: u8 = 6;
pub const CONTAINER_TYPE_INVENTORY: u8 = 0xff;
pub const WINDOW_INVENTORY: u8 = 0;
pub const WINDOW_OFFHAND: u8 = 119;
pub const WINDOW_ARMOR: u8 = 120;

pub const STACK_RESPONSE_STATUS_OK: u8 = 0;
pub const STACK_RESPONSE_STATUS_ERROR: u8 = 1;

const ABILITY_BASE: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5);
const ABILITY_ALL_MASK: u32 = (1 << 20) - 1;

pub enum ClientPacket {
    RequestNetworkSettings {
        protocol: i32,
    },
    Login {
        protocol: i32,
        payload: Bytes,
    },
    ClientToServerHandshake,
    ResourcePackClientResponse {
        status: u32,
    },
    RequestChunkRadius {
        radius: i32,
    },
    SetLocalPlayerAsInitialised,
    PlayerAuthInput {
        pitch: f32,
        yaw: f32,
        position: [f32; 3],
        input_flags: Vec<i32>,
        block_breaks: Vec<BlockPos>,
        place_attempt: Option<(BlockPos, u8, BlockId)>,
    },
    PlaceBlock {
        clicked_pos: BlockPos,
        face: u8,
        held_block: BlockId,
    },
    Interact {
        action_type: u8,
    },
    ContainerClose {
        window_id: u8,
    },
    MobEquipment {
        hotbar_slot: u8,
        window_id: u8,
    },
    ItemStackRequest {
        entries: Vec<StackRequestEntry>,
    },
    Animate {
        action_type: u8,
    },
    TextChat {
        message: String,
    },
    Ignored,
}

pub fn decode_client_packet(raw: &[u8]) -> Result<ClientPacket, BedrockError> {
    let mut r = Reader::new(raw);
    let header = PacketHeader::decode(&mut r)?;
    match header.id {
        packet_id::REQUEST_NETWORK_SETTINGS => {
            let protocol = r.read_i32_be()?;
            Ok(ClientPacket::RequestNetworkSettings { protocol })
        }
        packet_id::LOGIN => {
            let protocol = r.read_i32_be()?;
            let len = r.read_var_u32()? as usize;
            if len > MAX_LOGIN_BLOB {
                return Err(BedrockError::BatchLimitExceeded);
            }
            let payload = Bytes::copy_from_slice(r.take(len)?);
            Ok(ClientPacket::Login { protocol, payload })
        }
        packet_id::CLIENT_TO_SERVER_HANDSHAKE => Ok(ClientPacket::ClientToServerHandshake),
        packet_id::RESOURCE_PACK_CLIENT_RESPONSE => {
            let status = r.read_var_u32()?;
            let _str_status = r.read_string_var_u32(64)?;
            Ok(ClientPacket::ResourcePackClientResponse { status })
        }
        packet_id::REQUEST_CHUNK_RADIUS => {
            let radius = r.read_var_i32()?;
            let _max = r.read_u8()?;
            Ok(ClientPacket::RequestChunkRadius { radius })
        }
        packet_id::SET_LOCAL_PLAYER_AS_INITIALISED => {
            let _runtime_id = r.read_var_u64()?;
            Ok(ClientPacket::SetLocalPlayerAsInitialised)
        }
        packet_id::ANIMATE => {
            let action_type = r.read_u8()?;
            Ok(ClientPacket::Animate { action_type })
        }
        packet_id::INVENTORY_TRANSACTION => {
            match read_use_item_interaction(&mut r, true)? {
                Some((clicked_pos, face, held_block)) => Ok(ClientPacket::PlaceBlock {
                    clicked_pos,
                    face,
                    held_block,
                }),
                None => Ok(ClientPacket::Ignored),
            }
        }
        packet_id::PLAYER_AUTH_INPUT => decode_player_auth_input(&mut r),
        packet_id::INTERACT => {
            let action_type = r.read_u8()?;
            let _target = r.read_var_u64()?;
            if r.read_bool()? {
                let _x = r.read_f32_le()?;
                let _y = r.read_f32_le()?;
                let _z = r.read_f32_le()?;
            }
            Ok(ClientPacket::Interact { action_type })
        }
        packet_id::CONTAINER_CLOSE => {
            let window_id = r.read_u8()?;
            let _container_type = r.read_u8()?;
            let _server_side = r.read_bool()?;
            Ok(ClientPacket::ContainerClose { window_id })
        }
        packet_id::MOB_EQUIPMENT => {
            let _entity = r.read_var_u64()?;
            let _item = read_wire_item(&mut r, MAX_ITEM_EXTRA)?;
            let _inventory_slot = r.read_u8()?;
            let hotbar_slot = r.read_u8()?;
            let window_id = r.read_u8()?;
            Ok(ClientPacket::MobEquipment {
                hotbar_slot,
                window_id,
            })
        }
        packet_id::ITEM_STACK_REQUEST => decode_item_stack_request(&mut r),
        packet_id::TEXT => {
            let _needs_tr = r.read_bool()?;
            let _category = r.read_u8()?;
            let text_type = r.read_u8()?;
            if text_type == 1 {
                let _src = r.read_string_var_u32(MAX_STR)?;
            }
            let message = r.read_string_var_u32(MAX_STR)?.to_owned();
            Ok(ClientPacket::TextChat { message })
        }
        _ => Ok(ClientPacket::Ignored),
    }
}

fn decode_player_auth_input(r: &mut Reader<'_>) -> Result<ClientPacket, BedrockError> {
    let pitch = r.read_f32_le()?;
    let yaw = r.read_f32_le()?;
    let px = r.read_f32_le()?;
    let py = r.read_f32_le()?;
    let pz = r.read_f32_le()?;
    let _move_x = r.read_f32_le()?;
    let _move_z = r.read_f32_le()?;
    let _head_yaw = r.read_f32_le()?;

    let flag_count = r.read_var_u32()? as usize;
    if flag_count > MAX_INPUT_FLAGS {
        return Err(BedrockError::MalformedPacket("too many input flags"));
    }
    let mut input_flags = Vec::with_capacity(flag_count);
    for _ in 0..flag_count {
        input_flags.push(r.read_var_i32()?);
    }

    let _input_mode = r.read_var_u32()?;
    let _play_mode = r.read_var_u32()?;
    let _interaction_model = r.read_var_i32()?;
    let _interact_pitch = r.read_f32_le()?;
    let _interact_yaw = r.read_f32_le()?;
    let _tick = r.read_var_u64()?;
    let _dx = r.read_f32_le()?;
    let _dy = r.read_f32_le()?;
    let _dz = r.read_f32_le()?;

    let place_attempt = if !r.is_empty() && r.read_bool()? {
        read_use_item_interaction(r, false)?
    } else {
        None
    };

    let has_item_stack_req = !r.is_empty() && r.read_bool()?;
    let mut block_breaks = Vec::new();
    if !has_item_stack_req && !r.is_empty() && r.read_bool()? {
        let count = r.read_var_u32()? as usize;
        if count > MAX_BLOCK_ACTIONS {
            return Err(BedrockError::MalformedPacket("too many block actions"));
        }
        for _ in 0..count {
            let action = r.read_var_i32()?;
            let bx = r.read_var_i32()?;
            let by = r.read_var_i32()?;
            let bz = r.read_var_i32()?;
            let _face = r.read_var_i32()?;
            // Action 26 = PredictDestroyBlock, 2 = StopBreak
            if action == 26 || action == 2 {
                block_breaks.push(BlockPos::new(bx, by, bz));
            }
        }
    }

    Ok(ClientPacket::PlayerAuthInput {
        pitch,
        yaw,
        position: [px, py, pz],
        input_flags,
        block_breaks,
        place_attempt,
    })
}

fn read_use_item_interaction(
    r: &mut Reader<'_>,
    has_transaction_type: bool,
) -> Result<Option<(BlockPos, u8, BlockId)>, BedrockError> {
    let _legacy_request_id = r.read_var_i32()?;
    if r.read_bool()? {
        let slot_count = r.read_var_u32()? as usize;
        if slot_count > MAX_TX_ACTIONS {
            return Err(BedrockError::BatchLimitExceeded);
        }
        for _ in 0..slot_count {
            let _cid = r.read_u8()?;
            let _slots = r.read_bytes_var_u32(MAX_TX_ACTIONS)?;
        }
    }
    if has_transaction_type {
        let tx_type = r.read_var_u32()?;
        let act_count = r.read_var_u32()? as usize;
        if act_count > MAX_TX_ACTIONS {
            return Err(BedrockError::BatchLimitExceeded);
        }
        for _ in 0..act_count {
            skip_inventory_action(r)?;
        }
        // Only UseItem (2) carries block placement data.
        if tx_type != 2 {
            return Ok(None);
        }
    } else {
        let act_count = r.read_var_u32()? as usize;
        if act_count > MAX_TX_ACTIONS {
            return Err(BedrockError::BatchLimitExceeded);
        }
        for _ in 0..act_count {
            skip_inventory_action(r)?;
        }
    }

    let action_type = r.read_var_i32()?;
    let _trigger_type = r.read_u8()?;
    let bx = r.read_var_i32()?;
    let by = r.read_var_i32()?;
    let bz = r.read_var_i32()?;
    let face = r.read_u8()?;
    let _hotbar_slot = r.read_var_i32()?;
    let _hand = r.read_u8()?;
    let held_block_runtime_id = read_wire_item(r, MAX_ITEM_EXTRA)?.block_runtime_id;
    let _px = r.read_f32_le()?;
    let _py = r.read_f32_le()?;
    let _pz = r.read_f32_le()?;
    let _cx = r.read_f32_le()?;
    let _cy = r.read_f32_le()?;
    let _cz = r.read_f32_le()?;
    let _clicked_block_rt = r.read_var_u32()?;
    let _client_prediction = r.read_u8()?;
    let _client_cooldown = r.read_u8()?;

    if action_type == 0 && held_block_runtime_id != 0 {
        Ok(Some((BlockPos::new(bx, by, bz), face, BlockId(held_block_runtime_id))))
    } else {
        Ok(None)
    }
}

fn skip_inventory_action(r: &mut Reader<'_>) -> Result<(), BedrockError> {
    let _source = r.read_var_u32()?;
    if r.read_bool()? {
        let _window = r.read_u8()?;
    }
    if r.read_bool()? {
        let _flags = r.read_var_u32()?;
    }
    let _slot = r.read_var_u32()?;
    let _ = read_wire_item(r, MAX_ITEM_EXTRA)?;
    let _ = read_wire_item(r, MAX_ITEM_EXTRA)?;
    Ok(())
}

fn decode_item_stack_request(r: &mut Reader<'_>) -> Result<ClientPacket, BedrockError> {
    let count = r.read_var_u32()? as usize;
    if count > MAX_STACK_REQUESTS {
        return Err(BedrockError::MalformedPacket("too many stack requests"));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let request_id = r.read_var_i32()?;
        let action_count = r.read_var_u32()? as usize;
        if action_count > MAX_STACK_ACTIONS {
            return Err(BedrockError::MalformedPacket("too many stack request actions"));
        }
        let mut actions = Vec::with_capacity(action_count);
        for _ in 0..action_count {
            actions.push(read_stack_action(r)?);
        }
        let filter_count = r.read_var_u32()? as usize;
        if filter_count > MAX_FILTER_STRINGS {
            return Err(BedrockError::MalformedPacket("too many filter strings"));
        }
        for _ in 0..filter_count {
            let _filter = r.read_string_var_u32(MAX_FILTER_STR)?;
        }
        let _filter_cause = r.read_i32_le()?;
        entries.push(StackRequestEntry {
            request_id,
            actions,
        });
    }
    Ok(ClientPacket::ItemStackRequest { entries })
}

fn read_stack_action(r: &mut Reader<'_>) -> Result<StackRequestAction, BedrockError> {
    let variant = r.read_var_u32()?;
    let _legacy_id = r.read_u8()?;
    // Wire variant gap: two container actions (8..=9) are absent from the table.
    let id = if variant >= 7 { variant + 2 } else { variant };
    let action = match id {
        0 | 1 => {
            let count = r.read_u8()?;
            let source = read_slot_ref(r)?;
            let destination = read_slot_ref(r)?;
            if id == 0 {
                StackRequestAction::Take {
                    count,
                    source,
                    destination,
                }
            } else {
                StackRequestAction::Place {
                    count,
                    source,
                    destination,
                }
            }
        }
        2 => StackRequestAction::Swap {
            source: read_slot_ref(r)?,
            destination: read_slot_ref(r)?,
        },
        3 => StackRequestAction::Drop {
            count: r.read_u8()?,
            source: read_slot_ref(r)?,
            randomly: r.read_bool()?,
        },
        4 => StackRequestAction::Destroy {
            count: r.read_u8()?,
            source: read_slot_ref(r)?,
        },
        5 => StackRequestAction::Consume {
            count: r.read_u8()?,
            source: read_slot_ref(r)?,
        },
        6 => StackRequestAction::Create {
            results_slot: r.read_u8()?,
        },
        11 => StackRequestAction::MineBlock {
            hotbar_slot: r.read_var_i32()?,
            predicted_durability: r.read_var_i32()?,
            stack_network_id: r.read_i32_le()?,
        },
        12 => StackRequestAction::CraftRecipe {
            recipe_network_id: r.read_var_u32()?,
            number_of_crafts: r.read_u8()?,
        },
        14 => StackRequestAction::CraftCreative {
            creative_item_network_id: r.read_var_u32()?,
            number_of_crafts: r.read_u8()?,
        },
        20 => {
            let count = r.read_var_u32()? as usize;
            if count > MAX_STACK_ACTIONS {
                return Err(BedrockError::MalformedPacket("too many deprecated results"));
            }
            for _ in 0..count {
                skip_stack_request_item(r)?;
            }
            let _times_crafted = r.read_u8()?;
            StackRequestAction::CraftResultsDeprecated
        }
        _ => {
            return Err(BedrockError::MalformedPacket("unknown stack request action"));
        }
    };
    Ok(action)
}

fn read_slot_ref(r: &mut Reader<'_>) -> Result<SlotRef, BedrockError> {
    let container = read_full_container_name(r)?;
    let slot = r.read_u8()?;
    let stack_network_id = r.read_i32_le()?;
    Ok(SlotRef {
        container,
        slot,
        stack_network_id,
    })
}

fn read_full_container_name(r: &mut Reader<'_>) -> Result<FullContainerName, BedrockError> {
    let raw = r.read_u8()?;
    let Some(kind) = crate::bedrock::inventory::ContainerKind::from_wire(raw) else {
        return Err(BedrockError::MalformedPacket("unknown container id"));
    };
    let dynamic_id = if r.read_bool()? {
        Some(r.read_u32_le()?)
    } else {
        None
    };
    Ok(FullContainerName { kind, dynamic_id })
}

fn skip_stack_request_item(r: &mut Reader<'_>) -> Result<(), BedrockError> {
    let variant = r.read_var_u32()?;
    let _legacy_variant = r.read_u8()?;
    if variant == 1 {
        let _name = r.read_string_var_u32(256)?;
        let _meta = r.read_var_i32()?;
    } else if variant != 0 {
        return Err(BedrockError::MalformedPacket("unknown stack request item"));
    }
    let _count = r.read_i16_le()?;
    let _block_runtime_id = r.read_var_u32()?;
    let _extra = r.read_bytes_var_u32(MAX_ITEM_EXTRA)?;
    Ok(())
}

pub fn encode_network_settings(compression: u16, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::NETWORK_SETTINGS).encode(dst);
    dst.put_u16_le(1);
    dst.put_u16_le(compression);
    dst.put_u8(0);
    dst.put_u8(0);
    dst.put_f32_le(0.0);
    dst.put_u8(0);
}

pub fn encode_server_handshake(jwt: &str, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::SERVER_TO_CLIENT_HANDSHAKE).encode(dst);
    write_string_var_u32(dst, jwt);
}

pub fn encode_play_status(status: i32, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::PLAY_STATUS).encode(dst);
    dst.put_i32(status);
}

pub fn encode_disconnect(reason_code: i32, message: &str, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::DISCONNECT).encode(dst);
    write_var_i32(dst, reason_code);
    let hide = message.is_empty();
    write_var_u32(dst, u32::from(hide));
    if !hide {
        write_string_var_u32(dst, message);
        write_string_var_u32(dst, "");
    }
}

pub fn encode_resource_packs_info(dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::RESOURCE_PACKS_INFO).encode(dst);
    dst.put_u8(0);
    dst.put_u8(0);
    dst.put_u8(0);
    dst.put_u8(0);
    write_bedrock_uuid(dst, [0; 16]);
    write_string_var_u32(dst, "");
    write_var_u32(dst, 0);
}

pub fn encode_resource_pack_stack(dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::RESOURCE_PACK_STACK).encode(dst);
    dst.put_u8(0);
    write_var_u32(dst, 0);
    write_string_var_u32(dst, BEDROCK_VERSION);
    dst.put_u32_le(0);
    dst.put_u8(0);
    dst.put_u8(0);
}

pub fn encode_jigsaw_structure_data(dst: &mut BytesMut) -> Result<(), BedrockError> {
    dst.clear();
    PacketHeader::new(packet_id::JIGSAW_STRUCTURE_DATA).encode(dst);
    let mut map = BTreeMap::new();
    map.insert("processors".to_owned(), NbtTag::List(Vec::new()));
    map.insert("template_pools".to_owned(), NbtTag::List(Vec::new()));
    map.insert("jigsaws".to_owned(), NbtTag::List(Vec::new()));
    map.insert("structure_sets".to_owned(), NbtTag::List(Vec::new()));
    encode_root(dst, NbtEncoding::NetworkLittleEndian, "", &NbtTag::Compound(map))
}

pub fn encode_voxel_shapes(dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::VOXEL_SHAPES).encode(dst);
    write_var_u32(dst, 0);
    write_var_u32(dst, 0);
    dst.put_u16_le(0);
}

pub fn encode_start_game(
    entity_id: i64,
    gamemode: i32,
    world_name: &str,
    dst: &mut BytesMut,
) -> Result<(), BedrockError> {
    dst.clear();
    PacketHeader::new(packet_id::START_GAME).encode(dst);
    write_var_i64(dst, entity_id);
    write_var_u64(dst, entity_id as u64);
    write_var_i32(dst, gamemode);
    // Eye height = feet (-60.0) + 1.62
    dst.put_f32_le(0.5);
    dst.put_f32_le(-58.38);
    dst.put_f32_le(0.5);
    dst.put_f32_le(0.0);
    dst.put_f32_le(0.0);
    dst.put_i64_le(0);
    dst.put_i16_le(0);
    write_string_var_u32(dst, "plains");
    write_var_i32(dst, 0);
    write_var_i32(dst, 2);
    write_var_i32(dst, gamemode);
    dst.put_u8(0);
    write_var_i32(dst, 2);
    write_var_i32(dst, 0);
    write_var_i32(dst, -60);
    write_var_i32(dst, 0);
    dst.put_u8(1);
    write_var_i32(dst, 0);
    dst.put_u8(0);
    dst.put_u8(0);
    dst.put_i8(0);
    write_var_i32(dst, 0);
    write_var_u32(dst, 0);
    dst.put_u8(0);
    write_string_var_u32(dst, "");
    dst.put_f32_le(0.0);
    dst.put_f32_le(0.0);
    dst.put_u8(0);
    dst.put_u8(1);
    dst.put_u8(1);
    write_var_i32(dst, 4);
    write_var_i32(dst, 4);
    dst.put_u8(1);
    dst.put_u8(0);
    write_var_u32(dst, 0);
    dst.put_u32_le(0);
    dst.put_u8(0);
    dst.put_u8(0);
    dst.put_u8(0);
    dst.put_u8(1);
    dst.put_i32_le(4);
    dst.put_u8(0);
    dst.put_u8(0);
    dst.put_u8(0);
    dst.put_u8(0);
    dst.put_u8(0);
    dst.put_u8(0);
    dst.put_u8(0);
    dst.put_u8(0);
    dst.put_u8(0);
    dst.put_u8(0);
    write_string_var_u32(dst, "*");
    dst.put_i32_le(0);
    dst.put_i32_le(0);
    dst.put_u8(1);
    write_string_var_u32(dst, "");
    write_string_var_u32(dst, "");
    dst.put_u8(0);
    dst.put_u8(0);
    dst.put_u8(0);
    write_var_i32(dst, 0);
    dst.put_u8(0);
    write_string_var_u32(dst, "Rock");
    write_string_var_u32(dst, world_name);
    write_string_var_u32(dst, "");
    dst.put_u8(0);
    write_var_i32(dst, 40);
    dst.put_u8(1);
    dst.put_i64_le(6000);
    write_var_i32(dst, 0);
    write_var_u32(dst, 0);
    write_string_var_u32(dst, "00000000-0000-0000-0000-000000000001");
    dst.put_u8(1);
    write_string_var_u32(dst, BEDROCK_VERSION);
    encode_root(
        dst,
        NbtEncoding::NetworkLittleEndian,
        "",
        &NbtTag::Compound(BTreeMap::new()),
    )?;
    dst.put_u64_le(0);
    write_bedrock_uuid(dst, [0; 16]);
    dst.put_u8(0);
    dst.put_u8(1);
    dst.put_u8(0);
    dst.put_u8(0);
    write_string_var_u32(dst, "");
    write_string_var_u32(dst, "");
    write_string_var_u32(dst, "");
    write_string_var_u32(dst, "");
    Ok(())
}

pub fn encode_item_registry(catalog: &Catalog, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::ITEM_REGISTRY).encode(dst);
    write_var_u32(dst, u32::try_from(catalog.items().len()).unwrap_or(u32::MAX));
    for item in catalog.items() {
        write_string_var_u32(dst, item.name);
        dst.put_i16_le(item.runtime_id);
        dst.put_u8(u8::from(item.component_based));
        write_var_i32(dst, item.version);
        dst.put_slice(item.nbt_payload);
    }
}

pub fn encode_empty_biome_definitions(dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::BIOME_DEFINITION_LIST).encode(dst);
    write_var_u32(dst, 0);
    write_var_u32(dst, 0);
}

pub fn encode_creative_content(catalog: &Catalog, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::CREATIVE_CONTENT).encode(dst);
    write_var_u32(dst, u32::try_from(catalog.groups().len()).unwrap_or(u32::MAX));
    for group in catalog.groups() {
        dst.put_u8(group.category);
        write_string_var_u32(dst, group.name);
        group.icon.write(dst);
    }
    write_var_u32(dst, u32::try_from(catalog.creative().len()).unwrap_or(u32::MAX));
    for entry in catalog.creative() {
        write_var_u32(dst, entry.creative_item_network_id);
        entry.item.write(dst);
        write_var_u32(dst, entry.group_index);
    }
}

pub fn encode_inventory_content(window_id: u32, content: &[ItemStack], dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::INVENTORY_CONTENT).encode(dst);
    write_var_u32(dst, window_id);
    write_var_u32(dst, u32::try_from(content.len()).unwrap_or(u32::MAX));
    for item in content {
        write_item_instance(item, dst);
    }
    // Spawn contents carry the no-container id (0) with no dynamic id, matching the
    // battle-tested spawn sequence.
    dst.put_u8(0);
    dst.put_u8(0);
    write_item_instance(&ItemStack::empty(), dst);
}

pub fn encode_container_open(window_id: u8, pos: BlockPos, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::CONTAINER_OPEN).encode(dst);
    dst.put_u8(window_id);
    dst.put_u8(CONTAINER_TYPE_INVENTORY);
    write_var_i32(dst, pos.x);
    write_var_i32(dst, pos.y);
    write_var_i32(dst, pos.z);
    write_var_i64(dst, -1);
}

pub fn encode_container_close(window_id: u8, container_type: u8, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::CONTAINER_CLOSE).encode(dst);
    dst.put_u8(window_id);
    dst.put_u8(container_type);
    dst.put_u8(0);
}

pub fn encode_mob_equipment(
    entity_id: u64,
    item: &ItemStack,
    slot: u8,
    window_id: u8,
    dst: &mut BytesMut,
) {
    dst.clear();
    PacketHeader::new(packet_id::MOB_EQUIPMENT).encode(dst);
    write_var_u64(dst, entity_id);
    write_item_instance(item, dst);
    dst.put_u8(slot);
    dst.put_u8(slot);
    dst.put_u8(window_id);
}

pub fn encode_mob_armour_equipment(entity_id: u64, armor: &[ItemStack; 4], dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::MOB_ARMOUR_EQUIPMENT).encode(dst);
    write_var_u64(dst, entity_id);
    for item in armor {
        write_item_instance(item, dst);
    }
    write_item_instance(&ItemStack::empty(), dst);
}

/// Per-request outcome fed to [`encode_item_stack_response`].
pub struct StackResponseEntry {
    pub status: u8,
    pub request_id: i32,
    pub containers: Vec<ContainerUpdates>,
}

pub fn encode_item_stack_response(entries: &[StackResponseEntry], dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::ITEM_STACK_RESPONSE).encode(dst);
    write_var_u32(dst, u32::try_from(entries.len()).unwrap_or(u32::MAX));
    for entry in entries {
        dst.put_u8(entry.status);
        write_var_i32(dst, entry.request_id);
        if entry.containers.is_empty() {
            dst.put_u8(0);
        } else {
            dst.put_u8(1);
            write_var_u32(dst, u32::try_from(entry.containers.len()).unwrap_or(u32::MAX));
            for container in &entry.containers {
                write_full_container_name(&container.container, dst);
                write_var_u32(dst, u32::try_from(container.slots.len()).unwrap_or(u32::MAX));
                for slot in &container.slots {
                    dst.put_u8(slot.slot);
                    dst.put_u8(slot.slot);
                    dst.put_u8(slot.item.count().min(u16::from(u8::MAX)) as u8);
                    match slot.item.net_id().filter(|net| net.raw() > 0) {
                        Some(net) => {
                            dst.put_u8(1);
                            write_var_i32(dst, net.raw());
                        }
                        None => dst.put_u8(0),
                    }
                    write_string_var_u32(dst, "");
                    dst.put_u8(0);
                    write_var_i32(dst, 0);
                }
            }
        }
    }
}

fn write_full_container_name(name: &FullContainerName, dst: &mut BytesMut) {
    dst.put_u8(name.kind.wire());
    match name.dynamic_id {
        Some(id) => {
            dst.put_u8(1);
            dst.put_u32_le(id);
        }
        None => dst.put_u8(0),
    }
}

pub fn encode_chunk_radius_updated(radius: i32, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::CHUNK_RADIUS_UPDATED).encode(dst);
    write_var_i32(dst, radius);
}

pub fn encode_network_chunk_publisher_update(
    block_pos: [i32; 3],
    radius_blocks: u32,
    dst: &mut BytesMut,
) {
    dst.clear();
    PacketHeader::new(packet_id::NETWORK_CHUNK_PUBLISHER_UPDATE).encode(dst);
    write_var_i32(dst, block_pos[0]);
    write_var_i32(dst, block_pos[1]);
    write_var_i32(dst, block_pos[2]);
    write_var_u32(dst, radius_blocks);
    dst.put_u32_le(0);
}

pub fn encode_player_actor_data(runtime_id: u64, name: &str, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::SET_ACTOR_DATA).encode(dst);
    write_var_u64(dst, runtime_id);
    write_player_metadata(name, dst);
    write_var_u32(dst, 0);
    write_var_u32(dst, 0);
    write_var_u64(dst, 0);
}

pub fn write_player_metadata(name: &str, dst: &mut BytesMut) {
    let flags: i64 = (1_i64 << 49) | (1_i64 << 48) | (1_i64 << 35) | (1_i64 << 19);
    write_var_u32(dst, 10);
    write_meta_i64(dst, 0, flags);
    write_meta_str(dst, 4, name);
    write_meta_i16(dst, 7, 300);
    write_meta_byte(dst, 26, 0);
    write_meta_f32(dst, 38, 1.0);
    write_meta_i16(dst, 42, 300);
    write_meta_f32(dst, 53, 0.6);
    write_meta_f32(dst, 54, 1.8);
    write_meta_byte(dst, 81, 1);
    write_meta_i64(dst, 92, 0);
}

fn write_meta_byte(dst: &mut BytesMut, key: u32, v: u8) {
    write_var_u32(dst, key);
    write_var_u32(dst, 0);
    dst.put_u8(0);
    dst.put_u8(v);
}

fn write_meta_i16(dst: &mut BytesMut, key: u32, v: i16) {
    write_var_u32(dst, key);
    write_var_u32(dst, 1);
    dst.put_u8(1);
    dst.put_i16_le(v);
}

fn write_meta_f32(dst: &mut BytesMut, key: u32, v: f32) {
    write_var_u32(dst, key);
    write_var_u32(dst, 3);
    dst.put_u8(3);
    dst.put_f32_le(v);
}

fn write_meta_str(dst: &mut BytesMut, key: u32, v: &str) {
    write_var_u32(dst, key);
    write_var_u32(dst, 4);
    dst.put_u8(4);
    write_string_var_u32(dst, v);
}

fn write_meta_i64(dst: &mut BytesMut, key: u32, v: i64) {
    write_var_u32(dst, key);
    write_var_u32(dst, 7);
    dst.put_u8(7);
    write_var_i64(dst, v);
}

pub fn encode_default_attributes(runtime_id: u64, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::UPDATE_ATTRIBUTES).encode(dst);
    write_var_u64(dst, runtime_id);
    write_var_u32(dst, 2);
    write_attr(dst, "minecraft:health", 0.0, 20.0, 20.0);
    write_attr(dst, "minecraft:movement", 0.0, f32::MAX, 0.1);
    write_var_u64(dst, 0);
}

fn write_attr(dst: &mut BytesMut, name: &str, min: f32, max: f32, val: f32) {
    dst.put_f32_le(min);
    dst.put_f32_le(max);
    dst.put_f32_le(val);
    dst.put_f32_le(min);
    dst.put_f32_le(max);
    dst.put_f32_le(val);
    write_string_var_u32(dst, name);
    write_var_u32(dst, 0);
}

pub fn encode_abilities(entity_unique_id: i64, gamemode: i32, flying: bool, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::UPDATE_ABILITIES).encode(dst);
    write_abilities_body(entity_unique_id, gamemode, flying, dst);
}

pub fn write_abilities_body(
    entity_unique_id: i64,
    gamemode: i32,
    flying: bool,
    dst: &mut BytesMut,
) {
    dst.put_i64_le(entity_unique_id);
    dst.put_u8(1); // Member
    dst.put_u8(0); // Any

    let creative_bits = if gamemode == 1 {
        (1 << 8) | (1 << 10) | (1 << 11) | if flying { 1 << 9 } else { 0 }
    } else {
        0
    };
    write_var_u32(dst, 1);
    dst.put_u16_le(1); // BASE
    dst.put_u32_le(ABILITY_ALL_MASK);
    dst.put_u32_le(ABILITY_BASE | creative_bits);
    dst.put_f32_le(0.05);
    dst.put_f32_le(1.0);
    dst.put_f32_le(0.1);
}

pub fn encode_text_raw(message: &str, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::TEXT).encode(dst);
    dst.put_u8(0);
    dst.put_u8(0);
    dst.put_u8(0);
    write_string_var_u32(dst, if message.is_empty() { " " } else { message });
    write_string_var_u32(dst, "");
    write_string_var_u32(dst, "");
    dst.put_u8(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_spawn_sequence_packets_with_1_26_70_invariants() {
        let mut buf = BytesMut::new();
        encode_network_settings(0, &mut buf);
        let mut r = Reader::new(&buf);
        assert_eq!(
            PacketHeader::decode(&mut r).expect("hdr").id,
            packet_id::NETWORK_SETTINGS
        );
        assert_eq!(r.remaining(), 11);

        encode_disconnect(0, "", &mut buf);
        let mut rd = Reader::new(&buf);
        let _ = PacketHeader::decode(&mut rd).expect("hdr");
        assert_eq!(rd.read_var_i32().expect("reason"), 0);
        assert_eq!(rd.read_var_u32().expect("hide selector"), 1);
        assert!(rd.is_empty());

        encode_start_game(1, 1, "world", &mut buf).expect("start_game");
        assert!(!buf.is_empty());

        encode_player_actor_data(1, "Tester", &mut buf);
        assert!(!buf.is_empty());
    }
}

#[cfg(test)]
mod item_codec_tests {
    use bytes::BufMut;

    use super::*;
    use crate::bedrock::catalog::Catalog;
    use crate::bedrock::inventory::{
        CONTAINER_CREATED_OUTPUT, CONTAINER_HOTBAR, CREATED_OUTPUT_SLOT, ContainerKind,
        FullContainerName, SlotUpdate,
    };
    use crate::bedrock::item::ItemStack;
    use crate::wire::Reader;

    fn catalog() -> &'static Catalog {
        Catalog::embedded().expect("embedded asset is valid")
    }

    fn pkt(id: u16, f: impl FnOnce(&mut BytesMut)) -> Bytes {
        let mut b = BytesMut::new();
        PacketHeader::new(id).encode(&mut b);
        f(&mut b);
        b.freeze()
    }

    #[test]
    fn stack_request_decodes_craft_creative_and_take_despite_variant_gap() {
        let raw = pkt(packet_id::ITEM_STACK_REQUEST, |b| {
            write_var_u32(b, 1); // one request entry
            write_var_i32(b, -9); // request id
            write_var_u32(b, 2); // two actions
            // CraftCreative: wire variant 12 (= id 14 - 2), legacy id byte 14.
            write_var_u32(b, 12);
            b.put_u8(14);
            write_var_u32(b, 7); // creative item id
            b.put_u8(1);
            // Take: variant 0.
            write_var_u32(b, 0);
            b.put_u8(0);
            b.put_u8(1); // count
            b.put_u8(CONTAINER_CREATED_OUTPUT);
            b.put_u8(0);
            b.put_u8(CREATED_OUTPUT_SLOT);
            b.put_i32_le(-9);
            b.put_u8(CONTAINER_HOTBAR);
            b.put_u8(0);
            b.put_u8(0);
            b.put_i32_le(0);
            write_var_u32(b, 0); // filter strings
            b.put_i32_le(0); // filter cause
        });
        match decode_client_packet(&raw).expect("decodes") {
            ClientPacket::ItemStackRequest { entries } => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].request_id, -9);
                assert_eq!(entries[0].actions.len(), 2);
                assert!(matches!(
                    entries[0].actions[0],
                    StackRequestAction::CraftCreative {
                        creative_item_network_id: 7,
                        ..
                    }
                ));
                match &entries[0].actions[1] {
                    StackRequestAction::Take {
                        count,
                        source,
                        destination,
                    } => {
                        assert_eq!(*count, 1);
                        assert_eq!(source.container.kind, ContainerKind::CreatedOutput);
                        assert_eq!(source.slot, CREATED_OUTPUT_SLOT);
                        assert_eq!(source.stack_network_id, -9);
                        assert_eq!(destination.container.kind, ContainerKind::Hotbar);
                    }
                    other => panic!("expected Take, got {other:?}"),
                }
            }
            _other => panic!("expected ItemStackRequest"),
        }
    }

    #[test]
    fn stack_request_rejects_unknown_variants_and_excess_counts() {
        let raw = pkt(packet_id::ITEM_STACK_REQUEST, |b| {
            write_var_u32(b, 1);
            write_var_i32(b, -1);
            write_var_u32(b, 1);
            write_var_u32(b, 63); // variant 63 has no mapped action
            b.put_u8(65);
            write_var_u32(b, 0);
            b.put_i32_le(0);
        });
        assert!(decode_client_packet(&raw).is_err());

        let raw = pkt(packet_id::ITEM_STACK_REQUEST, |b| {
            write_var_u32(b, (MAX_STACK_REQUESTS + 1) as u32);
        });
        assert!(decode_client_packet(&raw).is_err());
    }

    #[test]
    fn interact_container_close_and_mob_equipment_decode_minimally() {
        let raw = pkt(packet_id::INTERACT, |b| {
            b.put_u8(6);
            write_var_u64(b, 0);
            b.put_u8(0);
        });
        assert!(matches!(
            decode_client_packet(&raw),
            Ok(ClientPacket::Interact { action_type: 6 })
        ));

        let raw = pkt(packet_id::CONTAINER_CLOSE, |b| {
            b.put_u8(0);
            b.put_u8(0xff);
            b.put_u8(0);
        });
        assert!(matches!(
            decode_client_packet(&raw),
            Ok(ClientPacket::ContainerClose { window_id: 0 })
        ));

        let raw = pkt(packet_id::MOB_EQUIPMENT, |b| {
            write_var_u64(b, 12);
            write_item_instance(&ItemStack::empty(), b);
            b.put_u8(0);
            b.put_u8(3);
            b.put_u8(0);
        });
        assert!(matches!(
            decode_client_packet(&raw),
            Ok(ClientPacket::MobEquipment {
                hotbar_slot: 3,
                window_id: 0
            })
        ));
    }

    #[test]
    fn item_registry_and_creative_content_embed_real_counts() {
        let catalog = catalog();
        let mut buf = BytesMut::new();
        encode_item_registry(catalog, &mut buf);
        let mut r = Reader::new(&buf);
        let header = PacketHeader::decode(&mut r).expect("hdr");
        assert_eq!(header.id, packet_id::ITEM_REGISTRY);
        let count = r.read_var_u32().expect("count");
        assert_eq!(count as usize, catalog.items().len());
        let first_name = r.read_string_var_u32(256).expect("name");
        assert!(!first_name.is_empty());
        assert_eq!(r.read_i16_le().expect("runtime id"), catalog.items()[0].runtime_id);

        buf.clear();
        encode_creative_content(catalog, &mut buf);
        let mut r = Reader::new(&buf);
        let header = PacketHeader::decode(&mut r).expect("hdr");
        assert_eq!(header.id, packet_id::CREATIVE_CONTENT);
        let groups = r.read_var_u32().expect("groups");
        assert_eq!(groups as usize, catalog.groups().len());
        for group in catalog.groups() {
            assert_eq!(r.read_u8().expect("category"), group.category);
            assert_eq!(r.read_string_var_u32(256).expect("name"), group.name);
            assert_eq!(r.read_var_i32().expect("icon id"), group.icon.network_id);
            assert_eq!(r.read_u16_le().expect("icon count"), group.icon.count);
            assert_eq!(r.read_var_u32().expect("icon meta"), group.icon.metadata);
            assert_eq!(
                r.read_var_i32().expect("icon block"),
                group.icon.block_runtime_id
            );
            let extra = r.read_bytes_var_u32(1024).expect("icon extra");
            assert_eq!(extra, group.icon.extra_data);
        }
        let items = r.read_var_u32().expect("items");
        assert_eq!(items as usize, catalog.creative().len());
        let first = r.read_var_u32().expect("first creative id");
        assert_eq!(first, catalog.creative()[0].creative_item_network_id);
    }

    #[test]
    fn item_stack_response_encodes_ok_status_and_slot_details() {
        let stack = ItemStack::new(745, 64, 0, None, Bytes::from_static(&[0; 10]))
            .expect("valid stack");
        let mut stack = stack;
        stack.set_net_id(crate::bedrock::item::NetworkStackId::new(11).expect("non-zero"));
        let entries = vec![StackResponseEntry {
            status: STACK_RESPONSE_STATUS_OK,
            request_id: -4,
            containers: vec![ContainerUpdates {
                container: FullContainerName::new(ContainerKind::CreatedOutput),
                slots: vec![SlotUpdate {
                    container: FullContainerName::new(ContainerKind::CreatedOutput),
                    slot: CREATED_OUTPUT_SLOT,
                    item: stack,
                }],
            }],
        }];
        let mut buf = BytesMut::new();
        encode_item_stack_response(&entries, &mut buf);
        let mut r = Reader::new(&buf);
        let header = PacketHeader::decode(&mut r).expect("hdr");
        assert_eq!(header.id, packet_id::ITEM_STACK_RESPONSE);
        assert_eq!(r.read_var_u32().expect("entries"), 1);
        assert_eq!(r.read_u8().expect("status"), STACK_RESPONSE_STATUS_OK);
        assert_eq!(r.read_var_i32().expect("request id"), -4);
        assert!(r.read_bool().expect("has containers"));
        assert_eq!(r.read_var_u32().expect("containers"), 1);
        assert_eq!(r.read_u8().expect("container id"), CONTAINER_CREATED_OUTPUT);
        assert!(!r.read_bool().expect("no dynamic id"));
        assert_eq!(r.read_var_u32().expect("slots"), 1);
        assert_eq!(r.read_u8().expect("slot"), CREATED_OUTPUT_SLOT);
        assert_eq!(r.read_u8().expect("hotbar slot"), CREATED_OUTPUT_SLOT);
        assert_eq!(r.read_u8().expect("count"), 64);
        assert!(r.read_bool().expect("has net id"));
        assert_eq!(r.read_var_i32().expect("net id"), 11);
        assert_eq!(r.read_string_var_u32(64).expect("custom name"), "");
        assert!(!r.read_bool().expect("no filtered name"));
        assert_eq!(r.read_var_i32().expect("durability"), 0);
        assert!(r.is_empty());
    }
}
