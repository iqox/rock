use std::collections::BTreeMap;
use std::sync::OnceLock;

use bytes::{BufMut, Bytes, BytesMut};

use crate::bedrock::nbt::{NbtEncoding, NbtTag, block_runtime_hash, encode_root};
use crate::bedrock::{BEDROCK_VERSION, BedrockError, PacketHeader, packet_id};
use crate::wire::{
    Reader, write_bedrock_uuid, write_string_var_u32, write_var_i32, write_var_i64, write_var_u32,
    write_var_u64,
};

const MAX_STR: usize = 65_535;
const MAX_LOGIN_BLOB: usize = 4 * 1024 * 1024;
const MAX_INPUT_FLAGS: usize = 66;

pub const PLAY_STATUS_LOGIN_SUCCESS: i32 = 0;
pub const PLAY_STATUS_PLAYER_SPAWN: i32 = 3;

pub const PACK_REFUSED: u32 = 0;
pub const PACK_SEND_PACKS: u32 = 1;
pub const PACK_ALL_DOWNLOADED: u32 = 2;
pub const PACK_COMPLETED: u32 = 3;

pub const INPUT_FLAG_START_FLYING: i32 = 51;
pub const INPUT_FLAG_STOP_FLYING: i32 = 52;

const ABILITY_BASE: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5);
const ABILITY_ALL_MASK: u32 = (1 << 20) - 1;

struct FlatHashes {
    air: u32,
    bedrock: u32,
    dirt: u32,
    grass: u32,
}

fn flat_hashes() -> &'static FlatHashes {
    static HASHES: OnceLock<FlatHashes> = OnceLock::new();
    HASHES.get_or_init(|| {
        let empty = BTreeMap::new();
        FlatHashes {
            air: block_runtime_hash("minecraft:air", &empty),
            bedrock: block_runtime_hash("minecraft:bedrock", &empty),
            dirt: block_runtime_hash("minecraft:dirt", &empty),
            grass: block_runtime_hash("minecraft:grass_block", &empty),
        }
    })
}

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
        packet_id::PLAYER_AUTH_INPUT => {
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
            Ok(ClientPacket::PlayerAuthInput {
                pitch,
                yaw,
                position: [px, py, pz],
                input_flags,
            })
        }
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

pub fn encode_network_settings(compression: u16, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::NETWORK_SETTINGS).encode(dst);
    dst.put_u16_le(1); // compression_threshold
    dst.put_u16_le(compression);
    dst.put_u8(0); // client_throttle
    dst.put_u8(0); // client_throttle_threshold
    dst.put_f32_le(0.0); // client_throttle_scalar
    dst.put_u8(0); // sctp_recovery_profile (Default)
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
    dst.put_u8(0); // texture_pack_required
    dst.put_u8(0); // has_addons
    dst.put_u8(0); // has_scripts
    dst.put_u8(0); // force_disable_vibrant_visuals
    write_bedrock_uuid(dst, [0; 16]);
    write_string_var_u32(dst, "");
    write_var_u32(dst, 0);
}

pub fn encode_resource_pack_stack(dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::RESOURCE_PACK_STACK).encode(dst);
    dst.put_u8(0); // texture_pack_required
    write_var_u32(dst, 0); // texture_packs
    write_string_var_u32(dst, BEDROCK_VERSION);
    dst.put_u32_le(0); // experiments
    dst.put_u8(0); // experiments_previously_toggled
    dst.put_u8(0); // editor_pack_types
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
    // Eye height = feet (5.0) + 1.62
    dst.put_f32_le(0.5);
    dst.put_f32_le(6.62);
    dst.put_f32_le(0.5);
    dst.put_f32_le(0.0); // pitch
    dst.put_f32_le(0.0); // yaw
    dst.put_i64_le(0); // world_seed
    dst.put_i16_le(0); // spawn_biome_type
    write_string_var_u32(dst, "plains");
    write_var_i32(dst, 0); // dimension Overworld
    write_var_i32(dst, 2); // generator Flat
    write_var_i32(dst, gamemode);
    dst.put_u8(0); // hardcore
    write_var_i32(dst, 2); // difficulty
    write_var_i32(dst, 0); // world_spawn x
    write_var_i32(dst, 5); // world_spawn y
    write_var_i32(dst, 0); // world_spawn z
    dst.put_u8(1); // achievements_disabled
    write_var_i32(dst, 0); // editor_world_type
    dst.put_u8(0); // created_in_editor
    dst.put_u8(0); // exported_from_editor
    dst.put_i8(0); // editor_level_migration_version
    write_var_i32(dst, 0); // day_cycle_lock_time
    write_var_u32(dst, 0); // education_edition_offer
    dst.put_u8(0); // education_features_enabled
    write_string_var_u32(dst, ""); // education_product_id
    dst.put_f32_le(0.0); // rain_level
    dst.put_f32_le(0.0); // lightning_level
    dst.put_u8(0); // confirmed_platform_locked_content
    dst.put_u8(1); // multi_player_game
    dst.put_u8(1); // lan_broadcast_enabled
    write_var_i32(dst, 4); // xbl_broadcast_mode
    write_var_i32(dst, 4); // platform_broadcast_mode
    dst.put_u8(1); // commands_enabled
    dst.put_u8(0); // texture_pack_required
    write_var_u32(dst, 0); // game_rules
    dst.put_u32_le(0); // experiments
    dst.put_u8(0); // experiments_previously_toggled
    dst.put_u8(0); // bonus_chest_enabled
    dst.put_u8(0); // start_with_map_enabled
    dst.put_u8(1); // player_permissions (Member)
    dst.put_i32_le(4); // server_chunk_tick_radius
    dst.put_u8(0); // has_locked_behaviour_pack
    dst.put_u8(0); // has_locked_texture_pack
    dst.put_u8(0); // from_locked_world_template
    dst.put_u8(0); // msa_gamer_tags_only
    dst.put_u8(0); // from_world_template
    dst.put_u8(0); // world_template_settings_locked
    dst.put_u8(0); // only_spawn_v1_villagers
    dst.put_u8(0); // persona_disabled
    dst.put_u8(0); // custom_skins_disabled
    dst.put_u8(0); // emote_chat_muted
    write_string_var_u32(dst, "*");
    dst.put_i32_le(0); // limited_world_width
    dst.put_i32_le(0); // limited_world_depth
    dst.put_u8(1); // new_nether
    write_string_var_u32(dst, "");
    write_string_var_u32(dst, "");
    dst.put_u8(0); // force_experimental_gameplay absent
    dst.put_u8(0); // chat_restriction_level
    dst.put_u8(0); // disable_player_interactions
    write_var_i32(dst, 0); // server_editor_connection_policy
    dst.put_u8(0); // allow_anonymous_block_drops
    write_string_var_u32(dst, "Rock");
    write_string_var_u32(dst, world_name);
    write_string_var_u32(dst, ""); // template_content_identity
    dst.put_u8(0); // trial
    write_var_i32(dst, 40); // rewind_history_size
    dst.put_u8(1); // server_authoritative_block_breaking
    dst.put_i64_le(6000); // time
    write_var_i32(dst, 0); // enchantment_seed
    write_var_u32(dst, 0); // custom_blocks
    write_string_var_u32(dst, "00000000-0000-0000-0000-000000000001");
    dst.put_u8(1); // server_authoritative_inventory
    write_string_var_u32(dst, BEDROCK_VERSION);
    encode_root(
        dst,
        NbtEncoding::NetworkLittleEndian,
        "",
        &NbtTag::Compound(BTreeMap::new()),
    )?;
    dst.put_u64_le(0); // server_block_state_checksum
    write_bedrock_uuid(dst, [0; 16]);
    dst.put_u8(0); // client_side_generation
    dst.put_u8(1); // use_block_network_id_hashes
    dst.put_u8(0); // server_authoritative_sound
    dst.put_u8(0); // Optional<ServerJoinInformation> absent
    write_string_var_u32(dst, "");
    write_string_var_u32(dst, "");
    write_string_var_u32(dst, "");
    write_string_var_u32(dst, "");
    Ok(())
}

pub fn encode_empty_item_registry(dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::ITEM_REGISTRY).encode(dst);
    write_var_u32(dst, 0);
}

pub fn encode_empty_biome_definitions(dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::BIOME_DEFINITION_LIST).encode(dst);
    write_var_u32(dst, 0);
    write_var_u32(dst, 0);
}

pub fn encode_empty_creative_content(dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::CREATIVE_CONTENT).encode(dst);
    write_var_u32(dst, 0);
    write_var_u32(dst, 0);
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
    dst.put_u32_le(0); // saved_chunks empty
}

/// Encodes a flat Overworld chunk (`Y = -64..15`: bedrock/dirt/grass at `Y = 4`) using SubChunk v9.
pub fn encode_flat_level_chunk(cx: i32, cz: i32, dst: &mut BytesMut) {
    let h = flat_hashes();
    let mut payload = BytesMut::with_capacity(1200);
    write_solid_subchunk(&mut payload, -4, h.bedrock);
    write_solid_subchunk(&mut payload, -3, h.dirt);
    write_solid_subchunk(&mut payload, -2, h.dirt);
    write_solid_subchunk(&mut payload, -1, h.dirt);
    write_surface_subchunk(&mut payload, 0, h.air, h.bedrock, h.dirt, h.grass);
    payload.put_u8(0x01);
    write_var_i32(&mut payload, 1); // Plains biome ID
    for _ in 1..24 {
        payload.put_u8((0x7F << 1) | 1);
    }
    payload.put_u8(0); // border blocks count = 0

    dst.clear();
    PacketHeader::new(packet_id::LEVEL_CHUNK).encode(dst);
    write_var_i32(dst, cx);
    write_var_i32(dst, cz);
    write_var_i32(dst, 0); // Overworld
    write_var_u32(dst, 5); // 5 subchunks
    dst.put_u8(0); // sub_chunk_limit absent
    dst.put_u8(0); // cache_enabled = false
    write_var_u32(dst, 0); // blob_hashes empty
    write_var_u32(dst, payload.len() as u32);
    dst.put_slice(&payload);
    dst.put_u8(0); // client_biome_update
}

fn write_solid_subchunk(dst: &mut BytesMut, sub_y: i8, block_hash: u32) {
    dst.put_u8(9);
    dst.put_u8(1);
    dst.put_i8(sub_y);
    dst.put_u8(0x01); // bits_per_index = 0, network = 1
    write_var_i32(dst, block_hash as i32);
}

fn write_surface_subchunk(
    dst: &mut BytesMut,
    sub_y: i8,
    air: u32,
    bedrock: u32,
    dirt: u32,
    grass: u32,
) {
    dst.put_u8(9);
    dst.put_u8(1);
    dst.put_i8(sub_y);
    dst.put_u8((2 << 1) | 1);

    let mut words = [0u32; 256];
    for x in 0..16usize {
        for z in 0..16usize {
            for y in 0..16usize {
                let pal: u32 = match y {
                    0 => 1,
                    1..=3 => 2,
                    4 => 3,
                    _ => 0,
                };
                let block_idx = (x << 8) | (z << 4) | y;
                words[block_idx / 16] |= pal << ((block_idx % 16) * 2);
            }
        }
    }
    for word in words {
        dst.put_u32_le(word);
    }
    write_var_i32(dst, 4);
    write_var_i32(dst, air as i32);
    write_var_i32(dst, bedrock as i32);
    write_var_i32(dst, dirt as i32);
    write_var_i32(dst, grass as i32);
}

/// Encodes `SetActorData` (`ID = 39`) with dual `data_type + legacy_u8` selector (`1.26.70`).
pub fn encode_player_actor_data(runtime_id: u64, name: &str, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::SET_ACTOR_DATA).encode(dst);
    write_var_u64(dst, runtime_id);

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

    write_var_u32(dst, 0);
    write_var_u32(dst, 0);
    write_var_u64(dst, 0);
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
    dst.put_i64_le(entity_unique_id);
    dst.put_u8(1); // PlayerPermissions Member
    dst.put_u8(0); // CommandPermissions Any

    let creative_bits = if gamemode == 1 {
        (1 << 8) | (1 << 10) | (1 << 11) | if flying { 1 << 9 } else { 0 }
    } else {
        0
    };
    write_var_u32(dst, 1);
    dst.put_u16_le(1); // ABILITY_LAYER_BASE
    dst.put_u32_le(ABILITY_ALL_MASK);
    dst.put_u32_le(ABILITY_BASE | creative_bits);
    dst.put_f32_le(0.05);
    dst.put_f32_le(1.0);
    dst.put_f32_le(0.1);
}

pub fn encode_text_raw(message: &str, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::TEXT).encode(dst);
    dst.put_u8(0); // needs_translation = false
    dst.put_u8(0); // category MESSAGE_ONLY
    dst.put_u8(0); // TEXT_TYPE_RAW
    write_string_var_u32(dst, if message.is_empty() { " " } else { message });
    write_string_var_u32(dst, ""); // xuid
    write_string_var_u32(dst, ""); // platform_chat_id
    dst.put_u8(0); // filtered_message absent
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

        encode_flat_level_chunk(0, 0, &mut buf);
        assert!(buf.len() > 300);

        encode_start_game(1, 1, "world", &mut buf).expect("start_game");
        assert!(!buf.is_empty());

        encode_player_actor_data(1, "Tester", &mut buf);
        assert!(!buf.is_empty());
    }
}
