use bytes::{BufMut, BytesMut};

use crate::bedrock::packet::{write_abilities_body, write_player_metadata};
use crate::bedrock::{BEDROCK_VERSION, PacketHeader, packet_id};
use crate::wire::{write_bedrock_uuid, write_string_var_u32, write_var_i32, write_var_i64, write_var_u32, write_var_u64};
use crate::world::{BlockId, BlockPos};

pub const LEVEL_EVENT_DESTROY_BLOCK: i32 = 2001;
pub const BLOCK_UPDATE_NETWORK: u32 = 2;

#[derive(Clone, Debug, PartialEq)]
pub struct PlayerSnapshot {
    pub entity_id: i64,
    pub uuid: [u8; 16],
    pub name: String,
    pub xuid: String,
    pub playfab_id: String,
    pub gamemode: i32,
    pub position: [f32; 3],
    pub yaw: f32,
    pub pitch: f32,
    pub flying: bool,
}

pub fn encode_player_list_add(players: &[&PlayerSnapshot], dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::PLAYER_LIST).encode(dst);
    write_var_u32(dst, players.len() as u32);
    for p in players {
        write_var_u32(dst, 1); // outer variant: Add
        dst.put_u8(0); // legacy type: PlayerListActionAdd
        write_bedrock_uuid(dst, p.uuid);
        write_var_i64(dst, p.entity_id);
        write_string_var_u32(dst, &p.name);
        write_string_var_u32(dst, &p.xuid);
        write_string_var_u32(dst, &p.playfab_id);
        write_string_var_u32(dst, ""); // platform_chat_id
        // BuildPlatform = -1 (DeviceUnknown); Win10 (7) triggers deprecated enum disconnect on 1.26.70
        dst.put_i32_le(-1);
        write_humanoid_skin(&p.name, dst);
        dst.put_u8(0); // teacher
        dst.put_u8(0); // host
        dst.put_u8(0); // sub_client
        dst.put_u32(0xFFFF_FFFF); // player_colour BE
    }
}

pub fn encode_player_list_remove(uuids: &[[u8; 16]], dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::PLAYER_LIST).encode(dst);
    write_var_u32(dst, uuids.len() as u32);
    for uuid in uuids {
        write_var_u32(dst, 0); // outer variant: Remove
        dst.put_u8(1); // legacy type: PlayerListActionRemove
        write_bedrock_uuid(dst, *uuid);
    }
}

pub fn encode_add_player(p: &PlayerSnapshot, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::ADD_PLAYER).encode(dst);
    write_bedrock_uuid(dst, p.uuid);
    write_string_var_u32(dst, &p.name);
    write_var_u64(dst, p.entity_id as u64);
    write_string_var_u32(dst, ""); // platform_chat_id
    // AddPlayer carries feet coordinates (unlike MovePlayer/StartGame).
    write_vec3(dst, p.position);
    write_vec3(dst, [0.0, 0.0, 0.0]);
    dst.put_f32_le(p.pitch);
    dst.put_f32_le(p.yaw);
    dst.put_f32_le(p.yaw);
    write_empty_item_instance(dst);
    write_var_i32(dst, p.gamemode);
    write_player_metadata(&p.name, dst);
    write_var_u32(dst, 0); // EntityProperties.IntegerProperties
    write_var_u32(dst, 0); // EntityProperties.FloatProperties
    write_abilities_body(p.entity_id, p.gamemode, p.flying, dst);
    write_var_u32(dst, 0); // entity_links
    dst.put_u8(0); // passenger_of_block absent
    write_string_var_u32(dst, ""); // device_id
    dst.put_i32_le(-1); // build_platform = Unknown
}

pub fn encode_remove_actor(entity_id: i64, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::REMOVE_ACTOR).encode(dst);
    write_var_i64(dst, entity_id);
}

pub fn encode_move_player(
    runtime_id: u64,
    feet_pos: [f32; 3],
    pitch: f32,
    yaw: f32,
    on_ground: bool,
    dst: &mut BytesMut,
) {
    dst.clear();
    PacketHeader::new(packet_id::MOVE_PLAYER).encode(dst);
    write_var_u64(dst, runtime_id);
    // MovePlayer carries eye coordinates (feet_y + 1.62).
    write_vec3(dst, [feet_pos[0], feet_pos[1] + 1.62, feet_pos[2]]);
    dst.put_f32_le(pitch);
    dst.put_f32_le(yaw);
    dst.put_f32_le(yaw);
    dst.put_u8(0); // Normal
    dst.put_u8(u8::from(on_ground));
    write_var_u64(dst, 0); // ridden_entity_runtime_id
    dst.put_u8(0); // teleport_data absent
    write_var_u64(dst, 0); // tick
}

pub fn encode_animate(runtime_id: u64, action_type: u8, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::ANIMATE).encode(dst);
    dst.put_u8(action_type);
    write_var_u64(dst, runtime_id);
    dst.put_f32_le(0.0);
    dst.put_u8(1); // swing_source present
    write_string_var_u32(dst, "attack");
    dst.put_u8(0); // hand
}

pub fn encode_update_block(pos: BlockPos, block: BlockId, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::UPDATE_BLOCK).encode(dst);
    write_var_i32(dst, pos.x);
    write_var_i32(dst, pos.y);
    write_var_i32(dst, pos.z);
    write_var_u32(dst, block.0);
    write_var_u32(dst, BLOCK_UPDATE_NETWORK);
    write_var_u32(dst, 0); // layer 0
}

pub fn encode_destroy_block_particles(pos: BlockPos, prev_block: BlockId, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::LEVEL_EVENT).encode(dst);
    write_var_i32(dst, LEVEL_EVENT_DESTROY_BLOCK);
    write_vec3(dst, [pos.x as f32 + 0.5, pos.y as f32 + 0.5, pos.z as f32 + 0.5]);
    write_var_i32(dst, prev_block.0 as i32);
}

pub fn encode_place_sound(pos: BlockPos, block: BlockId, dst: &mut BytesMut) {
    dst.clear();
    PacketHeader::new(packet_id::LEVEL_SOUND_EVENT).encode(dst);
    write_string_var_u32(dst, "place");
    write_vec3(dst, [pos.x as f32 + 0.5, pos.y as f32 + 0.5, pos.z as f32 + 0.5]);
    write_var_i32(dst, block.0 as i32);
    write_string_var_u32(dst, ":");
    dst.put_u8(0); // baby_mob
    dst.put_u8(0); // disable_relative_volume
    dst.put_i64_le(-1); // entity_unique_id (ActorUniqueIDInt64)
    dst.put_u8(0); // fire_at_position absent
}

fn write_vec3(dst: &mut BytesMut, v: [f32; 3]) {
    dst.put_f32_le(v[0]);
    dst.put_f32_le(v[1]);
    dst.put_f32_le(v[2]);
}

fn write_empty_item_instance(dst: &mut BytesMut) {
    dst.put_i16_le(0);
    dst.put_u16_le(0);
    write_var_u32(dst, 0);
    dst.put_u8(0); // has_net_id = false
    write_var_u32(dst, 0); // block_runtime_id
    write_var_u32(dst, 0); // extra_data len
}

fn write_humanoid_skin(name: &str, dst: &mut BytesMut) {
    let mut h = 0x811c_9dc5_u32;
    for b in name.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    let r = 80 + ((h & 0x7F) as u8);
    let g = 80 + (((h >> 8) & 0x7F) as u8);
    let b = 80 + (((h >> 16) & 0x7F) as u8);

    let skin_id = format!("rock_{name}");
    write_string_var_u32(dst, &skin_id);
    write_string_var_u32(dst, r#"{"geometry":{"default":"geometry.humanoid.custom"}}"#);
    dst.put_u32_le(64);
    dst.put_u32_le(64);
    write_var_u32(dst, 64 * 64 * 4);
    for _ in 0..(64 * 64) {
        dst.put_slice(&[r, g, b, 255]);
    }
    write_var_u32(dst, 0); // animations
    dst.put_u32_le(0); // cape_width
    dst.put_u32_le(0); // cape_height
    write_var_u32(dst, 0); // cape_data
    write_string_var_u32(dst, "{}"); // geometry
    write_string_var_u32(dst, BEDROCK_VERSION);
    write_var_u32(dst, 0); // animation_data
    write_string_var_u32(dst, ""); // cape_id
    write_string_var_u32(dst, &skin_id); // full_id
    dst.put_u8(1); // arm_size
    dst.put_u32(0); // skin_colour BE
    write_var_u32(dst, 0); // persona_pieces
    write_var_u32(dst, 0); // piece_tint_colours
    dst.put_u8(0); // premium
    dst.put_u8(0); // persona
    dst.put_u8(0); // persona_cape_on_classic
    dst.put_u8(1); // primary_user
    dst.put_u8(1); // override_appearance
    write_string_var_u32(dst, "True");
    write_string_var_u32(dst, ""); // profile_hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Reader;

    #[test]
    fn player_list_legacy_inner_type_matches_action() {
        // Bedrock PlayerList checks this byte; it is 0 for Add, 1 for Remove
        // (PlayerListActionAdd / PlayerListActionRemove), matching the outer variant.
        let snap = PlayerSnapshot {
            entity_id: 1,
            uuid: [0; 16],
            name: "p".into(),
            xuid: String::new(),
            playfab_id: String::new(),
            gamemode: 0,
            position: [0.0; 3],
            yaw: 0.0,
            pitch: 0.0,
            flying: false,
        };
        let mut buf = BytesMut::new();
        encode_player_list_add(&[&snap], &mut buf);
        let mut r = Reader::new(&buf);
        assert_eq!(PacketHeader::decode(&mut r).expect("hdr").id, packet_id::PLAYER_LIST);
        assert_eq!(r.read_var_u32().expect("count"), 1);
        assert_eq!(r.read_var_u32().expect("outer add"), 1);
        assert_eq!(r.read_u8().expect("inner add"), 0);

        let mut buf = BytesMut::new();
        encode_player_list_remove(&[[0; 16]], &mut buf);
        let mut r = Reader::new(&buf);
        assert_eq!(PacketHeader::decode(&mut r).expect("hdr").id, packet_id::PLAYER_LIST);
        assert_eq!(r.read_var_u32().expect("count"), 1);
        assert_eq!(r.read_var_u32().expect("outer remove"), 0);
        assert_eq!(r.read_u8().expect("inner remove"), 1);
    }

    #[test]
    fn move_player_adds_eye_height_and_block_events_encode_cleanly() {
        let mut buf = BytesMut::new();
        encode_move_player(5, [1.5, -60.0, 2.5], 10.0, 45.0, true, &mut buf);
        let mut r = Reader::new(&buf);
        assert_eq!(PacketHeader::decode(&mut r).expect("hdr").id, packet_id::MOVE_PLAYER);
        assert_eq!(r.read_var_u64().expect("id"), 5);
        assert!((r.read_f32_le().expect("x") - 1.5).abs() < 1e-4);
        assert!((r.read_f32_le().expect("y") - (-58.38)).abs() < 1e-4);
        assert!((r.read_f32_le().expect("z") - 2.5).abs() < 1e-4);

        let pos = BlockPos::new(1, -61, 2);
        encode_update_block(pos, BlockId(99), &mut buf);
        let mut ur = Reader::new(&buf);
        assert_eq!(PacketHeader::decode(&mut ur).expect("hdr").id, packet_id::UPDATE_BLOCK);
        assert_eq!(ur.read_var_i32().expect("x"), 1);
        assert_eq!(ur.read_var_i32().expect("y"), -61);
        assert_eq!(ur.read_var_i32().expect("z"), 2);
        assert_eq!(ur.read_var_u32().expect("rt"), 99);

        encode_destroy_block_particles(pos, BlockId(77), &mut buf);
        let mut dr = Reader::new(&buf);
        assert_eq!(PacketHeader::decode(&mut dr).expect("hdr").id, packet_id::LEVEL_EVENT);
        assert_eq!(dr.read_var_i32().expect("ev"), LEVEL_EVENT_DESTROY_BLOCK);

        encode_place_sound(pos, BlockId(77), &mut buf);
        let mut sr = Reader::new(&buf);
        assert_eq!(
            PacketHeader::decode(&mut sr).expect("hdr").id,
            packet_id::LEVEL_SOUND_EVENT
        );
        assert_eq!(sr.read_string_var_u32(32).expect("sound"), "place");
    }
}
