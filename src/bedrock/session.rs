use std::collections::HashSet;

use bytes::{Bytes, BytesMut};

use crate::bedrock::auth::{PlayerIdentity, decode_login_request};
use crate::bedrock::batch::{decode_batch, encode_batch};
use crate::bedrock::catalog::Catalog;
use crate::bedrock::cipher::{ServerHandshake, SessionCipher};
use crate::bedrock::inventory::{Inventory, StackRequestEntry, group_by_container};
use crate::bedrock::multiplayer::{PlayerSnapshot, encode_player_list_add};
use crate::bedrock::packet::{
    self, ClientPacket, INTERACT_OPEN_INVENTORY, INPUT_FLAG_START_FLYING, INPUT_FLAG_STOP_FLYING,
    PACK_ALL_DOWNLOADED, PACK_COMPLETED, PACK_REFUSED, PACK_SEND_PACKS, PLAY_STATUS_LOGIN_SUCCESS,
    PLAY_STATUS_PLAYER_SPAWN, STACK_RESPONSE_STATUS_ERROR, STACK_RESPONSE_STATUS_OK,
    WINDOW_ARMOR, WINDOW_INVENTORY, WINDOW_OFFHAND,
};
use crate::bedrock::{BatchFraming, PROTOCOL_VERSION};
use crate::engine::TransportKind;
use crate::world::{BlockId, BlockPos, ChunkPos, World};

const DEFAULT_SPAWN_POS: [f32; 3] = [0.5, -60.0, 0.5];
const MAX_CHUNK_RADIUS: i32 = 16;
const GAME_TYPE_SURVIVAL: i32 = 0;
const GAME_TYPE_CREATIVE: i32 = 1;
const GAME_TYPE_SPECTATOR: i32 = 6;

pub struct AwaitingSettings;
pub struct AwaitingLogin;
pub struct AwaitingHandshake {
    identity: PlayerIdentity,
}
pub struct AwaitingPacks {
    identity: PlayerIdentity,
    inventory: Inventory,
}
pub struct Spawning {
    identity: PlayerIdentity,
    inventory: Inventory,
}
pub struct Playing {
    identity: PlayerIdentity,
    position: [f32; 3],
    yaw: f32,
    pitch: f32,
    flying: bool,
    sent_chunks: HashSet<(i32, i32)>,
    inventory: Inventory,
}

pub enum SessionPhase {
    AwaitingSettings(AwaitingSettings),
    AwaitingLogin(AwaitingLogin),
    AwaitingHandshake(AwaitingHandshake),
    AwaitingPacks(AwaitingPacks),
    Spawning(Spawning),
    Playing(Playing),
}

#[derive(PartialEq, Debug)]
pub enum SessionAction {
    SendBatch(Bytes),
    Broadcast(Bytes),
    Spawned(PlayerSnapshot),
    Moved {
        entity_id: i64,
        pos: [f32; 3],
        yaw: f32,
        pitch: f32,
        on_ground: bool,
    },
    Animated {
        entity_id: i64,
        action: u8,
    },
    BreakBlock {
        pos: BlockPos,
    },
    PlaceBlock {
        pos: BlockPos,
        block: BlockId,
        consume: bool,
    },
    Chat {
        sender: String,
        message: String,
    },
    Disconnect(&'static str),
}

pub struct BedrockSession {
    entity_id: i64,
    transport: TransportKind,
    world_name: String,
    gamemode: i32,
    catalog: &'static Catalog,
    framing: BatchFraming,
    cipher: Option<SessionCipher>,
    phase: SessionPhase,
    pkt_scratch: BytesMut,
    batch_scratch: BytesMut,
    inbound_scratch: Vec<Bytes>,
}

impl BedrockSession {
    #[must_use]
    pub fn new(
        entity_id: i64,
        transport: TransportKind,
        world_name: String,
        gamemode: i32,
        catalog: &'static Catalog,
    ) -> Self {
        Self {
            entity_id,
            transport,
            world_name,
            gamemode,
            catalog,
            framing: BatchFraming {
                prefix_0xfe: transport == TransportKind::RakNet,
                compressed: false,
            },
            cipher: None,
            phase: SessionPhase::AwaitingSettings(AwaitingSettings),
            pkt_scratch: BytesMut::with_capacity(4096),
            batch_scratch: BytesMut::with_capacity(4096),
            inbound_scratch: Vec::with_capacity(8),
        }
    }

    #[must_use]
    pub const fn gamemode(&self) -> i32 {
        self.gamemode
    }

    #[must_use]
    pub fn snapshot(&self) -> Option<PlayerSnapshot> {
        let SessionPhase::Playing(p) = &self.phase else {
            return None;
        };
        Some(PlayerSnapshot {
            entity_id: self.entity_id,
            uuid: p.identity.uuid,
            name: p.identity.display_name.clone(),
            xuid: p.identity.xuid.clone(),
            playfab_id: p.identity.playfab_id.clone(),
            gamemode: self.gamemode,
            position: p.position,
            yaw: p.yaw,
            pitch: p.pitch,
            flying: p.flying,
        })
    }

    fn spawn_snapshot(&self, identity: &PlayerIdentity) -> PlayerSnapshot {
        PlayerSnapshot {
            entity_id: self.entity_id,
            uuid: identity.uuid,
            name: identity.display_name.clone(),
            xuid: identity.xuid.clone(),
            playfab_id: identity.playfab_id.clone(),
            gamemode: self.gamemode,
            position: DEFAULT_SPAWN_POS,
            yaw: 0.0,
            pitch: 0.0,
            flying: false,
        }
    }

    pub fn feed_batch(&mut self, raw: &[u8], world: &mut World, out: &mut Vec<SessionAction>) {
        self.inbound_scratch.clear();
        let mut packets = std::mem::take(&mut self.inbound_scratch);
        let decoded = decode_batch(raw, self.framing, self.cipher.as_mut(), &mut packets);
        if decoded.is_err() {
            self.inbound_scratch = packets;
            out.push(SessionAction::Disconnect("malformed bedrock batch"));
            return;
        }

        for pkt_bytes in &packets {
            match packet::decode_client_packet(pkt_bytes) {
                Ok(pkt) => self.handle_packet(pkt, world, out),
                Err(_) => {
                    self.inbound_scratch = packets;
                    out.push(SessionAction::Disconnect("malformed bedrock packet"));
                    return;
                }
            }
            if out.iter().any(|a| matches!(a, SessionAction::Disconnect(_))) {
                self.inbound_scratch = packets;
                return;
            }
        }
        self.inbound_scratch = packets;
    }

    pub fn send_packets(&mut self, pkts: &[Bytes], out: &mut Vec<SessionAction>) {
        self.emit_packets(pkts, out);
    }

    pub fn send_chat(&mut self, msg: &str, out: &mut Vec<SessionAction>) {
        packet::encode_text_raw(msg, &mut self.pkt_scratch);
        let pkt = self.pkt_scratch.split().freeze();
        self.emit_packets(&[pkt], out);
    }

    fn handle_packet(
        &mut self,
        pkt: ClientPacket,
        world: &mut World,
        out: &mut Vec<SessionAction>,
    ) {
        match (&mut self.phase, pkt) {
            (SessionPhase::AwaitingSettings(_), ClientPacket::RequestNetworkSettings { protocol }) => {
                if protocol != PROTOCOL_VERSION {
                    packet::encode_disconnect(0, "Unsupported Minecraft version", &mut self.pkt_scratch);
                    let pkt = self.pkt_scratch.split().freeze();
                    self.emit_packets(&[pkt], out);
                    out.push(SessionAction::Disconnect("incompatible bedrock protocol"));
                    return;
                }
                packet::encode_network_settings(0, &mut self.pkt_scratch);
                let settings = self.pkt_scratch.split().freeze();
                self.emit_packets(&[settings], out);
                self.framing.compressed = true;
                self.phase = SessionPhase::AwaitingLogin(AwaitingLogin);
            }
            (SessionPhase::AwaitingLogin(_), ClientPacket::Login { protocol, payload }) => {
                if protocol != PROTOCOL_VERSION {
                    packet::encode_disconnect(0, "Unsupported Minecraft version", &mut self.pkt_scratch);
                    let pkt = self.pkt_scratch.split().freeze();
                    self.emit_packets(&[pkt], out);
                    out.push(SessionAction::Disconnect("incompatible login protocol"));
                    return;
                }
                let Ok(identity) = decode_login_request(&payload) else {
                    packet::encode_disconnect(0, "Invalid login token", &mut self.pkt_scratch);
                    let pkt = self.pkt_scratch.split().freeze();
                    self.emit_packets(&[pkt], out);
                    out.push(SessionAction::Disconnect("invalid login token"));
                    return;
                };

                if self.transport == TransportKind::RakNet
                    && let Some(client_pub) = &identity.client_key
                {
                    let hs = ServerHandshake::generate();
                    if let Ok(jwt) = hs.sign_handshake_jwt() {
                        packet::encode_server_handshake(&jwt, &mut self.pkt_scratch);
                        let hs_pkt = self.pkt_scratch.split().freeze();
                        self.emit_packets(&[hs_pkt], out);
                        self.cipher = Some(hs.derive_cipher(client_pub));
                        self.phase = SessionPhase::AwaitingHandshake(AwaitingHandshake { identity });
                        return;
                    }
                }

                self.send_login_success_and_packs(out);
                self.phase = SessionPhase::AwaitingPacks(AwaitingPacks {
                    identity,
                    inventory: Inventory::new(),
                });
            }
            (SessionPhase::AwaitingHandshake(_), ClientPacket::ClientToServerHandshake) => {
                let SessionPhase::AwaitingHandshake(taken) = std::mem::replace(
                    &mut self.phase,
                    SessionPhase::AwaitingSettings(AwaitingSettings),
                ) else {
                    return;
                };
                self.send_login_success_and_packs(out);
                self.phase = SessionPhase::AwaitingPacks(AwaitingPacks {
                    identity: taken.identity,
                    inventory: Inventory::new(),
                });
            }
            (
                SessionPhase::AwaitingPacks(_),
                ClientPacket::ResourcePackClientResponse { status },
            ) => match status {
                PACK_REFUSED => out.push(SessionAction::Disconnect("resource packs refused")),
                PACK_SEND_PACKS | PACK_ALL_DOWNLOADED => {
                    packet::encode_resource_pack_stack(&mut self.pkt_scratch);
                    let stack = self.pkt_scratch.split().freeze();
                    self.emit_packets(&[stack], out);
                }
                PACK_COMPLETED => {
                    let SessionPhase::AwaitingPacks(taken) = std::mem::replace(
                        &mut self.phase,
                        SessionPhase::AwaitingSettings(AwaitingSettings),
                    ) else {
                        return;
                    };
                    self.send_start_game_sequence(&taken.identity, &taken.inventory, out);
                    self.phase = SessionPhase::Spawning(Spawning {
                        identity: taken.identity,
                        inventory: taken.inventory,
                    });
                }
                _ => {}
            },
            (SessionPhase::Spawning(_), ClientPacket::RequestChunkRadius { radius }) => {
                let clamped = radius.clamp(2, MAX_CHUNK_RADIUS);
                let SessionPhase::Spawning(taken) = std::mem::replace(
                    &mut self.phase,
                    SessionPhase::AwaitingSettings(AwaitingSettings),
                ) else {
                    return;
                };
                let mut sent_chunks = HashSet::new();
                self.send_chunk_radius_and_chunks(
                    DEFAULT_SPAWN_POS,
                    clamped,
                    world,
                    &mut sent_chunks,
                    out,
                );

                packet::encode_play_status(PLAY_STATUS_PLAYER_SPAWN, &mut self.pkt_scratch);
                let spawn = self.pkt_scratch.split().freeze();
                self.emit_packets(&[spawn], out);

                let snapshot = self.spawn_snapshot(&taken.identity);
                self.phase = SessionPhase::Playing(Playing {
                    identity: taken.identity,
                    position: DEFAULT_SPAWN_POS,
                    yaw: 0.0,
                    pitch: 0.0,
                    flying: false,
                    sent_chunks,
                    inventory: taken.inventory,
                });
                out.push(SessionAction::Spawned(snapshot));
            }
            (SessionPhase::Playing(p), ClientPacket::RequestChunkRadius { radius }) => {
                let clamped = radius.clamp(2, MAX_CHUNK_RADIUS);
                let pos = p.position;
                let mut sent = std::mem::take(&mut p.sent_chunks);
                self.send_chunk_radius_and_chunks(pos, clamped, world, &mut sent, out);
                if let SessionPhase::Playing(p2) = &mut self.phase {
                    p2.sent_chunks = sent;
                }
            }
            (
                SessionPhase::Playing(p),
                ClientPacket::PlayerAuthInput {
                    pitch,
                    yaw,
                    position,
                    input_flags,
                    block_breaks,
                    place_attempt,
                },
            ) => {
                let feet = [position[0], position[1] - 1.62, position[2]];
                let moved = (feet[0] - p.position[0]).abs() > 1e-4
                    || (feet[1] - p.position[1]).abs() > 1e-4
                    || (feet[2] - p.position[2]).abs() > 1e-4
                    || (yaw - p.yaw).abs() > 0.1
                    || (pitch - p.pitch).abs() > 0.1;
                p.position = feet;
                p.yaw = yaw;
                p.pitch = pitch;

                let mut flying_changed = false;
                if input_flags.contains(&INPUT_FLAG_START_FLYING) && !p.flying {
                    p.flying = true;
                    flying_changed = true;
                } else if input_flags.contains(&INPUT_FLAG_STOP_FLYING) && p.flying {
                    p.flying = false;
                    flying_changed = true;
                }

                if moved {
                    let below = BlockPos::new(
                        feet[0].floor() as i32,
                        (feet[1] - 0.1).floor() as i32,
                        feet[2].floor() as i32,
                    );
                    let on_ground = world.block_at(below) != world.palette().air;
                    out.push(SessionAction::Moved {
                        entity_id: self.entity_id,
                        pos: feet,
                        yaw,
                        pitch,
                        on_ground,
                    });
                }

                for pos in block_breaks {
                    out.push(SessionAction::BreakBlock { pos });
                }
                if let Some((clicked, face, held_rt)) = place_attempt
                    && let Some(action) =
                        Self::validated_place(self.gamemode, p, clicked, face, held_rt.0)
                {
                    out.push(action);
                }

                if flying_changed {
                    let flying = p.flying;
                    packet::encode_abilities(self.entity_id, self.gamemode, flying, &mut self.pkt_scratch);
                    let ab = self.pkt_scratch.split().freeze();
                    self.emit_packets(&[ab], out);
                }
            }
            (
                SessionPhase::Playing(p),
                ClientPacket::PlaceBlock {
                    clicked_pos,
                    face,
                    held_block,
                },
            ) => {
                if let Some(action) =
                    Self::validated_place(self.gamemode, p, clicked_pos, face, held_block.0)
                {
                    out.push(action);
                }
            }
            (SessionPhase::Playing(p), ClientPacket::Interact { action_type }) => {
                if action_type == INTERACT_OPEN_INVENTORY && !p.inventory.is_opened() {
                    p.inventory.set_opened(true);
                    packet::encode_container_open(
                        WINDOW_INVENTORY,
                        BlockPos::new(
                            p.position[0].floor() as i32,
                            p.position[1].floor() as i32,
                            p.position[2].floor() as i32,
                        ),
                        &mut self.pkt_scratch,
                    );
                    let open = self.pkt_scratch.split().freeze();
                    self.emit_packets(&[open], out);
                }
            }
            (SessionPhase::Playing(p), ClientPacket::ContainerClose { window_id }) => {
                match window_id {
                    WINDOW_INVENTORY => {
                        p.inventory.set_opened(false);
                        packet::encode_container_close(WINDOW_INVENTORY, 0, &mut self.pkt_scratch);
                        let close = self.pkt_scratch.split().freeze();
                        self.emit_packets(&[close], out);
                    }
                    0xff => p.inventory.set_opened(false),
                    other => {
                        packet::encode_container_close(other, 0, &mut self.pkt_scratch);
                        let close = self.pkt_scratch.split().freeze();
                        self.emit_packets(&[close], out);
                    }
                }
            }
            (
                SessionPhase::Playing(p),
                ClientPacket::MobEquipment {
                    hotbar_slot,
                    window_id,
                },
            ) => {
                if window_id == WINDOW_INVENTORY
                    && p.inventory.select_hotbar(hotbar_slot).is_ok()
                {
                    packet::encode_mob_equipment(
                        self.entity_id as u64,
                        p.inventory.held_item(),
                        p.inventory.held_slot(),
                        WINDOW_INVENTORY,
                        &mut self.pkt_scratch,
                    );
                    let equipment = self.pkt_scratch.split().freeze();
                    out.push(SessionAction::Broadcast(equipment));
                }
            }
            (SessionPhase::Playing(_), ClientPacket::ItemStackRequest { entries }) => {
                self.handle_stack_request(&entries, out);
            }
            (SessionPhase::Playing(_), ClientPacket::Animate { action_type }) => {
                out.push(SessionAction::Animated {
                    entity_id: self.entity_id,
                    action: action_type,
                });
            }
            (SessionPhase::Playing(p), ClientPacket::TextChat { message }) => {
                let clean = message.trim();
                if !clean.is_empty() {
                    out.push(SessionAction::Chat {
                        sender: p.identity.display_name.clone(),
                        message: clean.to_owned(),
                    });
                }
            }
            (SessionPhase::Playing(_), ClientPacket::SetLocalPlayerAsInitialised)
            | (_, ClientPacket::Ignored) => {}
            _ => {}
        }
    }

    /// Server-authoritative placement: the client may only place what the held slot
    /// actually contains; the runtime id it reports must match ours.
    fn validated_place(
        gamemode: i32,
        p: &Playing,
        clicked: BlockPos,
        face: u8,
        held_runtime_id: u32,
    ) -> Option<SessionAction> {
        let block = p.inventory.held_item().block()?;
        if block.0 != held_runtime_id {
            return None;
        }
        Some(SessionAction::PlaceBlock {
            pos: clicked.offset_face(face),
            block,
            consume: gamemode == GAME_TYPE_SURVIVAL,
        })
    }

    fn handle_stack_request(
        &mut self,
        entries: &[StackRequestEntry],
        out: &mut Vec<SessionAction>,
    ) {
        let SessionPhase::Playing(p) = &mut self.phase else {
            return;
        };
        // The inventory is detached so codecs can run against session buffers while it
        // is being mutated; it is always returned, even for rejected requests.
        let mut inventory = std::mem::take(&mut p.inventory);
        let creative =
            self.gamemode == GAME_TYPE_CREATIVE || self.gamemode == GAME_TYPE_SPECTATOR;
        let before_held = inventory.held_item().clone();
        let before_armor = inventory.armor().clone();
        let before_offhand = inventory.offhand().clone();

        let mut responses = Vec::with_capacity(entries.len());
        for entry in entries {
            let containers = inventory
                .apply_request(self.catalog, entry, creative)
                .map(|updates| group_by_container(&updates));
            responses.push(match containers {
                Ok(groups) => packet::StackResponseEntry {
                    status: STACK_RESPONSE_STATUS_OK,
                    request_id: entry.request_id,
                    containers: groups,
                },
                Err(_) => packet::StackResponseEntry {
                    status: STACK_RESPONSE_STATUS_ERROR,
                    request_id: entry.request_id,
                    containers: Vec::new(),
                },
            });
        }
        packet::encode_item_stack_response(&responses, &mut self.pkt_scratch);
        let response = self.pkt_scratch.split().freeze();
        self.emit_packets(&[response], out);

        let held_changed = inventory.held_item() != &before_held;
        let armor_changed = inventory.armor() != &before_armor;
        let offhand_changed = inventory.offhand() != &before_offhand;
        if held_changed {
            let slot = inventory.held_slot();
            packet::encode_mob_equipment(
                self.entity_id as u64,
                inventory.held_item(),
                slot,
                WINDOW_INVENTORY,
                &mut self.pkt_scratch,
            );
            let equipment = self.pkt_scratch.split().freeze();
            out.push(SessionAction::Broadcast(equipment));
        }
        if armor_changed {
            packet::encode_mob_armour_equipment(
                self.entity_id as u64,
                inventory.armor(),
                &mut self.pkt_scratch,
            );
            let armor = self.pkt_scratch.split().freeze();
            out.push(SessionAction::Broadcast(armor));
        }
        if offhand_changed {
            packet::encode_mob_equipment(
                self.entity_id as u64,
                inventory.offhand(),
                0,
                WINDOW_OFFHAND,
                &mut self.pkt_scratch,
            );
            let offhand = self.pkt_scratch.split().freeze();
            out.push(SessionAction::Broadcast(offhand));
        }

        if let SessionPhase::Playing(p) = &mut self.phase {
            p.inventory = inventory;
        }
    }

    /// Consumes the held stack after the engine accepted a survival placement and
    /// notifies the owner plus observers.
    pub fn consume_held_equipment(&mut self, out: &mut Vec<SessionAction>) {
        let SessionPhase::Playing(p) = &mut self.phase else {
            return;
        };
        if !p.inventory.consume_held() {
            return;
        }
        let slot = p.inventory.held_slot();
        packet::encode_mob_equipment(
            self.entity_id as u64,
            p.inventory.held_item(),
            slot,
            WINDOW_INVENTORY,
            &mut self.pkt_scratch,
        );
        out.push(SessionAction::SendBatch(self.pkt_scratch.split().freeze()));
        packet::encode_mob_equipment(
            self.entity_id as u64,
            p.inventory.held_item(),
            slot,
            WINDOW_INVENTORY,
            &mut self.pkt_scratch,
        );
        out.push(SessionAction::Broadcast(self.pkt_scratch.split().freeze()));
    }

    fn send_login_success_and_packs(&mut self, out: &mut Vec<SessionAction>) {
        packet::encode_play_status(PLAY_STATUS_LOGIN_SUCCESS, &mut self.pkt_scratch);
        let ok = self.pkt_scratch.split().freeze();
        packet::encode_resource_packs_info(&mut self.pkt_scratch);
        let packs = self.pkt_scratch.split().freeze();
        self.emit_packets(&[ok, packs], out);
    }

    fn send_start_game_sequence(
        &mut self,
        identity: &PlayerIdentity,
        inventory: &Inventory,
        out: &mut Vec<SessionAction>,
    ) {
        let mut pkts = Vec::with_capacity(12);
        if packet::encode_jigsaw_structure_data(&mut self.pkt_scratch).is_ok() {
            pkts.push(self.pkt_scratch.split().freeze());
        }
        packet::encode_voxel_shapes(&mut self.pkt_scratch);
        pkts.push(self.pkt_scratch.split().freeze());

        if packet::encode_start_game(
            self.entity_id,
            self.gamemode,
            &self.world_name,
            &mut self.pkt_scratch,
        )
        .is_ok()
        {
            pkts.push(self.pkt_scratch.split().freeze());
        }
        packet::encode_item_registry(self.catalog, &mut self.pkt_scratch);
        pkts.push(self.pkt_scratch.split().freeze());
        packet::encode_empty_biome_definitions(&mut self.pkt_scratch);
        pkts.push(self.pkt_scratch.split().freeze());
        packet::encode_creative_content(self.catalog, &mut self.pkt_scratch);
        pkts.push(self.pkt_scratch.split().freeze());
        packet::encode_inventory_content(
            u32::from(WINDOW_INVENTORY),
            inventory.main(),
            &mut self.pkt_scratch,
        );
        pkts.push(self.pkt_scratch.split().freeze());
        packet::encode_inventory_content(
            u32::from(WINDOW_ARMOR),
            inventory.armor(),
            &mut self.pkt_scratch,
        );
        pkts.push(self.pkt_scratch.split().freeze());
        packet::encode_inventory_content(
            u32::from(WINDOW_OFFHAND),
            std::slice::from_ref(inventory.offhand()),
            &mut self.pkt_scratch,
        );
        pkts.push(self.pkt_scratch.split().freeze());
        packet::encode_player_actor_data(
            self.entity_id as u64,
            &identity.display_name,
            &mut self.pkt_scratch,
        );
        pkts.push(self.pkt_scratch.split().freeze());
        packet::encode_default_attributes(self.entity_id as u64, &mut self.pkt_scratch);
        pkts.push(self.pkt_scratch.split().freeze());
        packet::encode_abilities(self.entity_id, self.gamemode, false, &mut self.pkt_scratch);
        pkts.push(self.pkt_scratch.split().freeze());

        // The client tracks itself in the player list and only accepts entries
        // for other players once its own entry is present.
        let self_entry = self.spawn_snapshot(identity);
        encode_player_list_add(&[&self_entry], &mut self.pkt_scratch);
        pkts.push(self.pkt_scratch.split().freeze());

        self.emit_packets(&pkts, out);
    }

    fn send_chunk_radius_and_chunks(
        &mut self,
        pos: [f32; 3],
        radius: i32,
        world: &mut World,
        sent: &mut HashSet<(i32, i32)>,
        out: &mut Vec<SessionAction>,
    ) {
        let center_x = (pos[0].floor() as i32).div_euclid(16);
        let center_z = (pos[2].floor() as i32).div_euclid(16);

        packet::encode_chunk_radius_updated(radius, &mut self.pkt_scratch);
        let cr = self.pkt_scratch.split().freeze();
        packet::encode_network_chunk_publisher_update(
            [pos[0] as i32, pos[1] as i32, pos[2] as i32],
            ((radius + 1) as u32) << 4,
            &mut self.pkt_scratch,
        );
        let pub_up = self.pkt_scratch.split().freeze();
        self.emit_packets(&[cr, pub_up], out);

        let mut coords: Vec<(i32, i32)> = Vec::new();
        for dx in -radius..=radius {
            for dz in -radius..=radius {
                if dx * dx + dz * dz <= radius * radius {
                    let coord = (center_x + dx, center_z + dz);
                    if sent.insert(coord) {
                        coords.push(coord);
                    }
                }
            }
        }
        coords.sort_by_key(|&(cx, cz)| (cx - center_x).pow(2) + (cz - center_z).pow(2));

        let mut batch = Vec::with_capacity(8);
        for (cx, cz) in coords {
            batch.push(world.chunk_packet(ChunkPos { x: cx, z: cz }));
            if batch.len() >= 8 {
                self.emit_packets(&batch, out);
                batch.clear();
            }
        }
        if !batch.is_empty() {
            self.emit_packets(&batch, out);
        }
    }

    fn emit_packets(&mut self, pkts: &[Bytes], out: &mut Vec<SessionAction>) {
        if encode_batch(pkts, self.framing, self.cipher.as_mut(), &mut self.batch_scratch).is_ok()
        {
            out.push(SessionAction::SendBatch(self.batch_scratch.split().freeze()));
        }
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use bytes::BufMut;

    use super::*;
    use crate::bedrock::{PacketHeader, packet_id};
    use crate::wire::{write_string_var_u32, write_var_i32, write_var_u32};

    fn make_client_pkt(id: u16, body: impl FnOnce(&mut BytesMut)) -> Bytes {
        let mut buf = BytesMut::new();
        PacketHeader::new(id).encode(&mut buf);
        body(&mut buf);
        buf.freeze()
    }

    #[test]
    fn full_nethernet_spawn_and_midgame_chunk_radius_skips_player_spawn() {
        let mut world = World::new();
        let mut session = BedrockSession::new(
            1,
            TransportKind::NetherNet,
            "world".into(),
            1,
            Catalog::embedded().expect("embedded asset is valid"),
        );
        let client_framing_pre = BatchFraming {
            prefix_0xfe: false,
            compressed: false,
        };
        let client_framing_post = BatchFraming {
            prefix_0xfe: false,
            compressed: true,
        };
        let mut batch_buf = BytesMut::new();
        let mut actions = Vec::new();

        let req = make_client_pkt(packet_id::REQUEST_NETWORK_SETTINGS, |b| {
            b.put_i32(PROTOCOL_VERSION);
        });
        encode_batch(&[req], client_framing_pre, None, &mut batch_buf).expect("enc");
        session.feed_batch(&batch_buf, &mut world, &mut actions);
        assert_eq!(actions.len(), 1);

        let jwt = format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES384"}"#),
            URL_SAFE_NO_PAD.encode(br#"{"xid":"12345","xname":"Steve","mid":"PF1"}"#)
        );
        let env = serde_json::json!({ "Token": jwt }).to_string();
        let login = make_client_pkt(packet_id::LOGIN, |b| {
            b.put_i32(PROTOCOL_VERSION);
            let mut req_blob = BytesMut::new();
            req_blob.put_i32_le(env.len() as i32);
            req_blob.put_slice(env.as_bytes());
            write_var_u32(b, req_blob.len() as u32);
            b.put_slice(&req_blob);
        });
        actions.clear();
        encode_batch(&[login], client_framing_post, None, &mut batch_buf).expect("enc");
        session.feed_batch(&batch_buf, &mut world, &mut actions);

        let done_packs = make_client_pkt(packet_id::RESOURCE_PACK_CLIENT_RESPONSE, |b| {
            write_var_u32(b, PACK_COMPLETED);
            write_string_var_u32(b, "resourcepackstackfinished");
        });
        actions.clear();
        encode_batch(&[done_packs], client_framing_post, None, &mut batch_buf).expect("enc");
        session.feed_batch(&batch_buf, &mut world, &mut actions);

        let expected_uuid = crate::bedrock::auth::derive_uuid_from_xuid("12345");
        let mut spawn_packets = Vec::new();
        for act in &actions {
            if let SessionAction::SendBatch(raw) = act {
                decode_batch(raw, client_framing_post, None, &mut spawn_packets).expect("dec");
            }
        }
        let self_entry = spawn_packets.iter().find_map(|p| {
            let mut r = crate::wire::Reader::new(p.as_ref());
            let hdr = PacketHeader::decode(&mut r).expect("hdr");
            (hdr.id == packet_id::PLAYER_LIST).then(|| {
                assert_eq!(r.read_var_u32().expect("count"), 1);
                assert_eq!(r.read_var_u32().expect("variant"), 1);
                let legacy_type = r.read_u8().expect("list type");
                assert_eq!(legacy_type, 0); // PlayerListActionAdd legacy type
                let wire = r.take(16).expect("uuid");
                let mut uuid = [0u8; 16];
                for i in 0..8 {
                    uuid[7 - i] = wire[i];
                    uuid[15 - i] = wire[8 + i];
                }
                let raw_id = r.read_var_u64().expect("entity id");
                let entity_id = ((raw_id >> 1) as i64) ^ -((raw_id & 1) as i64);
                (
                    uuid,
                    entity_id,
                    r.read_string_var_u32(16).expect("name").to_owned(),
                )
            })
        });
        let (uuid, entity_id, name) = self_entry.expect("own PlayerList entry is sent during spawn");
        assert_eq!(uuid, expected_uuid);
        assert_eq!(entity_id, 1);
        assert_eq!(name, "Steve");

        let rcr1 = make_client_pkt(packet_id::REQUEST_CHUNK_RADIUS, |b| {
            write_var_i32(b, 2);
            b.put_u8(16);
        });
        actions.clear();
        encode_batch(&[rcr1], client_framing_post, None, &mut batch_buf).expect("enc");
        session.feed_batch(&batch_buf, &mut world, &mut actions);
        assert!(session.snapshot().is_some());
        assert!(actions.iter().any(|a| matches!(
            a,
            SessionAction::Spawned(s) if s.entity_id == 1 && s.name == "Steve" && s.playfab_id == "PF1"
        )));

        let rcr2 = make_client_pkt(packet_id::REQUEST_CHUNK_RADIUS, |b| {
            write_var_i32(b, 3);
            b.put_u8(16);
        });
        actions.clear();
        encode_batch(&[rcr2], client_framing_post, None, &mut batch_buf).expect("enc");
        session.feed_batch(&batch_buf, &mut world, &mut actions);
        let mut decoded = Vec::new();
        for act in &actions {
            if let SessionAction::SendBatch(raw) = act {
                decode_batch(raw, client_framing_post, None, &mut decoded).expect("dec");
                for p in &decoded {
                    let mut pr = crate::wire::Reader::new(p);
                    let hdr = PacketHeader::decode(&mut pr).expect("hdr");
                    assert_ne!(hdr.id, packet_id::PLAY_STATUS);
                }
            }
        }
    }
}
