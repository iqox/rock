use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use slab::Slab;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior};
use tracing::{info, warn};

use crate::bedrock::catalog::Catalog;
use crate::bedrock::multiplayer::{
    PlayerSnapshot, encode_add_player, encode_animate, encode_destroy_block_particles,
    encode_move_player, encode_place_sound, encode_player_list_add, encode_player_list_remove,
    encode_remove_actor, encode_update_block,
};
use crate::bedrock::packet::encode_player_actor_data;
use crate::bedrock::session::{BedrockSession, SessionAction};
use crate::config::{Config, Mtu};
use crate::nethernet::SessionId;
use crate::peer::{OpeningPeer, PeerAction, PeerEvent, PeerId, PeerSlot};
use crate::raknet::{self, OfflinePacket, OutgoingOffline, PROTOCOL_VERSION, PacketKind};
use crate::world::storage::{ChunkStore, LevelDat, autosave_interval_ms};
use crate::world::{BlockId, BlockPos, Chunk, ChunkPos, World};

const TICK_INTERVAL: Duration = Duration::from_millis(50);
const MAX_PENDING_SAVES: usize = 8;

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum TransportKind {
    RakNet,
    NetherNet,
}

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
enum SessionKey {
    RakNet(PeerId),
    NetherNet(SessionId),
}

impl SessionKey {
    const fn transport(self) -> TransportKind {
        match self {
            Self::RakNet(_) => TransportKind::RakNet,
            Self::NetherNet(_) => TransportKind::NetherNet,
        }
    }

    const fn raw_id(self) -> u64 {
        match self {
            Self::RakNet(p) => p.0 as u64,
            Self::NetherNet(s) => s.0,
        }
    }
}

pub enum EngineInput {
    UdpPacket {
        from: SocketAddr,
        bytes: Bytes,
        now_ms: u64,
    },
    NetherNetOpened {
        id: SessionId,
        network_id: u64,
        addr: SocketAddr,
        outbound: mpsc::Sender<Bytes>,
    },
    NetherNetBatch {
        id: SessionId,
        bytes: Bytes,
    },
    NetherNetClosed {
        id: SessionId,
        reason: &'static str,
    },
    Tick {
        now_ms: u64,
    },
    Shutdown,
}

#[derive(Debug)]
pub enum EngineOutput {
    UdpSend { to: SocketAddr, bytes: Bytes },
    PeerConnected {
        transport: TransportKind,
        peer: u64,
        addr: SocketAddr,
        meta: i64,
    },
    PeerSpawned {
        transport: TransportKind,
        entity_id: i64,
        name: String,
    },
    PeerDisconnected {
        transport: TransportKind,
        peer: u64,
        reason: &'static str,
    },
    /// Edited chunks drained from the `World`, handed to the async edge for I/O.
    SaveWorld(Vec<(ChunkPos, Chunk)>),
}

pub struct UdpOutbound {
    pub to: SocketAddr,
    pub bytes: Bytes,
}

/// Exclusive owner of transport, Bedrock sessions, and contiguous `World` (zero locks).
pub struct Engine {
    config: Config,
    catalog: &'static Catalog,
    world: World,
    store: ChunkStore,
    last_autosave_ms: u64,
    peers: Slab<PeerSlot>,
    by_addr: HashMap<SocketAddr, PeerId>,
    nethernet_peers: HashMap<SessionId, mpsc::Sender<Bytes>>,
    sessions: HashMap<SessionKey, BedrockSession>,
    next_entity_id: i64,
    tx_scratch: BytesMut,
    pong_scratch: String,
    actions: Vec<PeerAction>,
    session_actions: Vec<SessionAction>,
}

impl Engine {
    #[must_use]
    pub fn new(config: Config, catalog: &'static Catalog) -> Self {
        let cap = config.max_peers.get();
        let store = ChunkStore::new(config.world_dir.clone());
        Self {
            config,
            catalog,
            world: World::new(),
            store,
            last_autosave_ms: 0,
            peers: Slab::with_capacity(cap),
            by_addr: HashMap::with_capacity(cap),
            nethernet_peers: HashMap::with_capacity(cap),
            sessions: HashMap::with_capacity(cap),
            next_entity_id: 1,
            tx_scratch: BytesMut::with_capacity(2048),
            pong_scratch: String::with_capacity(192),
            actions: Vec::with_capacity(8),
            session_actions: Vec::with_capacity(16),
        }
    }

    #[must_use]
    pub fn online_count(&self) -> usize {
        let raknet = self.peers.iter().filter(|(_, p)| p.is_connected()).count();
        raknet.saturating_add(self.nethernet_peers.len())
    }

    pub fn step(&mut self, input: EngineInput, out: &mut Vec<EngineOutput>) {
        match input {
            EngineInput::UdpPacket { from, bytes, now_ms } => {
                self.on_udp(from, bytes, now_ms, out);
            }
            EngineInput::NetherNetOpened {
                id,
                network_id,
                addr,
                outbound,
            } => {
                self.nethernet_peers.insert(id, outbound);
                let entity_id = self.alloc_entity_id();
                self.sessions.insert(
                    SessionKey::NetherNet(id),
                    BedrockSession::new(
                        entity_id,
                        TransportKind::NetherNet,
                        self.config.level_name.as_str().to_owned(),
                        self.config.game_type,
                        self.catalog,
                    ),
                );
                out.push(EngineOutput::PeerConnected {
                    transport: TransportKind::NetherNet,
                    peer: id.0,
                    addr,
                    meta: network_id as i64,
                });
            }
            EngineInput::NetherNetBatch { id, bytes } => {
                self.feed_bedrock_batch(SessionKey::NetherNet(id), &bytes, 0, out);
            }
            EngineInput::NetherNetClosed { id, reason } => {
                self.remove_session_and_notify(SessionKey::NetherNet(id), reason, 0, out);
            }
            EngineInput::Tick { now_ms } => self.on_tick(now_ms, out),
            EngineInput::Shutdown => self.on_shutdown(out),
        }
    }

    fn alloc_entity_id(&mut self) -> i64 {
        let id = self.next_entity_id;
        self.next_entity_id = self.next_entity_id.wrapping_add(1).max(1);
        id
    }

    fn on_udp(&mut self, from: SocketAddr, bytes: Bytes, now_ms: u64, out: &mut Vec<EngineOutput>) {
        let Some(&first) = bytes.first() else {
            return;
        };

        match raknet::classify_udp(first) {
            PacketKind::Offline => self.on_offline(from, &bytes, now_ms, out),
            PacketKind::Ack => self.dispatch_peer(from, PeerEvent::Ack { bytes, now_ms }, now_ms, out),
            PacketKind::Nack => {
                self.dispatch_peer(from, PeerEvent::Nack { bytes, now_ms }, now_ms, out);
            }
            PacketKind::Datagram => {
                self.dispatch_peer(from, PeerEvent::Datagram { bytes, now_ms }, now_ms, out);
            }
        }
    }

    fn on_offline(
        &mut self,
        from: SocketAddr,
        bytes: &[u8],
        now_ms: u64,
        out: &mut Vec<EngineOutput>,
    ) {
        let Ok(pkt) = raknet::decode_offline(bytes) else {
            return;
        };

        match pkt {
            OfflinePacket::UnconnectedPing { time, .. } => {
                self.config
                    .format_pong(self.online_count(), &mut self.pong_scratch);
                let reply = OutgoingOffline::UnconnectedPong {
                    time,
                    server_guid: self.config.server_guid,
                    motd: &self.pong_scratch,
                };
                raknet::encode_offline(&reply, &mut self.tx_scratch);
                out.push(EngineOutput::UdpSend {
                    to: from,
                    bytes: self.tx_scratch.split().freeze(),
                });
            }
            OfflinePacket::OpenConnectionRequest1 { protocol, mtu } => {
                if protocol != PROTOCOL_VERSION {
                    let reply = OutgoingOffline::IncompatibleProtocol {
                        protocol: PROTOCOL_VERSION,
                        server_guid: self.config.server_guid,
                    };
                    raknet::encode_offline(&reply, &mut self.tx_scratch);
                    out.push(EngineOutput::UdpSend {
                        to: from,
                        bytes: self.tx_scratch.split().freeze(),
                    });
                    return;
                }
                let negotiated = Mtu::clamp(mtu.raw().min(self.config.mtu_cap.raw()));
                if let Some(&id) = self.by_addr.get(&from) {
                    if let Some(PeerSlot::Opening(p)) = self.peers.get_mut(id.0) {
                        p.mtu = negotiated;
                        p.last_seen_ms = now_ms;
                    }
                } else {
                    if self.peers.len() >= self.config.max_peers.get() {
                        return;
                    }
                    let key = self.peers.insert(PeerSlot::Opening(OpeningPeer {
                        addr: from,
                        mtu: negotiated,
                        last_seen_ms: now_ms,
                    }));
                    self.by_addr.insert(from, PeerId(key));
                }

                let reply = OutgoingOffline::OpenConnectionReply1 {
                    server_guid: self.config.server_guid,
                    mtu: negotiated,
                };
                raknet::encode_offline(&reply, &mut self.tx_scratch);
                out.push(EngineOutput::UdpSend {
                    to: from,
                    bytes: self.tx_scratch.split().freeze(),
                });
            }
            OfflinePacket::OpenConnectionRequest2 { mtu, .. } => {
                let negotiated = Mtu::clamp(mtu.raw().min(self.config.mtu_cap.raw()));
                if let Some(&id) = self.by_addr.get(&from) {
                    if let Some(slot) = self.peers.get_mut(id.0) {
                        slot.promote_to_handshaking(negotiated, now_ms);
                    }
                } else {
                    if self.peers.len() >= self.config.max_peers.get() {
                        return;
                    }
                    let mut opening = PeerSlot::Opening(OpeningPeer {
                        addr: from,
                        mtu: negotiated,
                        last_seen_ms: now_ms,
                    });
                    opening.promote_to_handshaking(negotiated, now_ms);
                    let key = self.peers.insert(opening);
                    self.by_addr.insert(from, PeerId(key));
                }

                let reply = OutgoingOffline::OpenConnectionReply2 {
                    server_guid: self.config.server_guid,
                    client_addr: from,
                    mtu: negotiated,
                };
                raknet::encode_offline(&reply, &mut self.tx_scratch);
                out.push(EngineOutput::UdpSend {
                    to: from,
                    bytes: self.tx_scratch.split().freeze(),
                });
            }
        }
    }

    fn dispatch_peer(
        &mut self,
        from: SocketAddr,
        event: PeerEvent,
        now_ms: u64,
        out: &mut Vec<EngineOutput>,
    ) {
        let Some(&id) = self.by_addr.get(&from) else {
            return;
        };
        let Some(slot) = self.peers.get_mut(id.0) else {
            return;
        };
        self.actions.clear();
        slot.step(event, &mut self.tx_scratch, &mut self.actions);
        self.drain_peer_actions(id, from, now_ms, out);
    }

    fn on_tick(&mut self, now_ms: u64, out: &mut Vec<EngineOutput>) {
        let ids: Vec<PeerId> = self.peers.iter().map(|(k, _)| PeerId(k)).collect();
        for id in ids {
            let Some(slot) = self.peers.get_mut(id.0) else {
                continue;
            };
            let addr = slot.addr();
            self.actions.clear();
            slot.step(
                PeerEvent::Tick { now_ms },
                &mut self.tx_scratch,
                &mut self.actions,
            );
            self.drain_peer_actions(id, addr, now_ms, out);
        }
        self.autosave(now_ms, out);
    }

    /// Autosave cadence: edited chunks are drained on the tick and persisted by the
    /// async edge, so 20 TPS stepping never touches the disk.
    fn autosave(&mut self, now_ms: u64, out: &mut Vec<EngineOutput>) {
        if now_ms.saturating_sub(self.last_autosave_ms) < autosave_interval_ms(self.config.autosave_secs)
        {
            return;
        }
        self.last_autosave_ms = now_ms;
        let dirty = self.world.take_dirty();
        if !dirty.is_empty() {
            out.push(EngineOutput::SaveWorld(dirty));
        }
    }

    fn on_shutdown(&mut self, out: &mut Vec<EngineOutput>) {
        self.sessions.clear();
        let active_raknet: Vec<(PeerId, SocketAddr)> = self
            .peers
            .iter()
            .map(|(k, p)| (PeerId(k), p.addr()))
            .collect();
        for (id, addr) in active_raknet {
            self.peers.remove(id.0);
            self.by_addr.remove(&addr);
            out.push(EngineOutput::PeerDisconnected {
                transport: TransportKind::RakNet,
                peer: id.0 as u64,
                reason: "server shutdown",
            });
        }
        let active_nethernet: Vec<SessionId> = self.nethernet_peers.keys().copied().collect();
        for id in active_nethernet {
            self.nethernet_peers.remove(&id);
            out.push(EngineOutput::PeerDisconnected {
                transport: TransportKind::NetherNet,
                peer: id.0,
                reason: "server shutdown",
            });
        }
        let dirty = self.world.take_dirty();
        if !dirty.is_empty() {
            out.push(EngineOutput::SaveWorld(dirty));
        }
    }

    fn drain_peer_actions(
        &mut self,
        id: PeerId,
        addr: SocketAddr,
        now_ms: u64,
        out: &mut Vec<EngineOutput>,
    ) {
        let mut disconnect_reason: Option<&'static str> = None;
        let pending = std::mem::take(&mut self.actions);
        let mut batches = Vec::new();

        for action in pending {
            match action {
                PeerAction::SendUdp(bytes) => out.push(EngineOutput::UdpSend { to: addr, bytes }),
                PeerAction::SessionOpened { client_guid } => {
                    let entity_id = self.alloc_entity_id();
                    self.sessions.insert(
                        SessionKey::RakNet(id),
                        BedrockSession::new(
                            entity_id,
                            TransportKind::RakNet,
                            self.config.level_name.as_str().to_owned(),
                            self.config.game_type,
                            self.catalog,
                        ),
                    );
                    out.push(EngineOutput::PeerConnected {
                        transport: TransportKind::RakNet,
                        peer: id.0 as u64,
                        addr,
                        meta: client_guid,
                    });
                }
                PeerAction::GameBatch(bytes) => batches.push(bytes),
                PeerAction::Disconnected(reason) => disconnect_reason = Some(reason),
            }
        }

        for batch in batches {
            self.feed_bedrock_batch(SessionKey::RakNet(id), &batch, now_ms, out);
        }

        if let Some(reason) = disconnect_reason {
            self.remove_session_and_notify(SessionKey::RakNet(id), reason, now_ms, out);
        }
    }

    fn feed_bedrock_batch(
        &mut self,
        key: SessionKey,
        raw: &[u8],
        now_ms: u64,
        out: &mut Vec<EngineOutput>,
    ) {
        let Some(session) = self.sessions.get_mut(&key) else {
            return;
        };
        let mut actions = std::mem::take(&mut self.session_actions);
        actions.clear();
        session.feed_batch(raw, &mut self.world, &mut actions);

        let mut disconnect: Option<&'static str> = None;
        for action in actions.drain(..) {
            match action {
                SessionAction::SendBatch(bytes) => self.send_batch_to_peer(key, bytes, now_ms, out),
                SessionAction::Spawned(snapshot) => {
                    let name = snapshot.name.clone();
                    let entity_id = snapshot.entity_id;
                    self.on_player_spawned(key, &snapshot, now_ms, out);
                    self.broadcast_chat(&format!("§e{name} joined Rock"), now_ms, out);
                    out.push(EngineOutput::PeerSpawned {
                        transport: key.transport(),
                        entity_id,
                        name,
                    });
                }
                SessionAction::Moved {
                    entity_id,
                    pos,
                    yaw,
                    pitch,
                    on_ground,
                } => {
                    encode_move_player(entity_id as u64, pos, pitch, yaw, on_ground, &mut self.tx_scratch);
                    let pkt = self.tx_scratch.split().freeze();
                    self.broadcast_packets(Some(key), &[pkt], now_ms, out);
                }
                SessionAction::Animated { entity_id, action } => {
                    encode_animate(entity_id as u64, action, &mut self.tx_scratch);
                    let pkt = self.tx_scratch.split().freeze();
                    self.broadcast_packets(Some(key), &[pkt], now_ms, out);
                }
                SessionAction::BreakBlock { pos } => {
                    self.on_break_block(key, pos, now_ms, out);
                }
                SessionAction::PlaceBlock {
                    pos,
                    block,
                    consume,
                } => {
                    if self.on_place_block(pos, block, now_ms, out)
                        && consume
                        && let Some(session) = self.sessions.get_mut(&key)
                    {
                        let mut scratch = Vec::with_capacity(2);
                        session.consume_held_equipment(&mut scratch);
                        for action in scratch {
                            match action {
                                SessionAction::SendBatch(bytes) => {
                                    self.send_batch_to_peer(key, bytes, now_ms, out);
                                }
                                SessionAction::Broadcast(bytes) => {
                                    self.broadcast_packets(Some(key), &[bytes], now_ms, out);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                SessionAction::Broadcast(bytes) => {
                    self.broadcast_packets(Some(key), &[bytes], now_ms, out);
                }
                SessionAction::Chat { sender, message } => {
                    self.broadcast_chat(&format!("<{sender}> {message}"), now_ms, out);
                }
                SessionAction::Disconnect(reason) => disconnect = Some(reason),
            }
        }
        self.session_actions = actions;

        if let Some(reason) = disconnect {
            self.remove_session_and_notify(key, reason, now_ms, out);
        }
    }

    fn on_player_spawned(
        &mut self,
        joined_key: SessionKey,
        joined: &PlayerSnapshot,
        now_ms: u64,
        out: &mut Vec<EngineOutput>,
    ) {
        let mut existing = Vec::new();
        let mut other_keys = Vec::new();
        for (&k, sess) in &self.sessions {
            if k != joined_key
                && let Some(snap) = sess.snapshot()
            {
                existing.push(snap);
                other_keys.push(k);
            }
        }

        // Send existing players to newly spawned player (PlayerList BEFORE AddPlayer).
        if !existing.is_empty() {
            let refs: Vec<&PlayerSnapshot> = existing.iter().collect();
            encode_player_list_add(&refs, &mut self.tx_scratch);
            let mut pkts = Vec::with_capacity(1 + existing.len() * 2);
            pkts.push(self.tx_scratch.split().freeze());
            for peer in &existing {
                encode_add_player(peer, &mut self.tx_scratch);
                pkts.push(self.tx_scratch.split().freeze());
                encode_player_actor_data(peer.entity_id as u64, &peer.name, &mut self.tx_scratch);
                pkts.push(self.tx_scratch.split().freeze());
            }
            self.send_packets_to_peer(joined_key, &pkts, now_ms, out);
        }

        // Send newly spawned player to all other online players.
        if !other_keys.is_empty() {
            encode_player_list_add(&[joined], &mut self.tx_scratch);
            let list_pkt = self.tx_scratch.split().freeze();
            encode_add_player(joined, &mut self.tx_scratch);
            let add_pkt = self.tx_scratch.split().freeze();
            encode_player_actor_data(joined.entity_id as u64, &joined.name, &mut self.tx_scratch);
            let data_pkt = self.tx_scratch.split().freeze();
            self.broadcast_packets(Some(joined_key), &[list_pkt, add_pkt, data_pkt], now_ms, out);
        }
    }

    fn on_break_block(
        &mut self,
        breaker: SessionKey,
        pos: BlockPos,
        now_ms: u64,
        out: &mut Vec<EngineOutput>,
    ) {
        let gamemode = self.sessions.get(&breaker).map_or(1, BedrockSession::gamemode);
        let cur = self.world.block_at(pos);
        if cur == self.world.palette().air {
            return;
        }
        if gamemode == 0 && cur == self.world.palette().bedrock {
            encode_update_block(pos, cur, &mut self.tx_scratch);
            let revert = self.tx_scratch.split().freeze();
            self.send_packets_to_peer(breaker, &[revert], now_ms, out);
            return;
        }

        let air = self.world.palette().air;
        let Some(prev) = self.world.set_block(pos, air) else {
            return;
        };
        encode_update_block(pos, air, &mut self.tx_scratch);
        let upd = self.tx_scratch.split().freeze();
        encode_destroy_block_particles(pos, prev, &mut self.tx_scratch);
        let fx = self.tx_scratch.split().freeze();
        self.broadcast_packets(None, &[upd, fx], now_ms, out);
    }

    fn on_place_block(
        &mut self,
        pos: BlockPos,
        block: BlockId,
        now_ms: u64,
        out: &mut Vec<EngineOutput>,
    ) -> bool {
        let air = self.world.palette().air;
        if block == air || self.world.block_at(pos) != air {
            return false;
        }
        if self.world.set_block(pos, block).is_none() {
            return false;
        }
        encode_update_block(pos, block, &mut self.tx_scratch);
        let upd = self.tx_scratch.split().freeze();
        encode_place_sound(pos, block, &mut self.tx_scratch);
        let sfx = self.tx_scratch.split().freeze();
        self.broadcast_packets(None, &[upd, sfx], now_ms, out);
        true
    }

    fn remove_session_and_notify(
        &mut self,
        key: SessionKey,
        reason: &'static str,
        now_ms: u64,
        out: &mut Vec<EngineOutput>,
    ) {
        let departing = self
            .sessions
            .remove(&key)
            .and_then(|s| s.snapshot());
        let existed = match key {
            SessionKey::RakNet(id) => {
                if let Some(slot) = self.peers.get(id.0) {
                    let addr = slot.addr();
                    self.by_addr.remove(&addr);
                    self.peers.remove(id.0);
                    true
                } else {
                    false
                }
            }
            SessionKey::NetherNet(id) => self.nethernet_peers.remove(&id).is_some(),
        };

        if let Some(ref snap) = departing {
            encode_remove_actor(snap.entity_id, &mut self.tx_scratch);
            let rm_actor = self.tx_scratch.split().freeze();
            encode_player_list_remove(&[snap.uuid], &mut self.tx_scratch);
            let rm_list = self.tx_scratch.split().freeze();
            self.broadcast_packets(Some(key), &[rm_actor, rm_list], now_ms, out);
        }

        if existed || departing.is_some() {
            out.push(EngineOutput::PeerDisconnected {
                transport: key.transport(),
                peer: key.raw_id(),
                reason,
            });
        }
    }

    fn send_packets_to_peer(
        &mut self,
        key: SessionKey,
        pkts: &[Bytes],
        now_ms: u64,
        out: &mut Vec<EngineOutput>,
    ) {
        let mut scratch = Vec::with_capacity(2);
        if let Some(session) = self.sessions.get_mut(&key) {
            session.send_packets(pkts, &mut scratch);
        }
        for act in scratch {
            if let SessionAction::SendBatch(bytes) = act {
                self.send_batch_to_peer(key, bytes, now_ms, out);
            }
        }
    }

    fn broadcast_packets(
        &mut self,
        exclude: Option<SessionKey>,
        pkts: &[Bytes],
        now_ms: u64,
        out: &mut Vec<EngineOutput>,
    ) {
        let keys: Vec<SessionKey> = self
            .sessions
            .iter()
            .filter_map(|(&k, s)| (Some(k) != exclude && s.snapshot().is_some()).then_some(k))
            .collect();
        for key in keys {
            self.send_packets_to_peer(key, pkts, now_ms, out);
        }
    }

    fn broadcast_chat(&mut self, msg: &str, now_ms: u64, out: &mut Vec<EngineOutput>) {
        let keys: Vec<SessionKey> = self
            .sessions
            .iter()
            .filter_map(|(&k, s)| s.snapshot().is_some().then_some(k))
            .collect();
        let mut scratch = Vec::with_capacity(2);
        for key in keys {
            if let Some(session) = self.sessions.get_mut(&key) {
                scratch.clear();
                session.send_chat(msg, &mut scratch);
                for act in scratch.drain(..) {
                    if let SessionAction::SendBatch(bytes) = act {
                        self.send_batch_to_peer(key, bytes, now_ms, out);
                    }
                }
            }
        }
    }

    fn send_batch_to_peer(
        &mut self,
        key: SessionKey,
        bytes: Bytes,
        now_ms: u64,
        out: &mut Vec<EngineOutput>,
    ) {
        match key {
            SessionKey::RakNet(id) => {
                let Some(slot) = self.peers.get_mut(id.0) else {
                    return;
                };
                let addr = slot.addr();
                let mut tmp = Vec::with_capacity(4);
                slot.step(
                    PeerEvent::SendGameBatch { bytes, now_ms },
                    &mut self.tx_scratch,
                    &mut tmp,
                );
                for action in tmp {
                    if let PeerAction::SendUdp(udp) = action {
                        out.push(EngineOutput::UdpSend { to: addr, bytes: udp });
                    }
                }
            }
            SessionKey::NetherNet(id) => {
                if let Some(tx) = self.nethernet_peers.get(&id)
                    && tx.try_send(bytes).is_err()
                {
                    warn!(session = id.0, "nethernet outbound queue full");
                }
            }
        }
    }
}

pub async fn run(
    mut engine: Engine,
    mut rx: mpsc::Receiver<EngineInput>,
    tx: mpsc::Sender<UdpOutbound>,
    online_tx: watch::Sender<usize>,
    mut shutdown: watch::Receiver<bool>,
) {
    let start = Instant::now();
    let io_store = engine.store.clone();
    let mut saves = tokio::task::JoinSet::new();
    restore_world(&mut engine, &io_store, &mut saves).await;

    let mut ticker = tokio::time::interval(TICK_INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut outputs = Vec::with_capacity(16);
    let mut last_online = 0usize;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    engine.step(EngineInput::Shutdown, &mut outputs);
                    dispatch_outputs(&mut outputs, &io_store, &mut saves).await;
                    forward_outputs(&outputs, &tx).await;
                    let _ = online_tx.send(0);
                    outputs.clear();
                    break;
                }
            }
            _ = ticker.tick() => {
                let now_ms = start.elapsed().as_millis() as u64;
                engine.step(EngineInput::Tick { now_ms }, &mut outputs);
                dispatch_outputs(&mut outputs, &io_store, &mut saves).await;
                forward_outputs(&outputs, &tx).await;
                sync_online(&engine, &mut last_online, &online_tx);
                outputs.clear();
            }
            maybe_input = rx.recv() => {
                let Some(input) = maybe_input else {
                    engine.step(EngineInput::Shutdown, &mut outputs);
                    dispatch_outputs(&mut outputs, &io_store, &mut saves).await;
                    forward_outputs(&outputs, &tx).await;
                    let _ = online_tx.send(0);
                    outputs.clear();
                    break;
                };
                engine.step(input, &mut outputs);
                dispatch_outputs(&mut outputs, &io_store, &mut saves).await;
                forward_outputs(&outputs, &tx).await;
                sync_online(&engine, &mut last_online, &online_tx);
                outputs.clear();
            }
        }
    }
    // Graceful shutdown: no spawn_blocking task may outlive the engine.
    while let Some(finished) = saves.join_next().await {
        if let Err(e) = finished {
            warn!(error = %e, "world save task aborted");
        }
    }
}

/// Cold load: edited chunks from disk are installed before the first tick, so a
/// restarted server never shows stale flat terrain where players built.
async fn restore_world(engine: &mut Engine, io_store: &ChunkStore, saves: &mut tokio::task::JoinSet<()>) {
    let chunks_store = io_store.clone();
    let loaded = tokio::task::spawn_blocking(move || chunks_store.load_all()).await;
    match loaded {
        Ok(Ok(chunks)) => {
            let restored = chunks.len();
            for (pos, chunk) in chunks {
                engine.world.install_chunk(pos, chunk);
            }
            info!(chunks = restored, "world restored from disk");
        }
        Ok(Err(e)) => warn!(error = %e, "world load failed; generating flat"),
        Err(e) => warn!(error = %e, "world load task aborted; generating flat"),
    }

    let level_store = io_store.clone();
    let level_name = engine.config.level_name.as_str().to_owned();
    let _ = saves.spawn_blocking(move || {
        match level_store.load_level_dat() {
            Ok(Some(level)) => {
                if level.name != level_name {
                    warn!(
                        disk = %level.name,
                        config = %level_name,
                        "level name mismatch with on-disk world"
                    );
                }
            }
            Ok(None) => {
                let saved_at = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
                    .unwrap_or(0);
                if let Err(e) = level_store.save_level_dat(&LevelDat {
                    name: level_name.clone(),
                    saved_at_unix: saved_at,
                }) {
                    warn!(error = %e, "initial level.dat write failed");
                }
            }
            Err(e) => warn!(error = %e, "level.dat unreadable"),
        }
    });
}

/// Intercepts `SaveWorld` outputs and offloads them to `spawn_blocking` with a bounded
/// work queue; everything else is left for the transport loop.
async fn dispatch_outputs(
    outputs: &mut Vec<EngineOutput>,
    io_store: &ChunkStore,
    saves: &mut tokio::task::JoinSet<()>,
) {
    let mut rest = Vec::with_capacity(outputs.len());
    for output in outputs.drain(..) {
        match output {
            EngineOutput::SaveWorld(chunks) => {
                while saves.len() >= MAX_PENDING_SAVES {
                    match saves.join_next().await {
                        Some(Ok(())) => {}
                        Some(Err(e)) => warn!(error = %e, "world save task aborted"),
                        None => break,
                    }
                }
                let store = io_store.clone();
                saves.spawn_blocking(move || {
                    if let Err(e) = store.save_batch(&chunks) {
                        warn!(error = %e, count = chunks.len(), "world autosave failed");
                    }
                });
            }
            other => rest.push(other),
        }
    }
    *outputs = rest;
}

fn sync_online(engine: &Engine, last_online: &mut usize, online_tx: &watch::Sender<usize>) {
    let current = engine.online_count();
    if current != *last_online {
        *last_online = current;
        let _ = online_tx.send(current);
    }
}

/// Forwards transport-bound outputs. Awaiting `send` (instead of `try_send`) applies
/// backpressure to the engine loop: a spawn flood slows the tick rather than silently
/// dropping reliable datagrams the peer layer would never retransmit.
async fn forward_outputs(outputs: &[EngineOutput], tx: &mpsc::Sender<UdpOutbound>) {
    for output in outputs {
        match output {
            EngineOutput::UdpSend { to, bytes } => {
                if tx
                    .send(UdpOutbound {
                        to: *to,
                        bytes: bytes.clone(),
                    })
                    .await
                    .is_err()
                {
                    warn!(peer = %to, "udp edge stopped, dropping datagram");
                }
            }
            EngineOutput::PeerConnected {
                transport,
                peer,
                addr,
                meta,
            } => {
                info!(?transport, peer, peer_addr = %addr, meta, "session established");
            }
            EngineOutput::PeerSpawned {
                transport,
                entity_id,
                name,
            } => {
                info!(?transport, entity_id, player = %name, "player spawned in world");
            }
            EngineOutput::PeerDisconnected {
                transport,
                peer,
                reason,
            } => {
                info!(?transport, peer, reason, "session closed");
            }
            EngineOutput::SaveWorld(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr};

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use bytes::BufMut;

    use super::*;
    use crate::bedrock::batch::{decode_batch, encode_batch};
    use crate::bedrock::packet::PACK_COMPLETED;
    use crate::bedrock::{BatchFraming, PacketHeader, packet_id};
    use crate::raknet::{
        AckRecord, SplitMeta, DATAGRAM_VALID, Frame, ID_CONNECTED_PING, ID_CONNECTED_PONG,
        ID_CONN_REQUEST, ID_CONN_REQUEST_ACCEPTED, ID_DISCONNECT_NOTIFICATION,
        ID_NEW_INCOMING_CONN, ID_OPEN_CONN_REP_1, ID_OPEN_CONN_REP_2, ID_OPEN_CONN_REQ_1,
        ID_OPEN_CONN_REQ_2, ID_UNCONNECTED_PING, ID_UNCONNECTED_PONG, MAGIC, Reliability,
    };
    use crate::wire::{
        Reader, U24, write_rak_addr, write_string_var_u32, write_var_i32, write_var_u32,
        write_var_u64,
    };

    fn client_addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51234)
    }

    fn step_udp(engine: &mut Engine, from: SocketAddr, bytes: Bytes, now_ms: u64) -> Vec<EngineOutput> {
        let mut out = Vec::new();
        engine.step(EngineInput::UdpPacket { from, bytes, now_ms }, &mut out);
        out
    }

    fn wrap_reliable(seq: u32, rel: u32, order: u32, payload: Bytes) -> Bytes {
        let frame = Frame {
            reliability: Reliability::ReliableOrdered,
            reliable_index: Some(U24::new(rel)),
            sequence_index: None,
            order: Some((U24::new(order), 0)),
            split: None,
            payload,
        };
        let mut buf = BytesMut::new();
        raknet::encode_datagram(U24::new(seq), std::slice::from_ref(&frame), &mut buf);
        buf.freeze()
    }

    fn pkt(id: u16, f: impl FnOnce(&mut BytesMut)) -> Bytes {
        let mut b = BytesMut::new();
        PacketHeader::new(id).encode(&mut b);
        f(&mut b);
        b.freeze()
    }

    fn spawn_nethernet_player(
        engine: &mut Engine,
        id: SessionId,
        name: &str,
        xuid: &str,
    ) -> mpsc::Receiver<Bytes> {
        let (tx, mut rx) = mpsc::channel(32);
        let mut out = Vec::new();
        engine.step(
            EngineInput::NetherNetOpened {
                id,
                network_id: id.0,
                addr: client_addr(),
                outbound: tx,
            },
            &mut out,
        );

        let pre = BatchFraming {
            prefix_0xfe: false,
            compressed: false,
        };
        let post = BatchFraming {
            prefix_0xfe: false,
            compressed: true,
        };
        let mut batch = BytesMut::new();

        encode_batch(
            &[pkt(packet_id::REQUEST_NETWORK_SETTINGS, |b| {
                b.put_i32(crate::bedrock::PROTOCOL_VERSION);
            })],
            pre,
            None,
            &mut batch,
        )
        .expect("enc");
        engine.step(EngineInput::NetherNetBatch { id, bytes: batch.split().freeze() }, &mut out);
        // Consume pre-compression NetworkSettings batch from rx
        let _ = rx.try_recv();

        let jwt = format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES384"}"#),
            URL_SAFE_NO_PAD.encode(format!(r#"{{"xid":"{xuid}","xname":"{name}"}}"#).as_bytes())
        );
        let env = serde_json::json!({ "Token": jwt }).to_string();
        encode_batch(
            &[pkt(packet_id::LOGIN, |b| {
                b.put_i32(crate::bedrock::PROTOCOL_VERSION);
                let mut blob = BytesMut::new();
                blob.put_i32_le(env.len() as i32);
                blob.put_slice(env.as_bytes());
                write_var_u32(b, blob.len() as u32);
                b.put_slice(&blob);
            })],
            post,
            None,
            &mut batch,
        )
        .expect("enc");
        engine.step(EngineInput::NetherNetBatch { id, bytes: batch.split().freeze() }, &mut out);

        encode_batch(
            &[pkt(packet_id::RESOURCE_PACK_CLIENT_RESPONSE, |b| {
                write_var_u32(b, PACK_COMPLETED);
                write_string_var_u32(b, "resourcepackstackfinished");
            })],
            post,
            None,
            &mut batch,
        )
        .expect("enc");
        engine.step(EngineInput::NetherNetBatch { id, bytes: batch.split().freeze() }, &mut out);

        encode_batch(
            &[pkt(packet_id::REQUEST_CHUNK_RADIUS, |b| {
                write_var_i32(b, 2);
                b.put_u8(16);
            })],
            post,
            None,
            &mut batch,
        )
        .expect("enc");
        engine.step(EngineInput::NetherNetBatch { id, bytes: batch.split().freeze() }, &mut out);
        rx
    }

    fn drain_packet_ids(rx: &mut mpsc::Receiver<Bytes>) -> Vec<u16> {
        let post = BatchFraming {
            prefix_0xfe: false,
            compressed: true,
        };
        let mut ids = Vec::new();
        let mut decoded = Vec::new();
        while let Ok(raw) = rx.try_recv() {
            decode_batch(&raw, post, None, &mut decoded).expect("dec");
            for p in &decoded {
                let mut r = Reader::new(p);
                ids.push(PacketHeader::decode(&mut r).expect("hdr").id);
            }
        }
        ids
    }

    #[test]
    fn two_players_sync_visibility_movement_block_edits_and_disconnect() {
        let mut engine = Engine::new(
            Config::default(),
            Catalog::embedded().expect("embedded asset is valid"),
        );
        let mut rx_a = spawn_nethernet_player(&mut engine, SessionId(1), "Alice", "1001");
        let _ = drain_packet_ids(&mut rx_a);

        let mut rx_b = spawn_nethernet_player(&mut engine, SessionId(2), "Bob", "1002");
        let a_after_b = drain_packet_ids(&mut rx_a);
        let b_after_join = drain_packet_ids(&mut rx_b);

        assert!(a_after_b.contains(&packet_id::PLAYER_LIST));
        assert!(a_after_b.contains(&packet_id::ADD_PLAYER));
        assert!(b_after_join.contains(&packet_id::PLAYER_LIST));
        assert!(b_after_join.contains(&packet_id::ADD_PLAYER));

        // Player A moves and breaks grass block at (0, -61, 0) via PlayerAuthInput
        let post = BatchFraming {
            prefix_0xfe: false,
            compressed: true,
        };
        let auth = pkt(packet_id::PLAYER_AUTH_INPUT, |b| {
            b.put_f32_le(5.0);
            b.put_f32_le(90.0);
            b.put_f32_le(2.5);
            b.put_f32_le(-58.38);
            b.put_f32_le(1.5);
            b.put_f32_le(0.0);
            b.put_f32_le(0.0);
            b.put_f32_le(90.0);
            write_var_u32(b, 0); // flags
            write_var_u32(b, 0);
            write_var_u32(b, 0);
            write_var_i32(b, 0);
            b.put_f32_le(0.0);
            b.put_f32_le(0.0);
            b.put_u8(1); // tick
            b.put_f32_le(0.0);
            b.put_f32_le(0.0);
            b.put_f32_le(0.0);
            b.put_u8(0); // no item_interaction
            b.put_u8(0); // no item_stack_req
            b.put_u8(1); // block_actions present
            write_var_u32(b, 1);
            write_var_i32(b, 26); // PredictDestroyBlock
            write_var_i32(b, 0);
            write_var_i32(b, -61);
            write_var_i32(b, 0);
            write_var_i32(b, 1);
        });
        let mut batch = BytesMut::new();
        encode_batch(&[auth], post, None, &mut batch).expect("enc");
        let mut out = Vec::new();
        engine.step(
            EngineInput::NetherNetBatch {
                id: SessionId(1),
                bytes: batch.split().freeze(),
            },
            &mut out,
        );

        let a_after_edit = drain_packet_ids(&mut rx_a);
        let b_after_edit = drain_packet_ids(&mut rx_b);
        assert!(b_after_edit.contains(&packet_id::MOVE_PLAYER));
        assert!(b_after_edit.contains(&packet_id::UPDATE_BLOCK));
        assert!(b_after_edit.contains(&packet_id::LEVEL_EVENT));
        assert!(a_after_edit.contains(&packet_id::UPDATE_BLOCK));
        assert_eq!(
            engine.world.block_at(BlockPos::new(0, -61, 0)),
            engine.world.palette().air
        );

        // Player A disconnects -> Player B receives RemoveActor + PlayerList(Remove)
        engine.step(
            EngineInput::NetherNetClosed {
                id: SessionId(1),
                reason: "quit",
            },
            &mut out,
        );
        let b_after_quit = drain_packet_ids(&mut rx_b);
        assert!(b_after_quit.contains(&packet_id::REMOVE_ACTOR));
        assert!(b_after_quit.contains(&packet_id::PLAYER_LIST));
    }

    fn use_item_place(x: i32, y: i32, z: i32, held_block_runtime_id: u32) -> Bytes {
        pkt(packet_id::INVENTORY_TRANSACTION, |b| {
            write_var_i32(b, 0);
            b.put_u8(0);
            write_var_u32(b, 2); // UseItem transaction
            write_var_u32(b, 0); // no inventory actions
            write_var_i32(b, 0); // action_type = click air on block
            b.put_u8(0); // trigger type
            write_var_i32(b, x);
            write_var_i32(b, y);
            write_var_i32(b, z);
            b.put_u8(1); // face = up
            write_var_i32(b, 0); // hotbar slot
            b.put_u8(0); // hand
            b.put_i16_le(745);
            b.put_u16_le(64);
            write_var_u32(b, 0);
            b.put_u8(0);
            write_var_u32(b, held_block_runtime_id);
            write_var_u32(b, 0);
            b.put_f32_le(0.0);
            b.put_f32_le(0.0);
            b.put_f32_le(0.0);
            b.put_f32_le(0.0);
            b.put_f32_le(0.0);
            b.put_f32_le(0.0);
            write_var_u32(b, 0);
            b.put_u8(0);
            b.put_u8(0);
        })
    }

    #[test]
    fn post_spawn_client_storm_from_two_players_stays_alive() {
        let config = Config {
            game_type: 1, // Creative
            ..Config::default()
        };
        let catalog = Catalog::embedded().expect("embedded asset is valid");
        let mut engine = Engine::new(config, catalog);
        let (creative_id, block_runtime_id) = catalog
            .creative()
            .iter()
            .enumerate()
            .find_map(|(pos, entry)| {
                (entry.item.block_runtime_id != 0)
                    .then_some((pos as u32 + 1, entry.item.block_runtime_id as u32))
            })
            .expect("placeable creative entry");

        let post = BatchFraming {
            prefix_0xfe: false,
            compressed: true,
        };
        let mut out = Vec::new();
        let mut rx_a = spawn_nethernet_player(&mut engine, SessionId(1), "Alice", "1001");
        let mut rx_b = spawn_nethernet_player(&mut engine, SessionId(2), "Bob", "1002");
        let _ = drain_packet_ids(&mut rx_a);
        let _ = drain_packet_ids(&mut rx_b);

        let mut queue = |engine: &mut Engine, id: SessionId, pkts: &[Bytes]| {
            let mut batch = BytesMut::new();
            encode_batch(pkts, post, None, &mut batch).expect("enc");
            engine.step(
                EngineInput::NetherNetBatch {
                    id,
                    bytes: batch.split().freeze(),
                },
                &mut out,
            );
        };

        for id in [SessionId(1), SessionId(2)] {
            queue(
                &mut engine,
                id,
                &[
                    pkt(packet_id::SET_LOCAL_PLAYER_AS_INITIALISED, |b| {
                        write_var_u64(b, 1);
                    }),
                    pkt(packet_id::INTERACT, |b| {
                        b.put_u8(6);
                        write_var_u64(b, 0);
                        b.put_u8(0);
                    }),
                    pkt(packet_id::ITEM_STACK_REQUEST, |b| {
                        write_var_u32(b, 1);
                        write_var_i32(b, -1);
                        write_var_u32(b, 2);
                        write_var_u32(b, 12);
                        b.put_u8(14);
                        write_var_u32(b, creative_id);
                        b.put_u8(1);
                        write_var_u32(b, 0);
                        b.put_u8(0);
                        b.put_u8(64);
                        b.put_u8(crate::bedrock::inventory::CONTAINER_CREATED_OUTPUT);
                        b.put_u8(0);
                        b.put_u8(crate::bedrock::inventory::CREATED_OUTPUT_SLOT);
                        b.put_i32_le(-1);
                        b.put_u8(
                            crate::bedrock::inventory::CONTAINER_COMBINED_HOTBAR_AND_INVENTORY,
                        );
                        b.put_u8(0);
                        b.put_u8(0);
                        b.put_i32_le(0);
                        write_var_u32(b, 0);
                        b.put_i32_le(0);
                    }),
                    pkt(packet_id::MOB_EQUIPMENT, |b| {
                        write_var_u64(b, 1);
                        b.put_i16_le(0);
                        b.put_u16_le(0);
                        write_var_u32(b, 0);
                        b.put_u8(0);
                        write_var_u32(b, 0);
                        write_var_u32(b, 0);
                        b.put_u8(0);
                        b.put_u8(0);
                        b.put_u8(0);
                    }),
                ],
            );
        }
        let a_storm = drain_packet_ids(&mut rx_a);
        let b_storm = drain_packet_ids(&mut rx_b);
        assert!(a_storm.contains(&packet_id::CONTAINER_OPEN));
        assert!(b_storm.contains(&packet_id::CONTAINER_OPEN));
        assert!(a_storm.contains(&packet_id::ITEM_STACK_RESPONSE));
        assert!(b_storm.contains(&packet_id::ITEM_STACK_RESPONSE));
        assert!(a_storm.contains(&packet_id::MOB_EQUIPMENT));
        assert!(b_storm.contains(&packet_id::MOB_EQUIPMENT));

        // Both players place blocks with their held stacks.
        queue(
            &mut engine,
            SessionId(1),
            &[use_item_place(1, 2, 3, block_runtime_id)],
        );
        queue(
            &mut engine,
            SessionId(2),
            &[use_item_place(11, 12, 13, block_runtime_id)],
        );
        let a_final = drain_packet_ids(&mut rx_a);
        let b_final = drain_packet_ids(&mut rx_b);
        assert!(a_final.contains(&packet_id::UPDATE_BLOCK));
        assert!(b_final.contains(&packet_id::UPDATE_BLOCK));
        assert_eq!(
            engine.world.block_at(BlockPos::new(1, 3, 3)),
            BlockId(block_runtime_id)
        );
        assert_eq!(
            engine.world.block_at(BlockPos::new(11, 13, 13)),
            BlockId(block_runtime_id)
        );

        // Close the inventory on both sessions.
        for id in [SessionId(1), SessionId(2)] {
            queue(
                &mut engine,
                id,
                &[pkt(packet_id::CONTAINER_CLOSE, |b| {
                    b.put_u8(0);
                    b.put_u8(0xff);
                    b.put_u8(0);
                })],
            );
        }
        let _ = drain_packet_ids(&mut rx_a);
        let _ = drain_packet_ids(&mut rx_b);
        assert_eq!(engine.online_count(), 2);
    }

    #[test]
    fn creative_pickup_then_placement_broadcasts_and_lies_are_rejected() {
        let config = Config {
            game_type: 1, // Creative
            ..Config::default()
        };
        let catalog = Catalog::embedded().expect("embedded asset is valid");
        let mut engine = Engine::new(config, catalog);
        // First creative entry that places a real block.
        let (creative_id, block_runtime_id) = catalog
            .creative()
            .iter()
            .enumerate()
            .find_map(|(pos, entry)| {
                (entry.item.block_runtime_id != 0)
                    .then_some((pos as u32 + 1, entry.item.block_runtime_id as u32))
            })
            .expect("catalog has at least one placeable block");

        let post = BatchFraming {
            prefix_0xfe: false,
            compressed: true,
        };
        let mut out = Vec::new();
        let mut rx_a = spawn_nethernet_player(&mut engine, SessionId(1), "Alice", "1001");
        let _ = drain_packet_ids(&mut rx_a);

        // Pressing E opens the inventory exactly once.
        for _ in 0..2 {
            let mut batch = BytesMut::new();
            encode_batch(
                &[pkt(packet_id::INTERACT, |b| {
                    b.put_u8(6);
                    write_var_u64(b, 0);
                    b.put_u8(0);
                })],
                post,
                None,
                &mut batch,
            )
            .expect("enc");
            engine.step(
                EngineInput::NetherNetBatch {
                    id: SessionId(1),
                    bytes: batch.split().freeze(),
                },
                &mut out,
            );
        }
        let a_after_open = drain_packet_ids(&mut rx_a);
        assert_eq!(
            a_after_open
                .iter()
                .filter(|id| **id == packet_id::CONTAINER_OPEN)
                .count(),
            1
        );

        let mut rx_b = spawn_nethernet_player(&mut engine, SessionId(2), "Bob", "1002");
        let _ = drain_packet_ids(&mut rx_b);
        let _ = drain_packet_ids(&mut rx_a);

        // CraftCreative + Take moves a full block stack into hotbar slot 0.
        let mut batch = BytesMut::new();
        encode_batch(
            &[pkt(packet_id::ITEM_STACK_REQUEST, |b| {
                write_var_u32(b, 1);
                write_var_i32(b, -9);
                write_var_u32(b, 2);
                write_var_u32(b, 12); // CraftCreative wire variant (id 14 - 2)
                b.put_u8(14);
                write_var_u32(b, creative_id);
                b.put_u8(1);
                write_var_u32(b, 0); // Take
                b.put_u8(0);
                b.put_u8(64);
                b.put_u8(crate::bedrock::inventory::CONTAINER_CREATED_OUTPUT);
                b.put_u8(0);
                b.put_u8(crate::bedrock::inventory::CREATED_OUTPUT_SLOT);
                b.put_i32_le(-9);
                b.put_u8(crate::bedrock::inventory::CONTAINER_COMBINED_HOTBAR_AND_INVENTORY);
                b.put_u8(0);
                b.put_u8(0);
                b.put_i32_le(0);
                write_var_u32(b, 0);
                b.put_i32_le(0);
            })],
            post,
            None,
            &mut batch,
        )
        .expect("enc");
        engine.step(
            EngineInput::NetherNetBatch {
                id: SessionId(1),
                bytes: batch.split().freeze(),
            },
            &mut out,
        );
        assert!(drain_packet_ids(&mut rx_a).contains(&packet_id::ITEM_STACK_RESPONSE));

        // Placing the held block lands in the world and both players see it.
        let mut batch = BytesMut::new();
        encode_batch(
            &[use_item_place(1, 2, 3, block_runtime_id)],
            post,
            None,
            &mut batch,
        )
        .expect("enc");
        engine.step(
            EngineInput::NetherNetBatch {
                id: SessionId(1),
                bytes: batch.split().freeze(),
            },
            &mut out,
        );
        let a_after_place = drain_packet_ids(&mut rx_a);
        let b_after_place = drain_packet_ids(&mut rx_b);
        assert!(a_after_place.contains(&packet_id::UPDATE_BLOCK));
        assert!(b_after_place.contains(&packet_id::UPDATE_BLOCK));
        assert_eq!(
            engine.world.block_at(BlockPos::new(1, 3, 3)),
            BlockId(block_runtime_id)
        );

        // A client lying about its held block changes nothing (zero-trust placement).
        let mut batch = BytesMut::new();
        encode_batch(
            &[use_item_place(4, 5, 6, block_runtime_id.wrapping_add(1))],
            post,
            None,
            &mut batch,
        )
        .expect("enc");
        engine.step(
            EngineInput::NetherNetBatch {
                id: SessionId(1),
                bytes: batch.split().freeze(),
            },
            &mut out,
        );
        assert!(!drain_packet_ids(&mut rx_b).contains(&packet_id::UPDATE_BLOCK));
        assert_eq!(
            engine.world.block_at(BlockPos::new(4, 6, 6)),
            engine.world.palette().air
        );
    }

    /// Synthetic RakNet client driving the real UDP edge: offline handshake,
    /// reliability framing with ACKs + RTO retransmission, split reassembly and
    /// Bedrock batch decoding.
    struct UdpRakClient {
        sock: tokio::net::UdpSocket,
        server: SocketAddr,
        seq: u32,
        rel: u32,
        order: u32,
        compressed: bool,
        splits: HashMap<u16, (u32, Vec<Option<Bytes>>)>,
        unacked: BTreeMap<u32, (std::time::Instant, Bytes)>,
    }

    impl UdpRakClient {
        async fn connect(server: SocketAddr, guid: i64) -> Self {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
            let mut client = Self {
                sock,
                server,
                seq: 0,
                rel: 0,
                order: 0,
                compressed: false,
                splits: HashMap::new(),
                unacked: BTreeMap::new(),
            };

            let mut ocr1 = BytesMut::new();
            ocr1.put_u8(ID_OPEN_CONN_REQ_1);
            ocr1.put_slice(&MAGIC);
            ocr1.put_u8(PROTOCOL_VERSION);
            ocr1.resize(1372, 0);
            client.sock.send_to(&ocr1, server).await.expect("ocr1");
            client.wait_for_reply(ID_OPEN_CONN_REP_1).await;

            let mut ocr2 = BytesMut::new();
            ocr2.put_u8(ID_OPEN_CONN_REQ_2);
            ocr2.put_slice(&MAGIC);
            write_rak_addr(&mut ocr2, server);
            ocr2.put_u16(1400);
            ocr2.put_i64(guid);
            client.sock.send_to(&ocr2, server).await.expect("ocr2");
            client.wait_for_reply(ID_OPEN_CONN_REP_2).await;

            let request = pkt(u16::from(ID_CONN_REQUEST), |b| {
                b.put_i64(guid);
                b.put_i64(1);
                b.put_u8(0);
            });
            client.send_reliable(request).await;
            client.pump(300, 64).await;
            let incoming = pkt(u16::from(ID_NEW_INCOMING_CONN), |b| {
                write_rak_addr(b, server);
                for _ in 0..20 {
                    write_rak_addr(b, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
                }
                b.put_i64(1);
                b.put_i64(2);
            });
            client.send_reliable(incoming).await;
            client
        }

        async fn wait_for_reply(&mut self, reply_id: u8) {
            let mut buf = [0u8; 2048];
            for _ in 0..50 {
                let Ok(Ok((_, _))) =
                    tokio::time::timeout(Duration::from_millis(200), self.sock.recv_from(&mut buf))
                        .await
                else {
                    continue;
                };
                if buf[0] == reply_id {
                    return;
                }
            }
            panic!("never received reply {reply_id:#x}");
        }

        async fn send_reliable(&mut self, payload: Bytes) {
            let frame = Frame {
                reliability: Reliability::ReliableOrdered,
                reliable_index: Some(U24::new(self.rel)),
                sequence_index: None,
                order: Some((U24::new(self.order), 0)),
                split: None,
                payload,
            };
            self.rel = self.rel.wrapping_add(1);
            self.order = self.order.wrapping_add(1);
            let seq = self.seq;
            self.seq = self.seq.wrapping_add(1);
            let mut buf = BytesMut::new();
            raknet::encode_datagram(U24::new(seq), &[frame], &mut buf);
            let datagram = buf.split().freeze();
            self.unacked
                .insert(seq, (std::time::Instant::now(), datagram.clone()));
            self.sock.send_to(&datagram, self.server).await.expect("send");
        }

        /// Server ACKs retire pending sends; anything older than the RTO goes out again,
        /// exactly like a real client under burst loss.
        async fn retire_and_retransmit(&mut self, acked: &[AckRecord]) {
            for record in acked {
                match *record {
                    AckRecord::Single(seq) => {
                        self.unacked.remove(&seq.as_u32());
                    }
                    AckRecord::Range(min, max) => {
                        let seqs: Vec<u32> = self
                            .unacked
                            .range(min.as_u32()..=max.as_u32())
                            .map(|(seq, _)| *seq)
                            .collect();
                        for seq in seqs {
                            self.unacked.remove(&seq);
                        }
                    }
                }
            }
            let now = std::time::Instant::now();
            let due: Vec<Bytes> = self
                .unacked
                .iter()
                .filter(|(_, (sent_at, _))| now.duration_since(*sent_at) >= Duration::from_millis(400))
                .map(|(_, (_, bytes))| bytes.clone())
                .collect();
            for datagram in due {
                self.sock.send_to(&datagram, self.server).await.expect("retransmit");
            }
        }

        fn absorb_split(&mut self, meta: SplitMeta, part: Bytes) -> Option<Bytes> {
            let entry = self
                .splits
                .entry(meta.id)
                .or_insert_with(|| (meta.count, vec![None; meta.count as usize]));
            if entry.0 != meta.count || meta.index >= meta.count {
                return None;
            }
            entry.1[meta.index as usize] = Some(part);
            if entry.1.iter().all(|part| part.is_some()) {
                let (_, parts) = self.splits.remove(&meta.id)?;
                let mut combined = BytesMut::new();
                for part in parts.into_iter().flatten() {
                    combined.put_slice(&part);
                }
                Some(combined.freeze())
            } else {
                None
            }
        }

        fn batch_ids(&self, batch: &Bytes) -> Vec<u16> {
            let framing = BatchFraming {
                prefix_0xfe: true,
                compressed: self.compressed,
            };
            let mut decoded = Vec::new();
            if decode_batch(batch, framing, None, &mut decoded).is_err() {
                return Vec::new();
            }
            decoded
                .iter()
                .filter_map(|raw| PacketHeader::decode(&mut Reader::new(raw)).ok().map(|h| h.id))
                .collect()
        }

        /// Receives until `quiet_ms` elapses twice in a row (or `max` datagrams),
        /// ACKing every datagram and returning all Bedrock packet ids observed.
        async fn pump(&mut self, quiet_ms: u64, max: usize) -> Vec<u16> {
            let mut ids = Vec::new();
            let mut buf = [0u8; 2048];
            let mut quiet_windows = 0;
            for _ in 0..max {
                let arrived =
                    tokio::time::timeout(Duration::from_millis(quiet_ms), self.sock.recv_from(&mut buf))
                        .await;
                match arrived {
                    Ok(Ok((len, _))) if len > 0 => {
                        quiet_windows = 0;
                        ids.extend(self.absorb_datagram(&buf[..len]).await);
                    }
                    _ => {
                        quiet_windows += 1;
                        if quiet_windows >= 2 {
                            break;
                        }
                    }
                }
            }
            ids
        }

        /// Like [`Self::pump`], but only returns once `needle` has been observed or the
        /// retransmission budget is exhausted (RakNet heals burst loss via RTO).
        async fn pump_until(&mut self, needle: u16, budget_ms: u64, max: usize) -> Vec<u16> {
            let mut ids = Vec::new();
            let mut buf = [0u8; 2048];
            let started = std::time::Instant::now();
            for _ in 0..max {
                if ids.contains(&needle) {
                    return ids;
                }
                if started.elapsed() > Duration::from_millis(budget_ms) {
                    return ids;
                }
                let arrived =
                    tokio::time::timeout(Duration::from_millis(150), self.sock.recv_from(&mut buf))
                        .await;
                if let Ok(Ok((len, _))) = arrived
                    && len > 0
                {
                    ids.extend(self.absorb_datagram(&buf[..len]).await);
                }
            }
            ids
        }

        async fn absorb_datagram(&mut self, raw: &[u8]) -> Vec<u16> {
            let mut ids = Vec::new();
            match raw[0] & 0xE0 {
                raknet::DATAGRAM_ACK => {
                    if let Ok(records) = raknet::decode_ack_nack(raw) {
                        self.retire_and_retransmit(&records).await;
                    }
                }
                raknet::DATAGRAM_NACK => {
                    if let Ok(records) = raknet::decode_ack_nack(raw) {
                        self.retire_and_retransmit(&records).await;
                    }
                }
                raknet::DATAGRAM_VALID => {
                    let Ok(dgram) = raknet::decode_datagram(Bytes::copy_from_slice(raw)) else {
                        return ids;
                    };
                    let mut ack = BytesMut::new();
                    raknet::encode_ack_nack(true, &[dgram.seq], &mut ack);
                    let _ = self.sock.send_to(&ack, self.server).await;
                    for frame in dgram.frames {
                        let batch = match frame.split {
                            Some(meta) => self.absorb_split(meta, frame.payload),
                            None => Some(frame.payload),
                        };
                        if let Some(batch) = batch {
                            ids.extend(self.batch_ids(&batch));
                        }
                    }
                }
                _ => {}
            }
            ids
        }

        async fn send_bedrock(&mut self, pkts: &[Bytes]) {
            let mut batch = BytesMut::new();
            encode_batch(
                pkts,
                BatchFraming {
                    prefix_0xfe: true,
                    compressed: self.compressed,
                },
                None,
                &mut batch,
            )
            .expect("client encodes batch");
            self.send_reliable(batch.split().freeze()).await;
        }
    }

    fn join_jwt(name: &str, xuid: &str) -> Bytes {
        let jwt = format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES384"}"#),
            URL_SAFE_NO_PAD.encode(format!(r#"{{"xid":"{xuid}","xname":"{name}"}}"#).as_bytes())
        );
        let env = serde_json::json!({ "Token": jwt }).to_string();
        pkt(packet_id::LOGIN, |b| {
            b.put_i32(crate::bedrock::PROTOCOL_VERSION);
            let mut blob = BytesMut::new();
            blob.put_i32_le(env.len() as i32);
            blob.put_slice(env.as_bytes());
            write_var_u32(b, blob.len() as u32);
            b.put_slice(&blob);
        })
    }

    #[tokio::test]
    async fn two_raknet_clients_join_place_blocks_and_survive_over_the_real_stack() {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_writer(std::io::stderr)
            .with_test_writer()
            .try_init();
        let config = Config {
            game_type: 1,
            // Isolate from any `world/` directory a real session may have persisted.
            world_dir: std::env::temp_dir().join(format!(
                "rock_it_{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos()
            )),
            ..Config::default()
        };
        let catalog = Catalog::embedded().expect("embedded asset is valid");
        let (creative_id, block_runtime_id) = catalog
            .creative()
            .iter()
            .enumerate()
            .find_map(|(pos, entry)| {
                (entry.item.block_runtime_id != 0)
                    .then_some((pos as u32 + 1, entry.item.block_runtime_id as u32))
            })
            .expect("placeable creative entry");

        let socket = crate::net::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("server bind");
        let server_addr = socket.local_addr().expect("server addr");
        let (to_engine_tx, to_engine_rx) = mpsc::channel(1024);
        let (from_engine_tx, from_engine_rx) = mpsc::channel(1024);
        let (online_tx, _online_rx) = watch::channel(0usize);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let engine_task = tokio::spawn(crate::engine::run(
            Engine::new(config, catalog),
            to_engine_rx,
            from_engine_tx,
            online_tx,
            shutdown_rx.clone(),
        ));
        let udp_task = tokio::spawn(crate::net::serve(
            socket,
            to_engine_tx.clone(),
            from_engine_rx,
            shutdown_rx.clone(),
        ));

        let mut a = UdpRakClient::connect(server_addr, 0xA).await;
        let mut b = UdpRakClient::connect(server_addr, 0xB).await;
        let mut seen_a: Vec<u16> = Vec::new();
        let mut seen_b: Vec<u16> = Vec::new();

        for (client, seen, name, xuid) in
            [(&mut a, &mut seen_a, "Alice", "1001"), (&mut b, &mut seen_b, "Bob", "1002")]
        {
            client
                .send_bedrock(&[pkt(packet_id::REQUEST_NETWORK_SETTINGS, |b| {
                    b.put_i32(crate::bedrock::PROTOCOL_VERSION);
                })])
                .await;
            seen.extend(client.pump(250, 32).await);
            assert!(seen.contains(&packet_id::NETWORK_SETTINGS), "settings for {name}");
            client.compressed = true;

            client.send_bedrock(&[join_jwt(name, xuid)]).await;
            seen.extend(client.pump(250, 32).await);

            client
                .send_bedrock(&[pkt(packet_id::RESOURCE_PACK_CLIENT_RESPONSE, |b| {
                    write_var_u32(b, PACK_COMPLETED);
                    write_string_var_u32(b, "resourcepackstackfinished");
                })])
                .await;
            seen.extend(client.pump(300, 64).await);
            assert!(seen.contains(&packet_id::ITEM_REGISTRY), "registry for {name}");
            assert!(seen.contains(&packet_id::CREATIVE_CONTENT), "creative for {name}");

            client
                .send_bedrock(&[pkt(packet_id::REQUEST_CHUNK_RADIUS, |b| {
                    write_var_i32(b, 8);
                    b.put_u8(16);
                })])
                .await;
            seen.extend(client.pump(300, 4096).await);
            seen.extend(
                client
                    .pump_until(packet_id::PLAY_STATUS, 4_000, 4096)
                    .await,
            );
            assert!(seen.contains(&packet_id::PLAY_STATUS), "spawn status for {name}");
            assert!(seen.contains(&packet_id::LEVEL_CHUNK), "chunks for {name}");
        }

        // The second joiner learned about the first during its own spawn flood; the
        // first joiner learns about the second on the next quiet window.
        seen_a.extend(a.pump_until(packet_id::ADD_PLAYER, 3_000, 512).await);
        seen_b.extend(b.pump_until(packet_id::ADD_PLAYER, 3_000, 512).await);
        assert!(seen_a.contains(&packet_id::ADD_PLAYER), "A sees B");
        assert!(seen_b.contains(&packet_id::ADD_PLAYER), "B sees A");

        // Full inventory + placement storm from both clients.
        for (client, seen, x, z) in
            [(&mut a, &mut seen_a, 1, 3), (&mut b, &mut seen_b, 21, 23)]
        {
            client
                .send_bedrock(&[
                    pkt(packet_id::SET_LOCAL_PLAYER_AS_INITIALISED, |b| {
                        write_var_u64(b, 1);
                    }),
                    pkt(packet_id::INTERACT, |b| {
                        b.put_u8(6);
                        write_var_u64(b, 0);
                        b.put_u8(0);
                    }),
                    pkt(packet_id::ITEM_STACK_REQUEST, |b| {
                        write_var_u32(b, 1);
                        write_var_i32(b, -1);
                        write_var_u32(b, 2);
                        write_var_u32(b, 12);
                        b.put_u8(14);
                        write_var_u32(b, creative_id);
                        b.put_u8(1);
                        write_var_u32(b, 0);
                        b.put_u8(0);
                        b.put_u8(64);
                        b.put_u8(crate::bedrock::inventory::CONTAINER_CREATED_OUTPUT);
                        b.put_u8(0);
                        b.put_u8(crate::bedrock::inventory::CREATED_OUTPUT_SLOT);
                        b.put_i32_le(-1);
                        b.put_u8(crate::bedrock::inventory::CONTAINER_COMBINED_HOTBAR_AND_INVENTORY);
                        b.put_u8(0);
                        b.put_u8(0);
                        b.put_i32_le(0);
                        write_var_u32(b, 0);
                        b.put_i32_le(0);
                    }),
                ])
                .await;
            seen.extend(client.pump(250, 32).await);
            assert!(seen.contains(&packet_id::CONTAINER_OPEN), "container open");
            assert!(seen.contains(&packet_id::ITEM_STACK_RESPONSE), "stack response");

            client.send_bedrock(&[use_item_place(x, 2, z, block_runtime_id)]).await;
            seen.extend(
                client
                    .pump_until(packet_id::UPDATE_BLOCK, 3_000, 512)
                    .await,
            );
            assert!(seen.contains(&packet_id::UPDATE_BLOCK), "placement visible");
        }

        let _ = shutdown_tx.send(true);
        let (engine_result, udp_result) = tokio::join!(engine_task, udp_task);
        assert!(engine_result.is_ok(), "engine task must not panic");
        assert!(udp_result.is_ok(), "udp task must not panic");
    }

    #[test]
    fn offline_ping_and_full_raknet_handshake_into_bedrock_settings() {
        let mut engine = Engine::new(
            Config::default(),
            Catalog::embedded().expect("embedded asset is valid"),
        );
        let addr = client_addr();

        let mut ping = BytesMut::new();
        ping.put_u8(ID_UNCONNECTED_PING);
        ping.put_i64(777);
        ping.put_slice(&MAGIC);
        ping.put_i64(999);
        let out = step_udp(&mut engine, addr, ping.freeze(), 10);
        let EngineOutput::UdpSend { bytes: pong, .. } = &out[0] else {
            panic!("expected pong");
        };
        assert_eq!(pong[0], ID_UNCONNECTED_PONG);

        let mut ocr1 = BytesMut::new();
        ocr1.put_u8(ID_OPEN_CONN_REQ_1);
        ocr1.put_slice(&MAGIC);
        ocr1.put_u8(PROTOCOL_VERSION);
        ocr1.resize(1372, 0);
        let out = step_udp(&mut engine, addr, ocr1.freeze(), 20);
        assert!(matches!(out[0], EngineOutput::UdpSend { ref bytes, .. } if bytes[0] == ID_OPEN_CONN_REP_1));

        let mut ocr2 = BytesMut::new();
        ocr2.put_u8(ID_OPEN_CONN_REQ_2);
        ocr2.put_slice(&MAGIC);
        write_rak_addr(&mut ocr2, Config::default().bind_addr);
        ocr2.put_u16(1400);
        ocr2.put_i64(999);
        let out = step_udp(&mut engine, addr, ocr2.freeze(), 30);
        assert!(matches!(out[0], EngineOutput::UdpSend { ref bytes, .. } if bytes[0] == ID_OPEN_CONN_REP_2));

        let mut creq = BytesMut::new();
        creq.put_u8(ID_CONN_REQUEST);
        creq.put_i64(999);
        creq.put_i64(500);
        creq.put_u8(0);
        let out = step_udp(&mut engine, addr, wrap_reliable(0, 0, 0, creq.freeze()), 40);
        assert!(out.iter().any(|o| match o {
            EngineOutput::UdpSend { bytes, .. } if bytes[0] == DATAGRAM_VALID => {
                raknet::decode_datagram(bytes.clone()).expect("dg").frames[0].payload[0] == ID_CONN_REQUEST_ACCEPTED
            }
            _ => false,
        }));

        let mut nic = BytesMut::new();
        nic.put_u8(ID_NEW_INCOMING_CONN);
        write_rak_addr(&mut nic, Config::default().bind_addr);
        nic.put_i64(500);
        nic.put_i64(505);
        let out = step_udp(&mut engine, addr, wrap_reliable(1, 1, 1, nic.freeze()), 50);
        assert!(matches!(out.last(), Some(EngineOutput::PeerConnected { .. })));

        let mut cping = BytesMut::new();
        cping.put_u8(ID_CONNECTED_PING);
        cping.put_i64(888);
        let out = step_udp(&mut engine, addr, wrap_reliable(2, 2, 2, cping.freeze()), 60);
        assert!(out.iter().any(|o| match o {
            EngineOutput::UdpSend { bytes, .. } if bytes[0] == DATAGRAM_VALID => {
                raknet::decode_datagram(bytes.clone()).expect("dg").frames[0].payload[0] == ID_CONNECTED_PONG
            }
            _ => false,
        }));

        let req_settings = Bytes::from_static(&[0xFE, 0x06, 0xC1, 0x01, 0x00, 0x00, 0x08, 0xD3]);
        let out = step_udp(&mut engine, addr, wrap_reliable(3, 3, 3, req_settings), 70);
        assert!(out.iter().any(|o| match o {
            EngineOutput::UdpSend { bytes, .. } if bytes[0] == DATAGRAM_VALID => {
                raknet::decode_datagram(bytes.clone()).expect("dg").frames[0].payload.starts_with(b"\xFE")
            }
            _ => false,
        }));

        let disc = Bytes::from_static(&[ID_DISCONNECT_NOTIFICATION]);
        let out = step_udp(&mut engine, addr, wrap_reliable(4, 4, 4, disc), 80);
        assert!(matches!(
            out.last(),
            Some(EngineOutput::PeerDisconnected {
                reason: "client disconnected",
                ..
            })
        ));
    }
}
