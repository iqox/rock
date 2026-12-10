use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use slab::Slab;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior};
use tracing::{info, warn};

use crate::bedrock::session::{BedrockSession, SessionAction};
use crate::config::{Config, Mtu};
use crate::nethernet::SessionId;
use crate::peer::{OpeningPeer, PeerAction, PeerEvent, PeerId, PeerSlot};
use crate::raknet::{self, OfflinePacket, OutgoingOffline, PROTOCOL_VERSION, PacketKind};

const TICK_INTERVAL: Duration = Duration::from_millis(50);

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

#[derive(Debug, Eq, PartialEq)]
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
        xuid: String,
        uuid: [u8; 16],
        playfab_id: String,
    },
    PeerDisconnected {
        transport: TransportKind,
        peer: u64,
        reason: &'static str,
    },
}

pub struct UdpOutbound {
    pub to: SocketAddr,
    pub bytes: Bytes,
}

/// Exclusive owner of all transport and Bedrock session state (zero `Arc<Mutex>`).
pub struct Engine {
    config: Config,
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
    pub fn new(config: Config) -> Self {
        let cap = config.max_peers.get();
        Self {
            config,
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
                self.sessions.remove(&SessionKey::NetherNet(id));
                if self.nethernet_peers.remove(&id).is_some() {
                    out.push(EngineOutput::PeerDisconnected {
                        transport: TransportKind::NetherNet,
                        peer: id.0,
                        reason,
                    });
                }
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
            self.sessions.remove(&SessionKey::RakNet(id));
            self.peers.remove(id.0);
            self.by_addr.remove(&addr);
            out.push(EngineOutput::PeerDisconnected {
                transport: TransportKind::RakNet,
                peer: id.0 as u64,
                reason,
            });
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
        session.feed_batch(raw, &mut actions);

        let mut chats = Vec::new();
        let mut disconnect: Option<&'static str> = None;

        for action in actions.drain(..) {
            match action {
                SessionAction::SendBatch(bytes) => self.send_batch_to_peer(key, bytes, now_ms, out),
                SessionAction::Spawned {
                    entity_id,
                    name,
                    xuid,
                    uuid,
                    playfab_id,
                } => {
                    chats.push(format!("§e{name} joined Rock"));
                    out.push(EngineOutput::PeerSpawned {
                        transport: key.transport(),
                        entity_id,
                        name,
                        xuid,
                        uuid,
                        playfab_id,
                    });
                }
                SessionAction::Chat { sender, message } => {
                    chats.push(format!("<{sender}> {message}"));
                }
                SessionAction::Disconnect(reason) => disconnect = Some(reason),
            }
        }
        self.session_actions = actions;

        for line in chats {
            self.broadcast_chat(&line, now_ms, out);
        }

        if let Some(reason) = disconnect {
            self.sessions.remove(&key);
            match key {
                SessionKey::RakNet(id) => {
                    if let Some(slot) = self.peers.get(id.0) {
                        let addr = slot.addr();
                        self.by_addr.remove(&addr);
                        self.peers.remove(id.0);
                    }
                }
                SessionKey::NetherNet(id) => {
                    self.nethernet_peers.remove(&id);
                }
            }
            out.push(EngineOutput::PeerDisconnected {
                transport: key.transport(),
                peer: key.raw_id(),
                reason,
            });
        }
    }

    fn broadcast_chat(&mut self, msg: &str, now_ms: u64, out: &mut Vec<EngineOutput>) {
        let keys: Vec<SessionKey> = self
            .sessions
            .iter()
            .filter_map(|(&k, s)| s.is_playing().then_some(k))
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
    let mut ticker = tokio::time::interval(TICK_INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut outputs = Vec::with_capacity(16);
    let mut last_online = 0usize;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    engine.step(EngineInput::Shutdown, &mut outputs);
                    forward_outputs(&outputs, &tx);
                    let _ = online_tx.send(0);
                    outputs.clear();
                    break;
                }
            }
            _ = ticker.tick() => {
                let now_ms = start.elapsed().as_millis() as u64;
                engine.step(EngineInput::Tick { now_ms }, &mut outputs);
                forward_outputs(&outputs, &tx);
                sync_online(&engine, &mut last_online, &online_tx);
                outputs.clear();
            }
            maybe_input = rx.recv() => {
                let Some(input) = maybe_input else {
                    engine.step(EngineInput::Shutdown, &mut outputs);
                    forward_outputs(&outputs, &tx);
                    let _ = online_tx.send(0);
                    outputs.clear();
                    break;
                };
                engine.step(input, &mut outputs);
                forward_outputs(&outputs, &tx);
                sync_online(&engine, &mut last_online, &online_tx);
                outputs.clear();
            }
        }
    }
}

fn sync_online(engine: &Engine, last_online: &mut usize, online_tx: &watch::Sender<usize>) {
    let current = engine.online_count();
    if current != *last_online {
        *last_online = current;
        let _ = online_tx.send(current);
    }
}

fn forward_outputs(outputs: &[EngineOutput], tx: &mpsc::Sender<UdpOutbound>) {
    for output in outputs {
        match output {
            EngineOutput::UdpSend { to, bytes } => {
                if tx
                    .try_send(UdpOutbound {
                        to: *to,
                        bytes: bytes.clone(),
                    })
                    .is_err()
                {
                    warn!(peer = %to, "outbound UDP channel full, dropping datagram");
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
                xuid,
                uuid,
                playfab_id,
            } => {
                info!(?transport, entity_id, player = %name, %xuid, ?uuid, %playfab_id, "player spawned in world");
            }
            EngineOutput::PeerDisconnected {
                transport,
                peer,
                reason,
            } => {
                info!(?transport, peer, reason, "session closed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use bytes::BufMut;

    use super::*;
    use crate::raknet::{
        DATAGRAM_VALID, Frame, ID_CONNECTED_PING, ID_CONNECTED_PONG, ID_CONN_REQUEST,
        ID_CONN_REQUEST_ACCEPTED, ID_DISCONNECT_NOTIFICATION, ID_NEW_INCOMING_CONN,
        ID_OPEN_CONN_REP_1, ID_OPEN_CONN_REP_2, ID_OPEN_CONN_REQ_1, ID_OPEN_CONN_REQ_2,
        ID_UNCONNECTED_PING, ID_UNCONNECTED_PONG, MAGIC, Reliability,
    };
    use crate::wire::{U24, write_rak_addr};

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

    #[test]
    fn offline_ping_and_full_raknet_handshake_into_bedrock_settings() {
        let mut engine = Engine::new(Config::default());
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

        // Bedrock RequestNetworkSettings (2259) over RakNet -> triggers NetworkSettings response
        let req_settings = Bytes::from_static(&[0xFE, 0x06, 0xC1, 0x01, 0x00, 0x00, 0x08, 0xD3]);
        let out = step_udp(&mut engine, addr, wrap_reliable(3, 3, 3, req_settings), 70);
        assert!(out.iter().any(|o| match o {
            EngineOutput::UdpSend { bytes, .. } if bytes[0] == DATAGRAM_VALID => {
                let dg = raknet::decode_datagram(bytes.clone()).expect("dg");
                dg.frames[0].payload.starts_with(b"\xFE")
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

    #[test]
    fn reassembles_out_of_order_splits_into_bedrock_and_blocks_order_window_overflow() {
        let mut engine = Engine::new(Config::default());
        let addr = client_addr();

        let mut ocr2 = BytesMut::new();
        ocr2.put_u8(ID_OPEN_CONN_REQ_2);
        ocr2.put_slice(&MAGIC);
        write_rak_addr(&mut ocr2, Config::default().bind_addr);
        ocr2.put_u16(1400);
        ocr2.put_i64(1);
        let _ = step_udp(&mut engine, addr, ocr2.freeze(), 1);

        let mut nic = BytesMut::new();
        nic.put_u8(ID_NEW_INCOMING_CONN);
        write_rak_addr(&mut nic, Config::default().bind_addr);
        nic.put_i64(1);
        nic.put_i64(2);
        let _ = step_udp(&mut engine, addr, wrap_reliable(0, 0, 0, nic.freeze()), 2);

        // Split valid RequestNetworkSettings(2259) across 2 fragments arriving out of order
        let f1 = Frame {
            reliability: Reliability::ReliableOrdered,
            reliable_index: Some(U24::new(1)),
            sequence_index: None,
            order: Some((U24::new(1), 0)),
            split: Some(raknet::SplitMeta { count: 2, id: 9, index: 1 }),
            payload: Bytes::from_static(&[0x00, 0x00, 0x08, 0xD3]),
        };
        let mut d1 = BytesMut::new();
        raknet::encode_datagram(U24::new(1), std::slice::from_ref(&f1), &mut d1);
        let out1 = step_udp(&mut engine, addr, d1.freeze(), 3);
        assert!(!out1.iter().any(|o| matches!(o, EngineOutput::UdpSend { bytes, .. } if bytes[0] == DATAGRAM_VALID)));

        let f0 = Frame {
            reliability: Reliability::ReliableOrdered,
            reliable_index: Some(U24::new(2)),
            sequence_index: None,
            order: Some((U24::new(1), 0)),
            split: Some(raknet::SplitMeta { count: 2, id: 9, index: 0 }),
            payload: Bytes::from_static(&[0xFE, 0x06, 0xC1, 0x01]),
        };
        let mut d0 = BytesMut::new();
        raknet::encode_datagram(U24::new(2), std::slice::from_ref(&f0), &mut d0);
        let out0 = step_udp(&mut engine, addr, d0.freeze(), 4);
        assert!(out0.iter().any(|o| match o {
            EngineOutput::UdpSend { bytes, .. } if bytes[0] == DATAGRAM_VALID => {
                raknet::decode_datagram(bytes.clone()).expect("dg").frames[0].payload.starts_with(b"\xFE")
            }
            _ => false,
        }));

        let out_abuse = step_udp(
            &mut engine,
            addr,
            wrap_reliable(3, 3, 50_000, Bytes::from_static(b"\xFE")),
            5,
        );
        assert!(matches!(
            out_abuse.last(),
            Some(EngineOutput::PeerDisconnected {
                reason: "malformed datagram",
                ..
            })
        ));
    }
}
