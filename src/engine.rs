use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use slab::Slab;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior};
use tracing::{debug, info, warn};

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
    UdpSend {
        to: SocketAddr,
        bytes: Bytes,
    },
    PeerConnected {
        transport: TransportKind,
        peer: u64,
        addr: SocketAddr,
        meta: i64,
    },
    PeerDisconnected {
        transport: TransportKind,
        peer: u64,
        reason: &'static str,
    },
    GameBatch {
        transport: TransportKind,
        peer: u64,
        bytes: Bytes,
    },
}

pub struct UdpOutbound {
    pub to: SocketAddr,
    pub bytes: Bytes,
}

/// Exclusive owner of all session state; executes purely deterministically via `Engine::step`.
pub struct Engine {
    config: Config,
    peers: Slab<PeerSlot>,
    by_addr: HashMap<SocketAddr, PeerId>,
    nethernet_peers: HashMap<SessionId, mpsc::Sender<Bytes>>,
    tx_scratch: BytesMut,
    pong_scratch: String,
    actions: Vec<PeerAction>,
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
            tx_scratch: BytesMut::with_capacity(2048),
            pong_scratch: String::with_capacity(192),
            actions: Vec::with_capacity(8),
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
                out.push(EngineOutput::PeerConnected {
                    transport: TransportKind::NetherNet,
                    peer: id.0,
                    addr,
                    meta: network_id as i64,
                });
            }
            EngineInput::NetherNetBatch { id, bytes } => {
                if self.nethernet_peers.contains_key(&id) {
                    out.push(EngineOutput::GameBatch {
                        transport: TransportKind::NetherNet,
                        peer: id.0,
                        bytes,
                    });
                }
            }
            EngineInput::NetherNetClosed { id, reason } => {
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

    fn on_udp(&mut self, from: SocketAddr, bytes: Bytes, now_ms: u64, out: &mut Vec<EngineOutput>) {
        let Some(&first) = bytes.first() else {
            return;
        };

        match raknet::classify_udp(first) {
            PacketKind::Offline => self.on_offline(from, &bytes, now_ms, out),
            PacketKind::Ack => self.dispatch_peer(from, PeerEvent::Ack { bytes, now_ms }, out),
            PacketKind::Nack => self.dispatch_peer(from, PeerEvent::Nack { bytes, now_ms }, out),
            PacketKind::Datagram => {
                self.dispatch_peer(from, PeerEvent::Datagram { bytes, now_ms }, out);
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
        self.drain_peer_actions(id, from, out);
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
            self.drain_peer_actions(id, addr, out);
        }
    }

    fn on_shutdown(&mut self, out: &mut Vec<EngineOutput>) {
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
        out: &mut Vec<EngineOutput>,
    ) {
        let mut disconnect_reason: Option<&'static str> = None;
        for action in self.actions.drain(..) {
            match action {
                PeerAction::SendUdp(bytes) => out.push(EngineOutput::UdpSend { to: addr, bytes }),
                PeerAction::SessionOpened { client_guid } => {
                    out.push(EngineOutput::PeerConnected {
                        transport: TransportKind::RakNet,
                        peer: id.0 as u64,
                        addr,
                        meta: client_guid,
                    });
                }
                PeerAction::GameBatch(bytes) => out.push(EngineOutput::GameBatch {
                    transport: TransportKind::RakNet,
                    peer: id.0 as u64,
                    bytes,
                }),
                PeerAction::Disconnected(reason) => disconnect_reason = Some(reason),
            }
        }
        if let Some(reason) = disconnect_reason {
            self.peers.remove(id.0);
            self.by_addr.remove(&addr);
            out.push(EngineOutput::PeerDisconnected {
                transport: TransportKind::RakNet,
                peer: id.0 as u64,
                reason,
            });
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
            EngineOutput::PeerDisconnected {
                transport,
                peer,
                reason,
            } => {
                info!(?transport, peer, reason, "session closed");
            }
            EngineOutput::GameBatch {
                transport,
                peer,
                bytes,
            } => {
                debug!(?transport, peer, len = bytes.len(), "game batch received");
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
    fn offline_ping_and_full_raknet_handshake_with_game_batch() {
        let mut engine = Engine::new(Config::default());
        let addr = client_addr();

        // 1. UnconnectedPing -> UnconnectedPong with field 9 == 1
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
        let motd = std::str::from_utf8(&pong[35..]).expect("utf8 motd");
        assert!(motd.contains(";2259;1.26.70;0;20;"));

        // 2. OpenConnectionRequest1 -> OpenConnectionReply1
        let mut ocr1 = BytesMut::new();
        ocr1.put_u8(ID_OPEN_CONN_REQ_1);
        ocr1.put_slice(&MAGIC);
        ocr1.put_u8(PROTOCOL_VERSION);
        ocr1.resize(1372, 0);
        let out = step_udp(&mut engine, addr, ocr1.freeze(), 20);
        let EngineOutput::UdpSend { bytes: rep1, .. } = &out[0] else {
            panic!("expected rep1");
        };
        assert_eq!(rep1[0], ID_OPEN_CONN_REP_1);

        // 3. OpenConnectionRequest2 -> OpenConnectionReply2
        let mut ocr2 = BytesMut::new();
        ocr2.put_u8(ID_OPEN_CONN_REQ_2);
        ocr2.put_slice(&MAGIC);
        write_rak_addr(&mut ocr2, Config::default().bind_addr);
        ocr2.put_u16(1400);
        ocr2.put_i64(999);
        let out = step_udp(&mut engine, addr, ocr2.freeze(), 30);
        let EngineOutput::UdpSend { bytes: rep2, .. } = &out[0] else {
            panic!("expected rep2");
        };
        assert_eq!(rep2[0], ID_OPEN_CONN_REP_2);

        // 4. ConnectionRequest -> ACK + ConnectionRequestAccepted
        let mut creq = BytesMut::new();
        creq.put_u8(ID_CONN_REQUEST);
        creq.put_i64(999);
        creq.put_i64(500);
        creq.put_u8(0);
        let out = step_udp(&mut engine, addr, wrap_reliable(0, 0, 0, creq.freeze()), 40);
        assert!(out.iter().any(|o| match o {
            EngineOutput::UdpSend { bytes, .. } if bytes[0] == DATAGRAM_VALID => {
                let dg = raknet::decode_datagram(bytes.clone()).expect("dg");
                dg.frames[0].payload[0] == ID_CONN_REQUEST_ACCEPTED
            }
            _ => false,
        }));

        // 5. NewIncomingConnection -> PeerConnected
        let mut nic = BytesMut::new();
        nic.put_u8(ID_NEW_INCOMING_CONN);
        write_rak_addr(&mut nic, Config::default().bind_addr);
        for _ in 0..10 {
            write_rak_addr(&mut nic, addr);
        }
        nic.put_i64(500);
        nic.put_i64(505);
        let out = step_udp(&mut engine, addr, wrap_reliable(1, 1, 1, nic.freeze()), 50);
        assert!(matches!(out.last(), Some(EngineOutput::PeerConnected { .. })));
        assert_eq!(engine.online_count(), 1);

        // 6. ConnectedPing -> ConnectedPong & GameBatch forwarding
        let mut cping = BytesMut::new();
        cping.put_u8(ID_CONNECTED_PING);
        cping.put_i64(888);
        let out = step_udp(&mut engine, addr, wrap_reliable(2, 2, 2, cping.freeze()), 60);
        assert!(out.iter().any(|o| match o {
            EngineOutput::UdpSend { bytes, .. } if bytes[0] == DATAGRAM_VALID => {
                let dg = raknet::decode_datagram(bytes.clone()).expect("dg");
                dg.frames[0].payload[0] == ID_CONNECTED_PONG
            }
            _ => false,
        }));

        let batch = Bytes::from_static(b"\xFE\x01\x02\x03");
        let out = step_udp(&mut engine, addr, wrap_reliable(3, 3, 3, batch.clone()), 70);
        assert!(out.contains(&EngineOutput::GameBatch {
            transport: TransportKind::RakNet,
            peer: 0,
            bytes: batch,
        }));

        // 7. Disconnect cleanly
        let disc = Bytes::from_static(&[ID_DISCONNECT_NOTIFICATION]);
        let out = step_udp(&mut engine, addr, wrap_reliable(4, 4, 4, disc), 80);
        assert!(matches!(
            out.last(),
            Some(EngineOutput::PeerDisconnected {
                reason: "client disconnected",
                ..
            })
        ));
        assert_eq!(engine.online_count(), 0);
    }

    #[test]
    fn reassembles_out_of_order_splits_and_blocks_order_window_overflow() {
        let mut engine = Engine::new(Config::default());
        let addr = client_addr();

        // Fast promote to Connected via OCR2 -> ConnReq -> NewIncomingConn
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

        // Send split fragment 1 before fragment 0
        let f1 = Frame {
            reliability: Reliability::ReliableOrdered,
            reliable_index: Some(U24::new(1)),
            sequence_index: None,
            order: Some((U24::new(1), 0)),
            split: Some(raknet::SplitMeta {
                count: 2,
                id: 9,
                index: 1,
            }),
            payload: Bytes::from_static(b"WORLD"),
        };
        let mut d1 = BytesMut::new();
        raknet::encode_datagram(U24::new(1), std::slice::from_ref(&f1), &mut d1);
        let out1 = step_udp(&mut engine, addr, d1.freeze(), 3);
        assert!(!out1.iter().any(|o| matches!(o, EngineOutput::GameBatch { .. })));

        let f0 = Frame {
            reliability: Reliability::ReliableOrdered,
            reliable_index: Some(U24::new(2)),
            sequence_index: None,
            order: Some((U24::new(1), 0)),
            split: Some(raknet::SplitMeta {
                count: 2,
                id: 9,
                index: 0,
            }),
            payload: Bytes::from_static(b"\xFEHELLO_"),
        };
        let mut d0 = BytesMut::new();
        raknet::encode_datagram(U24::new(2), std::slice::from_ref(&f0), &mut d0);
        let out0 = step_udp(&mut engine, addr, d0.freeze(), 4);
        assert!(out0.contains(&EngineOutput::GameBatch {
            transport: TransportKind::RakNet,
            peer: 0,
            bytes: Bytes::from_static(b"\xFEHELLO_WORLD"),
        }));

        // Order window abuse (> 2048 ahead) disconnects peer without memory bloat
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
