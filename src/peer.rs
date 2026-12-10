use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::SocketAddr;

use bytes::{BufMut, Bytes, BytesMut};

use crate::config::Mtu;
use crate::raknet::{
    self, AckRecord, Frame, ID_CONNECTED_PING, ID_CONN_REQUEST, ID_DISCONNECT_NOTIFICATION,
    ID_NEW_INCOMING_CONN, ORDER_CHANNELS, Reliability, SplitMeta,
};
use crate::wire::{U24, WireError};

const MAX_CONCURRENT_SPLITS: usize = 64;
const MAX_SPLIT_PARTS: u32 = 512;
const MAX_SPLIT_BYTES: usize = 2 * 1024 * 1024;
const SPLIT_STALE_MS: u64 = 10_000;
const MAX_ORDER_WINDOW: usize = 2048;
const MAX_RECV_DUPLICATE_WINDOW: usize = 4096;
const MAX_RESEND_QUEUE: usize = 4096;
const RESEND_RTO_MS: u64 = 500;
const PEER_TIMEOUT_MS: u64 = 30_000;

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct PeerId(pub usize);

struct SplitEntry {
    count: u32,
    received: usize,
    total_bytes: usize,
    created_ms: u64,
    parts: Vec<Option<Bytes>>,
}

struct SplitTable {
    entries: HashMap<u16, SplitEntry>,
}

impl SplitTable {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn insert(
        &mut self,
        meta: SplitMeta,
        payload: Bytes,
        now_ms: u64,
    ) -> Result<Option<Bytes>, WireError> {
        if meta.count > MAX_SPLIT_PARTS || meta.index >= meta.count {
            return Err(WireError::LimitExceeded("split fragment count"));
        }

        if !self.entries.contains_key(&meta.id) && self.entries.len() >= MAX_CONCURRENT_SPLITS {
            self.purge_stale(now_ms);
            if self.entries.len() >= MAX_CONCURRENT_SPLITS {
                return Err(WireError::LimitExceeded("too many active splits"));
            }
        }

        let entry = self.entries.entry(meta.id).or_insert_with(|| SplitEntry {
            count: meta.count,
            received: 0,
            total_bytes: 0,
            created_ms: now_ms,
            parts: vec![None; meta.count as usize],
        });

        if entry.count != meta.count {
            return Err(WireError::LimitExceeded("mismatched split count"));
        }

        let idx = meta.index as usize;
        if entry.parts[idx].is_some() {
            return Ok(None);
        }

        let new_total = entry.total_bytes.saturating_add(payload.len());
        if new_total > MAX_SPLIT_BYTES {
            self.entries.remove(&meta.id);
            return Err(WireError::LimitExceeded("reassembled split exceeds 2 MiB"));
        }

        entry.total_bytes = new_total;
        entry.received += 1;
        entry.parts[idx] = Some(payload);

        if entry.received < entry.count as usize {
            return Ok(None);
        }

        let Some(done) = self.entries.remove(&meta.id) else {
            return Ok(None);
        };
        let mut combined = BytesMut::with_capacity(done.total_bytes);
        for part in done.parts.into_iter().flatten() {
            combined.put_slice(&part);
        }
        Ok(Some(combined.freeze()))
    }

    fn purge_stale(&mut self, now_ms: u64) {
        self.entries
            .retain(|_, entry| now_ms.saturating_sub(entry.created_ms) < SPLIT_STALE_MS);
    }
}

struct SentDatagram {
    sent_ms: u64,
    frames: Vec<Frame>,
}

pub struct ReliabilityState {
    next_send_seq: U24,
    next_reliable_index: U24,
    next_order_index: [U24; ORDER_CHANNELS],
    next_split_id: u16,

    highest_recv_seq: Option<U24>,
    pending_acks: BTreeSet<U24>,
    pending_nacks: BTreeSet<U24>,
    seen_reliable: BTreeSet<U24>,

    expected_order: [U24; ORDER_CHANNELS],
    reorder_buf: [BTreeMap<U24, Bytes>; ORDER_CHANNELS],
    splits: SplitTable,

    outbound_queue: VecDeque<Frame>,
    sent_unacked: BTreeMap<U24, SentDatagram>,
}

impl ReliabilityState {
    fn new() -> Self {
        Self {
            next_send_seq: U24::default(),
            next_reliable_index: U24::default(),
            next_order_index: [U24::default(); ORDER_CHANNELS],
            next_split_id: 0,
            highest_recv_seq: None,
            pending_acks: BTreeSet::new(),
            pending_nacks: BTreeSet::new(),
            seen_reliable: BTreeSet::new(),
            expected_order: [U24::default(); ORDER_CHANNELS],
            reorder_buf: std::array::from_fn(|_| BTreeMap::new()),
            splits: SplitTable::new(),
            outbound_queue: VecDeque::new(),
            sent_unacked: BTreeMap::new(),
        }
    }

    pub fn queue_reliable(&mut self, payload: Bytes, mtu: Mtu) {
        let max_chunk = mtu.payload_limit().max(64);
        let order_idx = self.next_order_index[0];
        self.next_order_index[0] = order_idx.wrapping_add(1);

        if payload.len() <= max_chunk {
            let rel = self.next_reliable_index;
            self.next_reliable_index = rel.wrapping_add(1);
            self.outbound_queue.push_back(Frame {
                reliability: Reliability::ReliableOrdered,
                reliable_index: Some(rel),
                sequence_index: None,
                order: Some((order_idx, 0)),
                split: None,
                payload,
            });
            return;
        }

        let split_id = self.next_split_id;
        self.next_split_id = self.next_split_id.wrapping_add(1);
        let count = payload.len().div_ceil(max_chunk) as u32;
        for (idx, offset) in (0..payload.len()).step_by(max_chunk).enumerate() {
            let end = (offset + max_chunk).min(payload.len());
            let rel = self.next_reliable_index;
            self.next_reliable_index = rel.wrapping_add(1);
            self.outbound_queue.push_back(Frame {
                reliability: Reliability::ReliableOrdered,
                reliable_index: Some(rel),
                sequence_index: None,
                order: Some((order_idx, 0)),
                split: Some(SplitMeta {
                    count,
                    id: split_id,
                    index: idx as u32,
                }),
                payload: payload.slice(offset..end),
            });
        }
    }

    fn receive_datagram(
        &mut self,
        raw: Bytes,
        now_ms: u64,
        delivered: &mut Vec<Bytes>,
    ) -> Result<(), WireError> {
        let datagram = raknet::decode_datagram(raw)?;
        self.record_seq(datagram.seq);

        for frame in datagram.frames {
            if let Some(rel) = frame.reliable_index
                && !self.mark_reliable_seen(rel)
            {
                continue;
            }
            let payload = if let Some(split) = frame.split {
                match self.splits.insert(split, frame.payload, now_ms)? {
                    Some(full) => full,
                    None => continue,
                }
            } else {
                frame.payload
            };

            if frame.reliability == Reliability::ReliableOrdered
                && let Some((order_idx, ch)) = frame.order
            {
                self.push_ordered(ch, order_idx, payload, delivered)?;
            } else {
                delivered.push(payload);
            }
        }
        Ok(())
    }

    fn record_seq(&mut self, seq: U24) {
        self.pending_nacks.remove(&seq);
        self.pending_acks.insert(seq);

        match self.highest_recv_seq {
            None => self.highest_recv_seq = Some(seq),
            Some(high) => {
                let diff = seq.signed_diff(high);
                if diff > 1 {
                    let gap = (diff - 1).min(MAX_ORDER_WINDOW as i32) as u32;
                    for step in 1..=gap {
                        self.pending_nacks.insert(high.wrapping_add(step));
                    }
                    self.highest_recv_seq = Some(seq);
                } else if diff == 1 {
                    self.highest_recv_seq = Some(seq);
                }
            }
        }
    }

    fn mark_reliable_seen(&mut self, rel: U24) -> bool {
        if !self.seen_reliable.insert(rel) {
            return false;
        }
        while self.seen_reliable.len() > MAX_RECV_DUPLICATE_WINDOW {
            let _ = self.seen_reliable.pop_first();
        }
        true
    }

    fn push_ordered(
        &mut self,
        channel: u8,
        idx: U24,
        payload: Bytes,
        delivered: &mut Vec<Bytes>,
    ) -> Result<(), WireError> {
        let ch = usize::from(channel);
        let expected = self.expected_order[ch];
        let diff = idx.signed_diff(expected);

        if diff < 0 {
            return Ok(());
        }
        if diff as usize > MAX_ORDER_WINDOW {
            return Err(WireError::LimitExceeded("reliable order window overflow"));
        }

        if diff == 0 {
            delivered.push(payload);
            let mut next = expected.wrapping_add(1);
            while let Some(queued) = self.reorder_buf[ch].remove(&next) {
                delivered.push(queued);
                next = next.wrapping_add(1);
            }
            self.expected_order[ch] = next;
        } else {
            self.reorder_buf[ch].entry(idx).or_insert(payload);
        }
        Ok(())
    }

    fn handle_ack(&mut self, raw: &[u8]) -> Result<(), WireError> {
        for rec in raknet::decode_ack_nack(raw)? {
            match rec {
                AckRecord::Single(seq) => {
                    self.sent_unacked.remove(&seq);
                }
                AckRecord::Range(min, max) => {
                    for raw_seq in min.as_u32()..=max.as_u32() {
                        self.sent_unacked.remove(&U24::new(raw_seq));
                    }
                }
            }
        }
        Ok(())
    }

    fn handle_nack(&mut self, raw: &[u8]) -> Result<(), WireError> {
        for rec in raknet::decode_ack_nack(raw)? {
            match rec {
                AckRecord::Single(seq) => self.requeue_sent(seq),
                AckRecord::Range(min, max) => {
                    for raw_seq in min.as_u32()..=max.as_u32() {
                        self.requeue_sent(U24::new(raw_seq));
                    }
                }
            }
        }
        Ok(())
    }

    fn requeue_sent(&mut self, seq: U24) {
        if let Some(sent) = self.sent_unacked.remove(&seq) {
            for frame in sent.frames.into_iter().rev() {
                if self.outbound_queue.len() < MAX_RESEND_QUEUE {
                    self.outbound_queue.push_front(frame);
                }
            }
        }
    }

    fn flush(
        &mut self,
        mtu: Mtu,
        now_ms: u64,
        scratch: &mut BytesMut,
        out: &mut Vec<PeerAction>,
    ) {
        if !self.pending_acks.is_empty() {
            let seqs: Vec<U24> = self.pending_acks.iter().copied().collect();
            self.pending_acks.clear();
            raknet::encode_ack_nack(true, &seqs, scratch);
            out.push(PeerAction::SendUdp(scratch.split().freeze()));
        }

        if !self.pending_nacks.is_empty() {
            let seqs: Vec<U24> = self.pending_nacks.iter().copied().collect();
            self.pending_nacks.clear();
            raknet::encode_ack_nack(false, &seqs, scratch);
            out.push(PeerAction::SendUdp(scratch.split().freeze()));
        }

        let resend_due: Vec<U24> = self
            .sent_unacked
            .iter()
            .filter_map(|(seq, entry)| {
                (now_ms.saturating_sub(entry.sent_ms) >= RESEND_RTO_MS).then_some(*seq)
            })
            .collect();
        for seq in resend_due {
            self.requeue_sent(seq);
        }

        let limit = mtu.payload_limit().max(64);
        while !self.outbound_queue.is_empty() {
            let mut batch = Vec::with_capacity(4);
            let mut batch_bytes = 4usize;

            while let Some(front) = self.outbound_queue.front() {
                let frame_cost = 24 + front.payload.len();
                if !batch.is_empty() && batch_bytes + frame_cost > limit {
                    break;
                }
                if let Some(frame) = self.outbound_queue.pop_front() {
                    batch_bytes += frame_cost;
                    batch.push(frame);
                }
            }

            let seq = self.next_send_seq;
            self.next_send_seq = seq.wrapping_add(1);
            raknet::encode_datagram(seq, &batch, scratch);
            out.push(PeerAction::SendUdp(scratch.split().freeze()));

            if batch.iter().any(|f| f.reliability.is_reliable()) {
                while self.sent_unacked.len() >= MAX_RESEND_QUEUE {
                    let _ = self.sent_unacked.pop_first();
                }
                self.sent_unacked.insert(
                    seq,
                    SentDatagram {
                        sent_ms: now_ms,
                        frames: batch,
                    },
                );
            }
        }
    }
}

pub struct OpeningPeer {
    pub addr: SocketAddr,
    pub mtu: Mtu,
    pub last_seen_ms: u64,
}

impl OpeningPeer {
    #[must_use]
    pub fn into_handshaking(self, mtu: Mtu, now_ms: u64) -> HandshakingPeer {
        HandshakingPeer {
            addr: self.addr,
            mtu,
            client_guid: 0,
            last_seen_ms: now_ms,
            reliability: ReliabilityState::new(),
        }
    }
}

pub struct HandshakingPeer {
    pub addr: SocketAddr,
    pub mtu: Mtu,
    pub client_guid: i64,
    pub last_seen_ms: u64,
    reliability: ReliabilityState,
}

impl HandshakingPeer {
    #[must_use]
    pub fn into_connected(self, now_ms: u64) -> ConnectedPeer {
        ConnectedPeer {
            addr: self.addr,
            mtu: self.mtu,
            client_guid: self.client_guid,
            last_seen_ms: now_ms,
            reliability: self.reliability,
        }
    }
}

pub struct ConnectedPeer {
    pub addr: SocketAddr,
    pub mtu: Mtu,
    pub client_guid: i64,
    pub last_seen_ms: u64,
    reliability: ReliabilityState,
}

pub enum PeerSlot {
    Opening(OpeningPeer),
    Handshaking(HandshakingPeer),
    Connected(ConnectedPeer),
}

pub enum PeerEvent {
    Datagram { bytes: Bytes, now_ms: u64 },
    Ack { bytes: Bytes, now_ms: u64 },
    Nack { bytes: Bytes, now_ms: u64 },
    #[cfg(test)]
    SendGameBatch { bytes: Bytes, now_ms: u64 },
    Tick { now_ms: u64 },
}

#[derive(Eq, PartialEq, Debug)]
pub enum PeerAction {
    SendUdp(Bytes),
    SessionOpened { client_guid: i64 },
    GameBatch(Bytes),
    Disconnected(&'static str),
}

impl PeerSlot {
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        match self {
            Self::Opening(p) => p.addr,
            Self::Handshaking(p) => p.addr,
            Self::Connected(p) => p.addr,
        }
    }

    #[must_use]
    pub const fn is_connected(&self) -> bool {
        matches!(self, Self::Connected(_))
    }

    pub fn promote_to_handshaking(&mut self, mtu: Mtu, now_ms: u64) {
        if let Self::Opening(opening) = self {
            let next = OpeningPeer {
                addr: opening.addr,
                mtu,
                last_seen_ms: now_ms,
            }
            .into_handshaking(mtu, now_ms);
            *self = Self::Handshaking(next);
        }
    }

    pub fn step(&mut self, event: PeerEvent, scratch: &mut BytesMut, out: &mut Vec<PeerAction>) {
        match event {
            PeerEvent::Tick { now_ms } => self.on_tick(now_ms, scratch, out),
            #[cfg(test)]
            PeerEvent::SendGameBatch { bytes, now_ms } => {
                if let Self::Connected(peer) = self {
                    peer.reliability.queue_reliable(bytes, peer.mtu);
                    peer.reliability.flush(peer.mtu, now_ms, scratch, out);
                }
            }
            PeerEvent::Ack { bytes, now_ms } => {
                if let Some((mtu, rel, seen)) = self.reliability_mut() {
                    *seen = now_ms;
                    let _ = rel.handle_ack(&bytes);
                    rel.flush(mtu, now_ms, scratch, out);
                }
            }
            PeerEvent::Nack { bytes, now_ms } => {
                if let Some((mtu, rel, seen)) = self.reliability_mut() {
                    *seen = now_ms;
                    let _ = rel.handle_nack(&bytes);
                    rel.flush(mtu, now_ms, scratch, out);
                }
            }
            PeerEvent::Datagram { bytes, now_ms } => self.on_datagram(bytes, now_ms, scratch, out),
        }
    }

    fn reliability_mut(&mut self) -> Option<(Mtu, &mut ReliabilityState, &mut u64)> {
        match self {
            Self::Opening(_) => None,
            Self::Handshaking(p) => Some((p.mtu, &mut p.reliability, &mut p.last_seen_ms)),
            Self::Connected(p) => Some((p.mtu, &mut p.reliability, &mut p.last_seen_ms)),
        }
    }

    fn on_tick(&mut self, now_ms: u64, scratch: &mut BytesMut, out: &mut Vec<PeerAction>) {
        let last_seen = match self {
            Self::Opening(p) => p.last_seen_ms,
            Self::Handshaking(p) => p.last_seen_ms,
            Self::Connected(p) => p.last_seen_ms,
        };
        if now_ms.saturating_sub(last_seen) >= PEER_TIMEOUT_MS {
            out.push(PeerAction::Disconnected("session timeout"));
            return;
        }
        if let Some((mtu, rel, _)) = self.reliability_mut() {
            rel.splits.purge_stale(now_ms);
            rel.flush(mtu, now_ms, scratch, out);
        }
    }

    fn on_datagram(
        &mut self,
        bytes: Bytes,
        now_ms: u64,
        scratch: &mut BytesMut,
        out: &mut Vec<PeerAction>,
    ) {
        let mut delivered = Vec::new();
        let recv_ok = match self {
            Self::Opening(_) => return,
            Self::Handshaking(p) => {
                p.last_seen_ms = now_ms;
                p.reliability.receive_datagram(bytes, now_ms, &mut delivered)
            }
            Self::Connected(p) => {
                p.last_seen_ms = now_ms;
                p.reliability.receive_datagram(bytes, now_ms, &mut delivered)
            }
        };
        if recv_ok.is_err() {
            out.push(PeerAction::Disconnected("malformed datagram"));
            return;
        }

        for payload in delivered {
            let Some(&id) = payload.first() else {
                continue;
            };
            match self {
                Self::Handshaking(p) => match id {
                    ID_CONN_REQUEST => {
                        if let Ok((guid, req_time)) = raknet::decode_connection_request(&payload) {
                            p.client_guid = guid;
                            raknet::encode_connection_request_accepted(
                                p.addr, req_time, now_ms as i64, scratch,
                            );
                            p.reliability.queue_reliable(scratch.split().freeze(), p.mtu);
                        }
                    }
                    ID_NEW_INCOMING_CONN => {
                        if raknet::decode_new_incoming_connection(&payload).is_ok() {
                            p.reliability.flush(p.mtu, now_ms, scratch, out);
                            let placeholder = OpeningPeer {
                                addr: p.addr,
                                mtu: p.mtu,
                                last_seen_ms: now_ms,
                            };
                            if let Self::Handshaking(taken) =
                                std::mem::replace(self, Self::Opening(placeholder))
                            {
                                let connected = taken.into_connected(now_ms);
                                out.push(PeerAction::SessionOpened {
                                    client_guid: connected.client_guid,
                                });
                                *self = Self::Connected(connected);
                            }
                            return;
                        }
                    }
                    ID_DISCONNECT_NOTIFICATION => {
                        out.push(PeerAction::Disconnected("client disconnected"));
                        return;
                    }
                    _ => {}
                },
                Self::Connected(p) => match id {
                    ID_CONNECTED_PING => {
                        if let Ok(ping_time) = raknet::decode_connected_ping(&payload) {
                            raknet::encode_connected_pong(ping_time, now_ms as i64, scratch);
                            p.reliability.queue_reliable(scratch.split().freeze(), p.mtu);
                        }
                    }
                    ID_DISCONNECT_NOTIFICATION => {
                        out.push(PeerAction::Disconnected("client disconnected"));
                        return;
                    }
                    _ => out.push(PeerAction::GameBatch(payload)),
                },
                Self::Opening(_) => {}
            }
        }

        if let Some((mtu, rel, _)) = self.reliability_mut() {
            rel.flush(mtu, now_ms, scratch, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    #[test]
    fn outbound_game_batch_splits_across_mtu_and_retransmits_on_nack() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000);
        let mut slot = PeerSlot::Connected(
            OpeningPeer {
                addr,
                mtu: Mtu::clamp(500),
                last_seen_ms: 10,
            }
            .into_handshaking(Mtu::clamp(500), 10)
            .into_connected(10),
        );
        let mut scratch = BytesMut::new();
        let mut actions = Vec::new();
        slot.step(
            PeerEvent::SendGameBatch {
                bytes: Bytes::from(vec![0xFE; 1200]),
                now_ms: 20,
            },
            &mut scratch,
            &mut actions,
        );
        assert!(actions.len() >= 3);

        // NACK for datagram seq 0 triggers immediate retransmission
        let mut nack = BytesMut::new();
        raknet::encode_ack_nack(false, &[U24::new(0)], &mut nack);
        actions.clear();
        slot.step(
            PeerEvent::Nack {
                bytes: nack.freeze(),
                now_ms: 25,
            },
            &mut scratch,
            &mut actions,
        );
        assert!(matches!(actions.first(), Some(PeerAction::SendUdp(_))));
    }
}
