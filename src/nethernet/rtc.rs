use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use str0m::change::SdpOffer;
use str0m::channel::ChannelId;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc, RtcConfig};

use crate::nethernet::NetherNetError;
use crate::nethernet::frame::{self, MAX_DATACHANNEL_CHUNK, SegmentAssembler};
use crate::nethernet::identity::{ServerIdentity, verify_remote_identity};
use crate::nethernet::sdp::{extract_offer_metadata, finalize_answer_sdp};

const SCTP_MAX_BUFFERED: usize = 4 * 1024 * 1024;
const SCTP_LOW_WATER_MARK: usize = 64 * 1024;
const MAX_PENDING_INBOUND: usize = 64;
const MAX_OUTBOUND_FRAMES: usize = 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub struct NegotiatingRtc {
    rtc: Rtc,
    reliable: Option<ChannelId>,
    unreliable: Option<ChannelId>,
    max_chunk: usize,
    reliable_asm: SegmentAssembler,
    unreliable_asm: SegmentAssembler,
    pending_inbound: VecDeque<Bytes>,
    started_at: Instant,
}

pub struct OpenRtc {
    rtc: Rtc,
    reliable: ChannelId,
    unreliable: ChannelId,
    max_chunk: usize,
    reliable_asm: SegmentAssembler,
    unreliable_asm: SegmentAssembler,
    outbound_frames: VecDeque<Bytes>,
    last_activity: Instant,
}

/// Sans-I/O WebRTC session guaranteeing both DataChannels exist before `Open`.
pub enum RtcPeer {
    Negotiating(NegotiatingRtc),
    Open(OpenRtc),
}

pub enum RtcOutput {
    UdpSend {
        src: SocketAddr,
        dst: SocketAddr,
        bytes: Bytes,
    },
    TimeoutAt(Instant),
    Opened,
    GameBatch(Bytes),
    Closed(&'static str),
}

impl RtcPeer {
    pub fn accept_offer(
        offer_sdp: &str,
        local_addrs: &[SocketAddr],
        identity: &ServerIdentity,
        now: Instant,
    ) -> Result<(Self, String), NetherNetError> {
        let meta = extract_offer_metadata(offer_sdp)?;
        if let Some(b64_id) = &meta.identity_b64 {
            let _ = verify_remote_identity(b64_id, &meta.fingerprints)?;
        }

        let mut rtc = RtcConfig::new()
            .set_sctp_max_buffered_amount(SCTP_MAX_BUFFERED)
            .build(now);
        for &addr in local_addrs {
            let cand = Candidate::host(addr, Protocol::Udp)
                .map_err(|e| NetherNetError::Rtc(format!("local candidate {addr}: {e}")))?;
            rtc.add_local_candidate(cand);
        }

        let offer = SdpOffer::from_sdp_string(&meta.sanitized_for_str0m)
            .map_err(|e| NetherNetError::InvalidSdp(format!("parse offer: {e}")))?;
        let answer = rtc
            .sdp_api()
            .accept_offer(offer)
            .map_err(|e| NetherNetError::InvalidSdp(format!("accept offer: {e}")))?;
        let (answer_sdp, local_max_msg) = finalize_answer_sdp(&answer.to_sdp_string(), identity)?;

        let remote_max = meta.max_message_size.unwrap_or(262_144);
        let max_chunk = usize::try_from(remote_max.min(local_max_msg).saturating_sub(1).max(1))
            .unwrap_or(MAX_DATACHANNEL_CHUNK)
            .min(MAX_DATACHANNEL_CHUNK);

        let _ = rtc.handle_input(Input::Timeout(now));
        let peer = Self::Negotiating(NegotiatingRtc {
            rtc,
            reliable: None,
            unreliable: None,
            max_chunk,
            reliable_asm: SegmentAssembler::new(),
            unreliable_asm: SegmentAssembler::new(),
            pending_inbound: VecDeque::new(),
            started_at: now,
        });
        Ok((peer, answer_sdp))
    }

    #[must_use]
    pub fn liveness_deadline(&self) -> Instant {
        match self {
            Self::Negotiating(p) => p.started_at + HANDSHAKE_TIMEOUT,
            Self::Open(p) => p.last_activity + IDLE_TIMEOUT,
        }
    }

    pub fn feed_udp(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        data: &[u8],
        now: Instant,
    ) -> Result<(), NetherNetError> {
        let parsed = Receive::new(Protocol::Udp, src, dst, data)
            .map_err(|e| NetherNetError::Rtc(format!("parse UDP into str0m: {e}")))?;
        let input = Input::Receive(now, parsed);
        if !self.rtc_mut().accepts(&input) {
            return Ok(());
        }
        match self {
            Self::Negotiating(p) => p.rtc.handle_input(input),
            Self::Open(p) => {
                p.last_activity = now;
                p.rtc.handle_input(input)
            }
        }
        .map_err(|e| NetherNetError::Rtc(format!("str0m handle_input: {e}")))
    }

    pub fn handle_timeout(&mut self, now: Instant) -> Result<(), NetherNetError> {
        if now >= self.liveness_deadline() {
            return Err(NetherNetError::Rtc(match self {
                Self::Negotiating(_) => "DataChannel open timeout".into(),
                Self::Open(_) => "WebRTC idle timeout".into(),
            }));
        }
        self.rtc_mut()
            .handle_input(Input::Timeout(now))
            .map_err(|e| NetherNetError::Rtc(format!("str0m timeout: {e}")))
    }

    pub fn send_reliable(&mut self, batch: &[u8]) -> Result<(), NetherNetError> {
        let Self::Open(open) = self else {
            return Err(NetherNetError::Rtc("DataChannels not open yet".into()));
        };
        let mut frames = Vec::new();
        frame::encode_segments(batch, open.max_chunk, &mut frames)?;
        if open.outbound_frames.len().saturating_add(frames.len()) > MAX_OUTBOUND_FRAMES {
            return Err(NetherNetError::Rtc("outbound SCTP queue full".into()));
        }
        open.outbound_frames.extend(frames);
        open.flush_outbound()
    }

    pub fn poll(&mut self, now: Instant, out: &mut Vec<RtcOutput>) {
        if let Self::Open(open) = self
            && open.flush_outbound().is_err()
        {
            out.push(RtcOutput::Closed("channel write failed"));
            return;
        }

        let mut close_reason: Option<&'static str> = None;
        let mut ready_to_open = false;

        while self.rtc_mut().is_alive() {
            let polled = self.rtc_mut().poll_output();
            match polled {
                Ok(Output::Timeout(t)) => {
                    out.push(RtcOutput::TimeoutAt(t));
                    break;
                }
                Ok(Output::Transmit(tx)) => {
                    if tx.source.ip().is_loopback() == tx.destination.ip().is_loopback() {
                        out.push(RtcOutput::UdpSend {
                            src: tx.source,
                            dst: tx.destination,
                            bytes: Bytes::copy_from_slice(&tx.contents),
                        });
                    }
                }
                Ok(Output::Event(ev)) => {
                    if let Err(reason) = self.handle_event(ev, out, &mut ready_to_open) {
                        close_reason = Some(reason);
                        break;
                    }
                }
                Err(_) => {
                    close_reason = Some("WebRTC poll error");
                    break;
                }
            }
        }

        if let Some(reason) = close_reason {
            out.push(RtcOutput::Closed(reason));
            return;
        }
        if !self.rtc_mut().is_alive() {
            out.push(RtcOutput::Closed("WebRTC session closed"));
            return;
        }
        if ready_to_open {
            self.promote_to_open(now, out);
        }
    }

    fn handle_event(
        &mut self,
        event: Event,
        out: &mut Vec<RtcOutput>,
        ready_to_open: &mut bool,
    ) -> Result<(), &'static str> {
        match event {
            Event::ChannelOpen(cid, label) => {
                if let Some(mut ch) = self.rtc_mut().channel(cid) {
                    ch.set_buffered_amount_low_threshold(SCTP_LOW_WATER_MARK);
                }
                if let Self::Negotiating(neg) = self {
                    match label.as_str() {
                        "ReliableDataChannel" if neg.reliable.is_none() => neg.reliable = Some(cid),
                        "UnreliableDataChannel" if neg.unreliable.is_none() => {
                            neg.unreliable = Some(cid);
                        }
                        _ => return Err("unexpected or duplicate DataChannel"),
                    }
                    if neg.reliable.is_some() && neg.unreliable.is_some() {
                        *ready_to_open = true;
                    }
                }
            }
            Event::ChannelData(data) => match self {
                Self::Negotiating(neg) => {
                    if Some(data.id) == neg.reliable {
                        if let Some(packet) = neg
                            .reliable_asm
                            .push(false, &data.data)
                            .map_err(|_| "invalid reliable frame")?
                        {
                            if neg.pending_inbound.len() >= MAX_PENDING_INBOUND {
                                return Err("pending inbound buffer overflow");
                            }
                            neg.pending_inbound.push_back(packet);
                        }
                    } else if Some(data.id) == neg.unreliable
                        && neg.unreliable_asm.push(true, &data.data).is_err()
                    {
                        return Err("invalid unreliable frame");
                    }
                }
                Self::Open(open) => {
                    if data.id == open.reliable {
                        if let Some(packet) = open
                            .reliable_asm
                            .push(false, &data.data)
                            .map_err(|_| "invalid reliable frame")?
                        {
                            out.push(RtcOutput::GameBatch(packet));
                        }
                    } else if data.id == open.unreliable
                        && open.unreliable_asm.push(true, &data.data).is_err()
                    {
                        return Err("invalid unreliable frame");
                    }
                }
            },
            Event::ChannelClose(cid) => {
                let matches_ours = match self {
                    Self::Negotiating(neg) => {
                        Some(cid) == neg.reliable || Some(cid) == neg.unreliable
                    }
                    Self::Open(open) => cid == open.reliable || cid == open.unreliable,
                };
                if matches_ours {
                    return Err("DataChannel closed by peer");
                }
            }
            Event::IceConnectionStateChange(IceConnectionState::Disconnected)
                if matches!(self, Self::Open(_)) =>
            {
                return Err("ICE disconnected");
            }
            Event::Closed => return Err("WebRTC closed"),
            _ => {}
        }
        Ok(())
    }

    fn promote_to_open(&mut self, now: Instant, out: &mut Vec<RtcOutput>) {
        let placeholder = RtcConfig::new().build(now);
        let dummy = Self::Negotiating(NegotiatingRtc {
            rtc: placeholder,
            reliable: None,
            unreliable: None,
            max_chunk: MAX_DATACHANNEL_CHUNK,
            reliable_asm: SegmentAssembler::new(),
            unreliable_asm: SegmentAssembler::new(),
            pending_inbound: VecDeque::new(),
            started_at: now,
        });
        let Self::Negotiating(mut neg) = std::mem::replace(self, dummy) else {
            return;
        };
        let (Some(reliable), Some(unreliable)) = (neg.reliable, neg.unreliable) else {
            return;
        };

        out.push(RtcOutput::Opened);
        while let Some(pkt) = neg.pending_inbound.pop_front() {
            out.push(RtcOutput::GameBatch(pkt));
        }

        *self = Self::Open(OpenRtc {
            rtc: neg.rtc,
            reliable,
            unreliable,
            max_chunk: neg.max_chunk,
            reliable_asm: neg.reliable_asm,
            unreliable_asm: neg.unreliable_asm,
            outbound_frames: VecDeque::new(),
            last_activity: now,
        });
    }

    fn rtc_mut(&mut self) -> &mut Rtc {
        match self {
            Self::Negotiating(p) => &mut p.rtc,
            Self::Open(p) => &mut p.rtc,
        }
    }
}

impl OpenRtc {
    fn flush_outbound(&mut self) -> Result<(), NetherNetError> {
        while let Some(frame) = self.outbound_frames.front() {
            let Some(mut ch) = self.rtc.channel(self.reliable) else {
                return Err(NetherNetError::Rtc("ReliableDataChannel closed".into()));
            };
            match ch.write(true, frame) {
                Ok(true) => {
                    self.outbound_frames.pop_front();
                }
                Ok(false) => break,
                Err(e) => return Err(NetherNetError::Rtc(format!("channel write: {e}"))),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use str0m::channel::ChannelConfig;

    use super::*;

    #[test]
    fn in_memory_webrtc_handshake_and_multifragment_roundtrip() {
        let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41001);
        let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41002);
        let start = Instant::now();

        let mut client = RtcConfig::new().build(start);
        client.add_local_candidate(Candidate::host(client_addr, Protocol::Udp).expect("cand"));

        let mut api = client.sdp_api();
        let rel_cid = api.add_channel_with_config(ChannelConfig {
            label: "ReliableDataChannel".into(),
            ordered: true,
            ..Default::default()
        });
        let _unrel_cid = api.add_channel_with_config(ChannelConfig {
            label: "UnreliableDataChannel".into(),
            ordered: false,
            reliability: str0m::channel::Reliability::MaxRetransmits { retransmits: 0 },
            ..Default::default()
        });
        let (offer, pending) = api.apply().expect("offer");

        let server_id = ServerIdentity::generate("self");
        let (mut server, answer_sdp) =
            RtcPeer::accept_offer(&offer.to_sdp_string(), &[server_addr], &server_id, start)
                .expect("accept offer");
        let answer = str0m::change::SdpAnswer::from_sdp_string(&answer_sdp).expect("answer sdp");
        client.sdp_api().accept_answer(pending, answer).expect("accept answer");

        let mut now = start;
        let mut opened = false;
        let mut client_rel_open = false;
        let mut client_received = Vec::new();
        let mut server_received = Vec::new();
        let mut sent_payloads = false;
        let payload_to_server = vec![0x42u8; 24_000];
        let payload_to_client = vec![0x99u8; 18_000];
        let mut client_asm = SegmentAssembler::new();

        for _ in 0..120 {
            let _ = client.handle_input(Input::Timeout(now));
            let _ = server.handle_timeout(now);

            while client.is_alive() {
                match client.poll_output().expect("client poll") {
                    Output::Timeout(_) => break,
                    Output::Transmit(tx) => {
                        server
                            .feed_udp(tx.source, tx.destination, &tx.contents, now)
                            .expect("server recv");
                    }
                    Output::Event(Event::ChannelOpen(cid, _)) if cid == rel_cid => {
                        client_rel_open = true;
                    }
                    Output::Event(Event::ChannelData(data)) if data.id == rel_cid => {
                        if let Some(done) = client_asm.push(false, &data.data).expect("asm") {
                            client_received.push(done);
                        }
                    }
                    Output::Event(_) => {}
                }
            }

            let mut srv_out = Vec::new();
            server.poll(now, &mut srv_out);
            for item in srv_out {
                match item {
                    RtcOutput::UdpSend { src, dst, bytes } => {
                        let recv = Receive::new(Protocol::Udp, src, dst, &bytes).expect("recv");
                        client.handle_input(Input::Receive(now, recv)).expect("client recv");
                    }
                    RtcOutput::Opened => opened = true,
                    RtcOutput::GameBatch(b) => server_received.push(b),
                    RtcOutput::Closed(r) => panic!("unexpected close: {r}"),
                    RtcOutput::TimeoutAt(_) => {}
                }
            }

            if opened && client_rel_open && !sent_payloads {
                sent_payloads = true;
                let mut client_segs = Vec::new();
                frame::encode_segments(&payload_to_server, MAX_DATACHANNEL_CHUNK, &mut client_segs)
                    .expect("seg");
                let mut ch = client.channel(rel_cid).expect("client rel channel");
                for seg in client_segs {
                    assert!(ch.write(true, &seg).expect("client write"));
                }
                server.send_reliable(&payload_to_client).expect("server send");
            }

            if !server_received.is_empty() && !client_received.is_empty() {
                break;
            }
            now += Duration::from_millis(5);
        }

        assert!(opened);
        assert_eq!(server_received, vec![Bytes::from(payload_to_server)]);
        assert_eq!(client_received, vec![Bytes::from(payload_to_client)]);
    }
}
