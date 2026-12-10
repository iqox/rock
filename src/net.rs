use std::io;
use std::net::SocketAddr;

use bytes::BytesMut;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::engine::{EngineInput, UdpOutbound};

const RECV_WINDOW: usize = 2048;
const SLAB_RESERVE: usize = 64 * 1024;

pub async fn bind(addr: SocketAddr) -> io::Result<UdpSocket> {
    UdpSocket::bind(addr).await
}

/// Thin Tokio UDP edge: zero-copy `BytesMut::split().freeze()`, explicit backpressure, clean drain.
pub async fn serve(
    socket: UdpSocket,
    to_engine: mpsc::Sender<EngineInput>,
    mut from_engine: mpsc::Receiver<UdpOutbound>,
    mut shutdown: watch::Receiver<bool>,
) {
    let start = Instant::now();
    let mut read_slab = BytesMut::with_capacity(SLAB_RESERVE);
    let mut dropped_inbound: u64 = 0;

    loop {
        if read_slab.len() < RECV_WINDOW {
            if read_slab.capacity() < RECV_WINDOW {
                read_slab.reserve(SLAB_RESERVE);
            }
            read_slab.resize(RECV_WINDOW, 0);
        }

        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    while let Ok(pkt) = from_engine.try_recv() {
                        let _ = socket.send_to(&pkt.bytes, pkt.to).await;
                    }
                    break;
                }
            }
            recv = socket.recv_from(&mut read_slab[..RECV_WINDOW]) => {
                match recv {
                    Ok((len, from)) if len > 0 => {
                        let mut frame = read_slab.split_to(RECV_WINDOW);
                        frame.truncate(len);
                        let now_ms = start.elapsed().as_millis() as u64;
                        let input = EngineInput::UdpPacket {
                            from,
                            bytes: frame.freeze(),
                            now_ms,
                        };
                        if to_engine.try_send(input).is_err() {
                            dropped_inbound += 1;
                            if dropped_inbound.is_power_of_two() {
                                warn!(dropped_inbound, "engine channel saturated, dropping UDP packet");
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => debug!(error = %err, "udp recv_from error"),
                }
            }
            maybe_out = from_engine.recv() => {
                match maybe_out {
                    Some(pkt) => {
                        if let Err(err) = socket.send_to(&pkt.bytes, pkt.to).await {
                            debug!(peer = %pkt.to, error = %err, "udp send_to error");
                        }
                    }
                    None => break,
                }
            }
        }
    }
}
