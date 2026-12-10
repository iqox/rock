use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep_until, timeout};
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::engine::EngineInput;
use crate::nethernet::SessionId;
use crate::nethernet::identity::ServerIdentity;
use crate::nethernet::rtc::{RtcOutput, RtcPeer};

const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_SDP_BODY_BYTES: usize = 1024 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ServerStatus<'a> {
    name: &'a str,
    protocol: u32,
    version: &'a str,
    level: &'a str,
    players: usize,
    max_players: usize,
    game_type: i32,
}

pub async fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
    TcpListener::bind(addr).await
}

pub async fn serve(
    listener: TcpListener,
    config: Config,
    online_rx: watch::Receiver<usize>,
    to_engine: mpsc::Sender<EngineInput>,
    mut shutdown: watch::Receiver<bool>,
) {
    let identity = ServerIdentity::generate("self");
    let mut next_session_id = 1u64;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer_addr)) => {
                        let session_id = SessionId(next_session_id);
                        next_session_id = next_session_id.wrapping_add(1).max(1);
                        let cfg = config.clone();
                        let online = online_rx.clone();
                        let engine_tx = to_engine.clone();
                        let id = identity.clone();
                        let stop = shutdown.clone();
                        tokio::spawn(async move {
                            handle_http_connection(stream, peer_addr, session_id, cfg, id, online, engine_tx, stop).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "nethernet HTTP accept error");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_http_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    session_id: SessionId,
    config: Config,
    identity: ServerIdentity,
    online_rx: watch::Receiver<usize>,
    to_engine: mpsc::Sender<EngineInput>,
    shutdown: watch::Receiver<bool>,
) {
    let Ok(local_addr) = stream.local_addr() else {
        return;
    };
    let req = match read_http_request(&mut stream).await {
        Ok(req) => req,
        Err(HttpReadOutcome::FastClose) => return,
        Err(HttpReadOutcome::ErrorResponse(code, reason, msg)) => {
            let _ = write_http_response(&mut stream, code, reason, "text/plain", msg.as_bytes()).await;
            return;
        }
    };

    let path = req.path.split('?').next().unwrap_or(&req.path);
    match (req.method.as_str(), path) {
        ("GET", "/v1/join") => {
            let status = ServerStatus {
                name: config.motd.as_str(),
                protocol: config.protocol_version,
                version: config.version_name,
                level: config.level_name.as_str(),
                players: *online_rx.borrow(),
                max_players: config.max_peers.get(),
                game_type: config.game_type,
            };
            if let Ok(json) = serde_json::to_vec(&status) {
                let _ = write_http_response(&mut stream, 200, "OK", "application/json", &json).await;
            }
        }
        ("POST", p) if p.starts_with("/v1/join/") => {
            let net_str = &p["/v1/join/".len()..];
            let Ok(network_id) = net_str.parse::<u64>() else {
                let _ = write_http_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    "text/plain",
                    b"Expected /v1/join/{uint64}",
                )
                .await;
                return;
            };
            let Ok(offer_sdp) = String::from_utf8(req.body) else {
                let _ = write_http_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    "text/plain",
                    b"Invalid UTF-8 SDP offer",
                )
                .await;
                return;
            };
            match negotiate_webrtc(
                session_id,
                network_id,
                local_addr,
                peer_addr,
                &offer_sdp,
                &identity,
                to_engine,
                shutdown,
            )
            .await
            {
                Ok(answer_sdp) => {
                    let _ = write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        "application/sdp",
                        answer_sdp.as_bytes(),
                    )
                    .await;
                }
                Err(err) => {
                    debug!(peer = %peer_addr, error = %err, "nethernet offer rejected");
                    let _ = write_http_response(
                        &mut stream,
                        500,
                        "Internal Server Error",
                        "text/plain",
                        b"WebRTC negotiation failed",
                    )
                    .await;
                }
            }
        }
        _ => {
            let _ = write_http_response(&mut stream, 404, "Not Found", "text/plain", b"Not Found").await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn negotiate_webrtc(
    session_id: SessionId,
    network_id: u64,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    offer_sdp: &str,
    identity: &ServerIdentity,
    to_engine: mpsc::Sender<EngineInput>,
    shutdown: watch::Receiver<bool>,
) -> io::Result<String> {
    let http_ip = pick_udp_bind_ip(local_addr.ip(), peer_addr.ip());
    let mut bind_ips = Vec::with_capacity(2);
    if let Some(lan_ip) = detect_primary_lan_ipv4() {
        bind_ips.push(IpAddr::V4(lan_ip));
    }
    if !bind_ips.contains(&http_ip) {
        bind_ips.push(http_ip);
    }

    let primary_sock = UdpSocket::bind(SocketAddr::new(bind_ips[0], 0)).await?;
    let primary_addr = primary_sock.local_addr()?;
    let mut local_addrs = vec![primary_addr];

    let mut secondary: Option<(SocketAddr, UdpSocket)> = None;
    if let Some(&extra_ip) = bind_ips.get(1)
        && let Ok(sock) = UdpSocket::bind(SocketAddr::new(extra_ip, 0)).await
        && let Ok(addr) = sock.local_addr()
    {
        local_addrs.push(addr);
        secondary = Some((addr, sock));
    }

    let (rtc, answer_sdp) = RtcPeer::accept_offer(offer_sdp, &local_addrs, identity, Instant::now())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

    tokio::spawn(run_webrtc_loop(
        session_id,
        network_id,
        peer_addr,
        (primary_addr, primary_sock),
        secondary,
        rtc,
        to_engine,
        shutdown,
    ));

    Ok(answer_sdp)
}

#[allow(clippy::too_many_arguments)]
async fn run_webrtc_loop(
    session_id: SessionId,
    network_id: u64,
    peer_addr: SocketAddr,
    primary: (SocketAddr, UdpSocket),
    secondary: Option<(SocketAddr, UdpSocket)>,
    mut rtc: RtcPeer,
    to_engine: mpsc::Sender<EngineInput>,
    mut shutdown: watch::Receiver<bool>,
) {
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Bytes>(256);
    let mut recv_primary = [0u8; 4096];
    let mut recv_secondary = [0u8; 4096];
    let mut outputs = Vec::with_capacity(8);
    let close_reason;

    'outer: loop {
        outputs.clear();
        rtc.poll(Instant::now(), &mut outputs);
        let mut next_timeout: Option<Instant> = None;

        for item in outputs.drain(..) {
            match item {
                RtcOutput::TimeoutAt(t) => next_timeout = Some(t),
                RtcOutput::UdpSend { src, dst, bytes } => {
                    let sock = match &secondary {
                        Some((sec_addr, sec_sock)) if src == *sec_addr => sec_sock,
                        _ => &primary.1,
                    };
                    let _ = sock.send_to(&bytes, dst).await;
                }
                RtcOutput::Opened => {
                    info!(session_id = session_id.0, network_id, peer = %peer_addr, "nethernet datachannels ready");
                    if to_engine
                        .send(EngineInput::NetherNetOpened {
                            id: session_id,
                            network_id,
                            addr: peer_addr,
                            outbound: outbound_tx.clone(),
                        })
                        .await
                        .is_err()
                    {
                        close_reason = "engine stopped";
                        break 'outer;
                    }
                }
                RtcOutput::GameBatch(bytes) => {
                    if to_engine
                        .send(EngineInput::NetherNetBatch {
                            id: session_id,
                            bytes,
                        })
                        .await
                        .is_err()
                    {
                        close_reason = "engine stopped";
                        break 'outer;
                    }
                }
                RtcOutput::Closed(reason) => {
                    close_reason = reason;
                    break 'outer;
                }
            }
        }

        let live = rtc.liveness_deadline();
        let deadline = next_timeout.unwrap_or(live).min(live);
        let tokio_deadline = tokio::time::Instant::from_std(deadline);

        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    close_reason = "server shutdown";
                    break;
                }
            }
            () = sleep_until(tokio_deadline) => {
                if rtc.handle_timeout(Instant::now()).is_err() {
                    close_reason = "webrtc timeout";
                    break;
                }
            }
            res = primary.1.recv_from(&mut recv_primary) => {
                match res {
                    Ok((len, src)) => {
                        let _ = rtc.feed_udp(normalize_addr(src), primary.0, &recv_primary[..len], Instant::now());
                    }
                    Err(_) => {
                        close_reason = "primary UDP closed";
                        break;
                    }
                }
            }
            res = recv_optional(&secondary, &mut recv_secondary) => {
                if let (Some((sec_addr, _)), Ok((len, src))) = (&secondary, res) {
                    let _ = rtc.feed_udp(normalize_addr(src), *sec_addr, &recv_secondary[..len], Instant::now());
                }
            }
            maybe_out = outbound_rx.recv() => {
                match maybe_out {
                    Some(batch) => {
                        if rtc.send_reliable(&batch).is_err() {
                            close_reason = "outbound reliable send failed";
                            break;
                        }
                    }
                    None => {
                        close_reason = "engine closed outbound";
                        break;
                    }
                }
            }
        }
    }

    let _ = to_engine
        .send(EngineInput::NetherNetClosed {
            id: session_id,
            reason: close_reason,
        })
        .await;
}

async fn recv_optional(
    sock: &Option<(SocketAddr, UdpSocket)>,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr)> {
    match sock {
        Some((_, udp)) => udp.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

fn detect_primary_lan_ipv4() -> Option<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    sock.connect((Ipv4Addr::new(1, 1, 1, 1), 80)).ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() && !v4.is_link_local() => {
            Some(v4)
        }
        _ => None,
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    }
}

fn normalize_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(normalize_ip(addr.ip()), addr.port())
}

fn pick_udp_bind_ip(local_ip: IpAddr, peer_ip: IpAddr) -> IpAddr {
    let norm_local = normalize_ip(local_ip);
    if !norm_local.is_unspecified() {
        return norm_local;
    }
    match normalize_ip(peer_ip) {
        IpAddr::V4(v4) if v4.is_loopback() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_loopback() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    }
}

struct HttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

enum HttpReadOutcome {
    FastClose,
    ErrorResponse(u16, &'static str, &'static str),
}

async fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, HttpReadOutcome> {
    let deadline = tokio::time::Instant::now() + HEADER_TIMEOUT;
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end;

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(HttpReadOutcome::FastClose);
        }
        let n = match timeout(deadline - now, stream.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Err(HttpReadOutcome::FastClose),
            Ok(Ok(n)) => n,
        };
        if buf.is_empty() && tmp[0] != b'G' && tmp[0] != b'P' {
            return Err(HttpReadOutcome::FastClose);
        }
        if buf.len().saturating_add(n) > MAX_HEADER_BYTES {
            return Err(HttpReadOutcome::ErrorResponse(
                431,
                "Request Header Fields Too Large",
                "Headers too large",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            header_end = pos;
            break;
        }
    }

    let (hdr_bytes, body_prefix) = buf.split_at(header_end.0);
    let extra_body = &body_prefix[header_end.1..];
    let hdr_str = std::str::from_utf8(hdr_bytes).map_err(|_| {
        HttpReadOutcome::ErrorResponse(400, "Bad Request", "Invalid HTTP headers")
    })?;

    let mut lines = hdr_str.split('\n').map(|l| l.trim_end_matches('\r'));
    let request_line = lines.next().unwrap_or("");
    let mut req_parts = request_line.split_ascii_whitespace();
    let method = req_parts
        .next()
        .ok_or(HttpReadOutcome::ErrorResponse(400, "Bad Request", "Missing method"))?
        .to_owned();
    let path = req_parts
        .next()
        .ok_or(HttpReadOutcome::ErrorResponse(400, "Bad Request", "Missing path"))?
        .to_owned();
    let version = req_parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(HttpReadOutcome::ErrorResponse(400, "Bad Request", "Bad HTTP version"));
    }

    let mut content_length = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            let parsed = v.trim().parse::<usize>().map_err(|_| {
                HttpReadOutcome::ErrorResponse(400, "Bad Request", "Invalid Content-Length")
            })?;
            if parsed > MAX_SDP_BODY_BYTES {
                return Err(HttpReadOutcome::ErrorResponse(413, "Payload Too Large", "Body too large"));
            }
            content_length = Some(parsed);
        }
    }

    let body = match content_length {
        Some(len) => read_exact_body(stream, extra_body, len).await?,
        None => Vec::new(),
    };
    Ok(HttpRequest { method, path, body })
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((pos, 4));
    }
    buf.windows(2).position(|w| w == b"\n\n").map(|pos| (pos, 2))
}

async fn read_exact_body(
    stream: &mut TcpStream,
    prefix: &[u8],
    len: usize,
) -> Result<Vec<u8>, HttpReadOutcome> {
    if prefix.len() >= len {
        return Ok(prefix[..len].to_vec());
    }
    let mut body = Vec::with_capacity(len);
    body.extend_from_slice(prefix);
    let remaining = len - prefix.len();
    let mut rest = vec![0u8; remaining];
    timeout(BODY_TIMEOUT, stream.read_exact(&mut rest))
        .await
        .map_err(|_| HttpReadOutcome::FastClose)?
        .map_err(|_| HttpReadOutcome::FastClose)?;
    body.extend_from_slice(&rest);
    Ok(body)
}

async fn write_http_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn http_join_get_status_fast_closes_tls_and_rejects_bad_post() {
        let listener = bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (online_tx, online_rx) = watch::channel(2usize);
        let (to_engine_tx, _to_engine_rx) = mpsc::channel(16);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(serve(
            listener,
            Config::default(),
            online_rx,
            to_engine_tx,
            shutdown_rx,
        ));

        // 1. GET /v1/join returns JSON with live player count
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(b"GET /v1/join HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("write");
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.expect("read");
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("\"players\":2"));
        assert!(resp.contains("\"protocol\":2259"));

        // 2. TLS 0x16 probe closes immediately with 0 bytes returned
        let mut tls = TcpStream::connect(addr).await.expect("tls connect");
        tls.write_all(&[0x16, 0x03, 0x01, 0x00, 0x05])
            .await
            .expect("write tls");
        let mut buf = [0u8; 8];
        assert_eq!(tls.read(&mut buf).await.expect("read eof"), 0);

        // 3. Bad POST /v1/join/abc -> 400 Bad Request
        let mut bad = TcpStream::connect(addr).await.expect("bad connect");
        bad.write_all(b"POST /v1/join/abc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("write bad");
        let mut bad_resp = String::new();
        bad.read_to_string(&mut bad_resp).await.expect("read bad");
        assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request"));

        drop(online_tx);
        let _ = shutdown_tx.send(true);
        let _ = task.await;
    }
}
