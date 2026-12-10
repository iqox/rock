use std::fmt::Write as _;

use crate::nethernet::NetherNetError;
use crate::nethernet::identity::{DtlsFingerprint, ServerIdentity};

pub struct OfferMetadata {
    pub identity_b64: Option<String>,
    pub fingerprints: Vec<DtlsFingerprint>,
    pub max_message_size: Option<u32>,
    pub sanitized_for_str0m: String,
}

/// Extracts NetherNet identity/fingerprints and normalizes ICE candidates for `str0m`.
pub fn extract_offer_metadata(raw_sdp: &str) -> Result<OfferMetadata, NetherNetError> {
    if raw_sdp.trim().is_empty() {
        return Err(NetherNetError::InvalidSdp("empty SDP offer".into()));
    }

    let mut identity_b64 = None;
    let mut fingerprints = Vec::new();
    let mut max_message_size = None;
    let mut sanitized = String::with_capacity(raw_sdp.len());

    for raw_line in raw_sdp.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("a=identity:") {
            if identity_b64.is_some() {
                return Err(NetherNetError::InvalidSdp("duplicate a=identity".into()));
            }
            identity_b64 = Some(rest.trim().to_owned());
            continue;
        }
        if let Some(rest) = line.strip_prefix("a=fingerprint:") {
            let Some((alg, digest)) = rest.split_once(' ') else {
                return Err(NetherNetError::InvalidSdp(format!("malformed fingerprint: {line}")));
            };
            fingerprints.push(DtlsFingerprint {
                algorithm: alg.trim().to_owned(),
                digest: digest.trim().to_owned(),
            });
        } else if let Some(rest) = line.strip_prefix("a=max-message-size:") {
            let parsed = rest
                .trim()
                .parse::<u32>()
                .map_err(|e| NetherNetError::InvalidSdp(format!("bad max-message-size: {e}")))?;
            max_message_size = Some(parsed);
        } else if let Some(rest) = line.strip_prefix("a=candidate:") {
            sanitized.push_str("a=candidate:");
            normalize_candidate_for_str0m(rest, &mut sanitized);
            sanitized.push_str("\r\n");
            continue;
        }

        sanitized.push_str(line);
        sanitized.push_str("\r\n");
    }

    if fingerprints.is_empty() {
        return Err(NetherNetError::InvalidSdp("offer missing a=fingerprint".into()));
    }

    Ok(OfferMetadata {
        identity_b64,
        fingerprints,
        max_message_size,
        sanitized_for_str0m: sanitized,
    })
}

/// Formats `str0m`'s answer SDP to Bedrock C++ WebRTC expectations and injects `a=identity:`.
pub fn finalize_answer_sdp(
    raw_answer: &str,
    identity: &ServerIdentity,
) -> Result<(String, u32), NetherNetError> {
    let mut local_ufrag = String::new();
    let mut max_message_size = 262_144_u32;
    let mut has_ice_options = false;
    let mut fingerprints = Vec::new();
    let mut default_candidate: Option<(&str, &str)> = None;

    for raw_line in raw_answer.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(ufrag) = line.strip_prefix("a=ice-ufrag:") {
            local_ufrag = ufrag.trim().to_owned();
        } else if line.starts_with("a=ice-options:") {
            has_ice_options = true;
        } else if let Some(rest) = line.strip_prefix("a=max-message-size:") {
            if let Ok(val) = rest.trim().parse::<u32>() {
                max_message_size = val;
            }
        } else if let Some(rest) = line.strip_prefix("a=candidate:")
            && default_candidate.is_none()
        {
            let tokens: Vec<&str> = rest.split_ascii_whitespace().collect();
            if tokens.len() >= 6 {
                default_candidate = Some((tokens[4], tokens[5]));
            }
        } else if let Some(rest) = line.strip_prefix("a=fingerprint:")
            && let Some((alg, digest)) = rest.split_once(' ')
        {
            fingerprints.push(DtlsFingerprint {
                algorithm: alg.trim().to_owned(),
                digest: digest.trim().to_ascii_uppercase(),
            });
        }
    }

    let b64_identity = identity.encode_sdp_identity(&fingerprints)?;
    let mut out = String::with_capacity(raw_answer.len() + b64_identity.len() + 128);
    let mut identity_written = false;
    let mut candidate_idx = 0usize;
    let mut inside_media = false;

    for raw_line in raw_answer.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with("a=identity:") {
            continue;
        }
        if line.starts_with("m=") {
            if !identity_written {
                let _ = write!(out, "a=identity:{b64_identity}\r\n");
                identity_written = true;
            }
            inside_media = true;
            if let Some((_, port)) = default_candidate
                && let Some(after_m) = line.strip_prefix("m=application ")
                && let Some((_, rest)) = after_m.split_once(' ')
            {
                let _ = write!(out, "m=application {port} {rest}\r\n");
                continue;
            }
            let _ = write!(out, "{line}\r\n");
            continue;
        }
        if inside_media
            && line.starts_with("c=IN ")
            && let Some((ip, _)) = default_candidate
        {
            let addr_type = if ip.contains(':') { "IP6" } else { "IP4" };
            let _ = write!(out, "c=IN {addr_type} {ip}\r\n");
            continue;
        }
        if let Some(rest) = line.strip_prefix("a=fingerprint:")
            && let Some((alg, digest)) = rest.split_once(' ')
        {
            let _ = write!(
                out,
                "a=fingerprint:{} {}\r\n",
                alg.trim(),
                digest.trim().to_ascii_uppercase()
            );
            continue;
        }
        if let Some(rest) = line.strip_prefix("a=candidate:") {
            out.push_str("a=candidate:");
            format_nethernet_candidate(rest, &local_ufrag, candidate_idx, &mut out);
            out.push_str("\r\n");
            candidate_idx += 1;
            continue;
        }

        let _ = write!(out, "{line}\r\n");
        if inside_media && !has_ice_options && line.starts_with("a=ice-pwd:") {
            out.push_str("a=ice-options:trickle\r\n");
            has_ice_options = true;
        }
    }

    if !identity_written {
        return Err(NetherNetError::InvalidSdp("answer missing media line".into()));
    }
    if !has_ice_options {
        out.push_str("a=ice-options:trickle\r\n");
    }

    Ok((out, max_message_size))
}

struct ParsedCandidate<'a> {
    base: Vec<&'a str>,
    raddr: Option<&'a str>,
    rport: Option<&'a str>,
    tcptype: Option<&'a str>,
    generation: Option<&'a str>,
    ufrag: Option<&'a str>,
    network_id: Option<&'a str>,
    network_cost: Option<&'a str>,
}

fn parse_candidate_tokens(raw_body: &str) -> Option<ParsedCandidate<'_>> {
    let tokens: Vec<&str> = raw_body.split_ascii_whitespace().collect();
    if tokens.len() < 8 || tokens[6] != "typ" {
        return None;
    }
    let mut parsed = ParsedCandidate {
        base: tokens[..8].to_vec(),
        raddr: None,
        rport: None,
        tcptype: None,
        generation: None,
        ufrag: None,
        network_id: None,
        network_cost: None,
    };
    let mut i = 8;
    while i + 1 < tokens.len() {
        match tokens[i] {
            "raddr" => parsed.raddr = Some(tokens[i + 1]),
            "rport" => parsed.rport = Some(tokens[i + 1]),
            "tcptype" => parsed.tcptype = Some(tokens[i + 1]),
            "generation" => parsed.generation = Some(tokens[i + 1]),
            "ufrag" => parsed.ufrag = Some(tokens[i + 1]),
            "network-id" => parsed.network_id = Some(tokens[i + 1]),
            "network-cost" => parsed.network_cost = Some(tokens[i + 1]),
            _ => {}
        }
        i += 2;
    }
    Some(parsed)
}

fn push_base_tokens(base: &[&str], out: &mut String) {
    for (idx, tok) in base.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(tok);
    }
}

/// Reorders ICE attributes to match `str0m`'s strict parser sequence.
fn normalize_candidate_for_str0m(raw_body: &str, out: &mut String) {
    let Some(c) = parse_candidate_tokens(raw_body) else {
        out.push_str(raw_body.trim());
        return;
    };
    push_base_tokens(&c.base, out);
    if let (Some(ra), Some(rp)) = (c.raddr, c.rport) {
        let _ = write!(out, " raddr {ra} rport {rp}");
    }
    if let Some(t) = c.tcptype {
        let _ = write!(out, " tcptype {t}");
    }
    if let Some(g) = c.generation {
        let _ = write!(out, " generation {g}");
    }
    if let Some(nid) = c.network_id {
        let _ = write!(out, " network-id {nid}");
    }
    if let Some(u) = c.ufrag {
        let _ = write!(out, " ufrag {u}");
    }
    if let Some(nc) = c.network_cost {
        let _ = write!(out, " network-cost {nc}");
    }
}

fn format_nethernet_candidate(raw_body: &str, ufrag: &str, net_id: usize, out: &mut String) {
    let Some(c) = parse_candidate_tokens(raw_body) else {
        out.push_str(raw_body.trim());
        return;
    };
    push_base_tokens(&c.base, out);
    if let (Some(ra), Some(rp)) = (c.raddr, c.rport) {
        let _ = write!(out, " raddr {ra} rport {rp}");
    }
    if let Some(t) = c.tcptype {
        let _ = write!(out, " tcptype {t}");
    }
    let generation = c.generation.unwrap_or("0");
    let _ = write!(out, " generation {generation}");
    let chosen_ufrag = c.ufrag.filter(|s| !s.is_empty()).unwrap_or(ufrag);
    if !chosen_ufrag.is_empty() {
        let _ = write!(out, " ufrag {chosen_ufrag}");
    }
    let ncost = c.network_cost.unwrap_or("0");
    match c.network_id {
        Some(nid) => {
            let _ = write!(out, " network-id {nid} network-cost {ncost}");
        }
        None => {
            let _ = write!(out, " network-id {net_id} network-cost {ncost}");
        }
    }
}

#[cfg(test)]
mod tests {
    use str0m::change::SdpOffer;

    use super::*;
    use crate::nethernet::identity::verify_remote_identity;

    #[test]
    fn normalizes_offer_for_str0m_and_finalizes_bedrock_answer() {
        let client_id = ServerIdentity::generate("self");
        let fps = vec![DtlsFingerprint {
            algorithm: "sha-256".into(),
            digest: "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99".into(),
        }];
        let client_b64 = client_id.encode_sdp_identity(&fps).expect("b64");
        let offer = format!(
            "v=0\r\no=- 12345 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\n\
             a=identity:{client_b64}\r\nm=application 50000 UDP/DTLS/SCTP webrtc-datachannel\r\n\
             c=IN IP4 127.0.0.1\r\n\
             a=candidate:host1 1 udp 2122260223 127.0.0.1 50000 typ host generation 0 ufrag abcd network-id 0 network-cost 0\r\n\
             a=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\na=ice-options:trickle\r\n\
             a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n\
             a=setup:actpass\r\na=mid:0\r\na=sctp-port:5000\r\na=max-message-size:262144\r\n"
        );

        let meta = extract_offer_metadata(&offer).expect("meta");
        assert!(meta
            .sanitized_for_str0m
            .contains("generation 0 network-id 0 ufrag abcd network-cost 0"));
        assert!(SdpOffer::from_sdp_string(&meta.sanitized_for_str0m).is_ok());

        let server_id = ServerIdentity::generate("self");
        let raw_answer = "v=0\r\no=str0m 1 2 IN IP4 127.0.0.1\r\ns=str0m\r\nt=0 0\r\n\
             a=group:BUNDLE 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n\
             c=IN IP4 0.0.0.0\r\na=ice-ufrag:srv1\r\na=ice-pwd:serverpassword123456789012\r\n\
             a=fingerprint:sha-256 11:22:33:44:aa:bb\r\na=setup:active\r\na=mid:0\r\n\
             a=sctp-port:5000\r\na=max-message-size:262144\r\n\
             a=candidate:1 1 udp 2122260223 127.0.0.1 45000 typ host\r\n";

        let (final_answer, max_msg) = finalize_answer_sdp(raw_answer, &server_id).expect("answer");
        assert_eq!(max_msg, 262_144);
        assert!(final_answer.contains("m=application 45000 UDP/DTLS/SCTP webrtc-datachannel\r\n"));
        assert!(final_answer.contains("c=IN IP4 127.0.0.1\r\n"));
        assert!(final_answer.contains("a=fingerprint:sha-256 11:22:33:44:AA:BB\r\n"));
        assert!(final_answer.contains("generation 0 ufrag srv1 network-id 0 network-cost 0"));

        let out_meta = extract_offer_metadata(&final_answer).expect("out meta");
        assert_eq!(
            verify_remote_identity(out_meta.identity_b64.as_deref().expect("id"), &out_meta.fingerprints)
                .expect("verify"),
            server_id.public_key()
        );
    }
}
