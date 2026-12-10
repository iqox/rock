use std::io::Read as _;

use bytes::{BufMut, Bytes, BytesMut};
use flate2::Compression as FlateLevel;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;

use crate::bedrock::cipher::SessionCipher;
use crate::bedrock::{BatchFraming, BedrockError};
use crate::wire::{Reader, write_var_u32};

pub const MAX_PACKETS_PER_BATCH: usize = 812;
pub const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
const BATCH_PREFIX: u8 = 0xFE;

pub fn decode_batch(
    raw: &[u8],
    framing: BatchFraming,
    cipher: Option<&mut SessionCipher>,
    out: &mut Vec<Bytes>,
) -> Result<(), BedrockError> {
    out.clear();
    let mut body = raw;
    if framing.prefix_0xfe {
        let Some((&first, rest)) = raw.split_first() else {
            return Err(BedrockError::MalformedPacket("empty batch"));
        };
        if first != BATCH_PREFIX {
            return Err(BedrockError::MalformedPacket("missing 0xFE batch header"));
        }
        body = rest;
    }

    let decrypted = match cipher {
        Some(c) => Some(c.decrypt.decrypt_body(body)?),
        None => None,
    };
    let compressed = decrypted.as_deref().unwrap_or(body);

    let payload_owned: Vec<u8>;
    let payload: &[u8] = if framing.compressed {
        let Some((&algo, rest)) = compressed.split_first() else {
            return Err(BedrockError::MalformedPacket("missing compression byte"));
        };
        match algo {
            0xFF => rest,
            0x00 => {
                payload_owned = decompress_flate(rest)?;
                &payload_owned
            }
            0x01 => {
                payload_owned = decompress_snappy(rest)?;
                &payload_owned
            }
            _ => return Err(BedrockError::DecompressFailed),
        }
    } else {
        compressed
    };

    let shared = Bytes::copy_from_slice(payload);
    let mut r = Reader::new(&shared);
    while !r.is_empty() {
        if out.len() >= MAX_PACKETS_PER_BATCH {
            return Err(BedrockError::BatchLimitExceeded);
        }
        let pkt_len = r.read_var_u32()? as usize;
        if pkt_len > MAX_DECOMPRESSED_BYTES {
            return Err(BedrockError::BatchLimitExceeded);
        }
        let start = r.position();
        let _ = r.take(pkt_len)?;
        out.push(shared.slice(start..start + pkt_len));
    }
    Ok(())
}

pub fn encode_batch(
    packets: &[Bytes],
    framing: BatchFraming,
    cipher: Option<&mut SessionCipher>,
    dst: &mut BytesMut,
) -> Result<(), BedrockError> {
    if packets.len() > MAX_PACKETS_PER_BATCH {
        return Err(BedrockError::BatchLimitExceeded);
    }
    dst.clear();

    let total: usize = packets.iter().map(|p| 5 + p.len()).sum();
    if total > MAX_DECOMPRESSED_BYTES {
        return Err(BedrockError::BatchLimitExceeded);
    }
    let mut raw = BytesMut::with_capacity(total);
    for pkt in packets {
        write_var_u32(&mut raw, u32::try_from(pkt.len()).unwrap_or(u32::MAX));
        raw.put_slice(pkt);
    }

    let mut framed = BytesMut::with_capacity(raw.len() + 16);
    if framing.compressed {
        if raw.len() < 128 {
            framed.put_u8(0xFF);
            framed.put_slice(&raw);
        } else {
            framed.put_u8(0x00);
            let mut enc = DeflateEncoder::new(Vec::with_capacity(raw.len()), FlateLevel::fast());
            std::io::Write::write_all(&mut enc, &raw)
                .map_err(|_| BedrockError::DecompressFailed)?;
            let compressed = enc.finish().map_err(|_| BedrockError::DecompressFailed)?;
            framed.put_slice(&compressed);
        }
    } else {
        framed.put_slice(&raw);
    }

    if framing.prefix_0xfe {
        dst.put_u8(BATCH_PREFIX);
    }
    match cipher {
        Some(c) => {
            let ct = c.encrypt.encrypt_body(&framed);
            dst.put_slice(&ct);
        }
        None => dst.put_slice(&framed),
    }
    Ok(())
}

fn decompress_flate(src: &[u8]) -> Result<Vec<u8>, BedrockError> {
    let mut out = Vec::new();
    let mut dec = DeflateDecoder::new(src).take((MAX_DECOMPRESSED_BYTES + 1) as u64);
    dec.read_to_end(&mut out)
        .map_err(|_| BedrockError::DecompressFailed)?;
    if out.len() > MAX_DECOMPRESSED_BYTES {
        return Err(BedrockError::BatchLimitExceeded);
    }
    Ok(out)
}

fn decompress_snappy(src: &[u8]) -> Result<Vec<u8>, BedrockError> {
    let len = snap::raw::decompress_len(src).map_err(|_| BedrockError::DecompressFailed)?;
    if len > MAX_DECOMPRESSED_BYTES {
        return Err(BedrockError::BatchLimitExceeded);
    }
    snap::raw::Decoder::new()
        .decompress_vec(src)
        .map_err(|_| BedrockError::DecompressFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raknet_encrypted_and_nethernet_headerless_batches_roundtrip() {
        let pkts = vec![
            Bytes::from_static(b"\x01hello"),
            Bytes::from(vec![0x02u8; 256]),
        ];

        // 1. RakNet 0xFE + Flate + AES-256-CTR
        let framing = BatchFraming {
            prefix_0xfe: true,
            compressed: true,
        };
        let key = [7u8; 32];
        let mut srv_cipher = SessionCipher::from_shared_key(key);
        let mut cli_cipher = SessionCipher::from_shared_key(key);

        let mut wire = BytesMut::new();
        encode_batch(&pkts, framing, Some(&mut srv_cipher), &mut wire).expect("encode");
        assert_eq!(wire[0], 0xFE);

        let mut decoded = Vec::new();
        decode_batch(&wire, framing, Some(&mut cli_cipher), &mut decoded).expect("decode");
        assert_eq!(decoded, pkts);

        // 2. NetherNet headerless + Snappy decode compatibility
        let mut raw_snappy = BytesMut::new();
        for p in &pkts {
            write_var_u32(&mut raw_snappy, p.len() as u32);
            raw_snappy.put_slice(p);
        }
        let mut snappy_wire = BytesMut::from(&[0x01u8][..]);
        snappy_wire.extend_from_slice(
            &snap::raw::Encoder::new()
                .compress_vec(&raw_snappy)
                .expect("snappy"),
        );
        let nn_framing = BatchFraming {
            prefix_0xfe: false,
            compressed: true,
        };
        decode_batch(&snappy_wire, nn_framing, None, &mut decoded).expect("nn decode");
        assert_eq!(decoded, pkts);
    }

    #[test]
    fn enforces_max_packets_per_batch_limit() {
        let mut raw = BytesMut::new();
        for _ in 0..(MAX_PACKETS_PER_BATCH + 1) {
            write_var_u32(&mut raw, 1);
            raw.put_u8(0xAA);
        }
        let framing = BatchFraming {
            prefix_0xfe: false,
            compressed: false,
        };
        let mut out = Vec::new();
        assert!(matches!(
            decode_batch(&raw, framing, None, &mut out),
            Err(BedrockError::BatchLimitExceeded)
        ));
    }
}
