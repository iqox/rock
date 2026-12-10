use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use p384::PublicKey;
use p384::pkcs8::DecodePublicKey as _;
use serde::Deserialize;

use crate::bedrock::BedrockError;
use crate::wire::Reader;

const MAX_LOGIN_SECTION_LEN: usize = 2 * 1024 * 1024;
const MAX_CHAIN_LEN: usize = 8;

#[derive(Clone, Debug)]
pub struct PlayerIdentity {
    pub display_name: String,
    pub xuid: String,
    pub uuid: [u8; 16],
    pub playfab_id: String,
    pub client_key: Option<PublicKey>,
}

#[derive(Debug, Deserialize)]
struct OuterEnvelope {
    #[serde(rename = "Certificate", default)]
    certificate: String,
    #[serde(rename = "Token", default)]
    token: String,
    #[serde(default)]
    chain: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CertificateWrapper {
    #[serde(default)]
    chain: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct LegacyClaims {
    #[serde(rename = "identityPublicKey", default)]
    identity_public_key: String,
    #[serde(rename = "extraData")]
    extra_data: Option<LegacyExtraData>,
}

#[derive(Debug, Deserialize)]
struct LegacyExtraData {
    #[serde(rename = "displayName", default)]
    display_name: String,
    #[serde(default)]
    identity: String,
    #[serde(rename = "XUID", default)]
    xuid: String,
}

#[derive(Debug, Deserialize)]
struct ModernTokenClaims {
    #[serde(default)]
    cpk: String,
    #[serde(default)]
    xid: String,
    #[serde(default)]
    xname: String,
    #[serde(default)]
    leguuid: String,
    #[serde(default)]
    mid: String,
}

pub fn decode_login_request(raw: &[u8]) -> Result<PlayerIdentity, BedrockError> {
    let mut r = Reader::new(raw);
    let chain_len = r.read_i32_le()?;
    if chain_len <= 0 || (chain_len as usize) > MAX_LOGIN_SECTION_LEN {
        return Err(BedrockError::InvalidLogin("invalid chain section length".into()));
    }
    let chain_bytes = r.take(chain_len as usize)?;
    let outer: OuterEnvelope = serde_json::from_slice(chain_bytes)
        .map_err(|e| BedrockError::InvalidLogin(format!("outer envelope: {e}")))?;

    if !outer.token.is_empty() {
        return parse_modern_token(&outer.token);
    }

    let chain = if !outer.chain.is_empty() {
        outer.chain
    } else if !outer.certificate.is_empty() {
        let cert: CertificateWrapper = serde_json::from_str(&outer.certificate)
            .map_err(|e| BedrockError::InvalidLogin(format!("certificate JSON: {e}")))?;
        cert.chain
    } else {
        return Err(BedrockError::InvalidLogin("missing login token or chain".into()));
    };

    parse_legacy_chain(&chain)
}

fn parse_modern_token(token: &str) -> Result<PlayerIdentity, BedrockError> {
    let payload_b64 = jwt_payload_segment(token)?;
    let claims: ModernTokenClaims = decode_jwt_json(payload_b64)?;
    let client_key = (!claims.cpk.is_empty())
        .then(|| parse_spki_b64(&claims.cpk))
        .transpose()?;

    let display_name = if claims.xname.is_empty() {
        "Player".to_owned()
    } else {
        claims.xname
    };
    let uuid = if !claims.leguuid.is_empty() {
        parse_uuid_str(&claims.leguuid)?
    } else {
        derive_uuid_from_xuid(&claims.xid)
    };

    Ok(PlayerIdentity {
        display_name,
        xuid: claims.xid,
        uuid,
        playfab_id: claims.mid,
        client_key,
    })
}

fn parse_legacy_chain(chain: &[String]) -> Result<PlayerIdentity, BedrockError> {
    if chain.is_empty() || chain.len() > MAX_CHAIN_LEN {
        return Err(BedrockError::InvalidLogin("invalid legacy chain length".into()));
    }

    let mut display_name = String::new();
    let mut xuid = String::new();
    let mut uuid = None;
    let mut client_key = None;

    for link in chain {
        let payload_b64 = jwt_payload_segment(link)?;
        let claims: LegacyClaims = decode_jwt_json(payload_b64)?;
        if !claims.identity_public_key.is_empty() {
            client_key = parse_spki_b64(&claims.identity_public_key).ok();
        }
        if let Some(extra) = claims.extra_data {
            if !extra.display_name.is_empty() {
                display_name = extra.display_name;
            }
            if !extra.xuid.is_empty() {
                xuid = extra.xuid;
            }
            if !extra.identity.is_empty() {
                uuid = parse_uuid_str(&extra.identity).ok();
            }
        }
    }

    if display_name.is_empty() || display_name.len() > 16 {
        return Err(BedrockError::InvalidLogin("invalid displayName".into()));
    }
    let resolved_uuid = uuid.unwrap_or_else(|| derive_uuid_from_xuid(&xuid));

    Ok(PlayerIdentity {
        display_name,
        xuid,
        uuid: resolved_uuid,
        playfab_id: String::new(),
        client_key,
    })
}

fn jwt_payload_segment(jwt: &str) -> Result<&str, BedrockError> {
    let mut parts = jwt.split('.');
    let _hdr = parts
        .next()
        .ok_or_else(|| BedrockError::InvalidLogin("missing JWT header".into()))?;
    let payload = parts
        .next()
        .ok_or_else(|| BedrockError::InvalidLogin("missing JWT payload".into()))?;
    let _sig = parts
        .next()
        .ok_or_else(|| BedrockError::InvalidLogin("missing JWT sig".into()))?;
    if parts.next().is_some() {
        return Err(BedrockError::InvalidLogin("extra JWT segments".into()));
    }
    Ok(payload)
}

fn decode_jwt_json<T: for<'de> Deserialize<'de>>(b64: &str) -> Result<T, BedrockError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(b64.trim_end_matches('='))
        .map_err(|e| BedrockError::InvalidLogin(format!("JWT base64: {e}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| BedrockError::InvalidLogin(format!("JWT JSON: {e}")))
}

fn parse_spki_b64(b64: &str) -> Result<PublicKey, BedrockError> {
    let der = STANDARD
        .decode(b64.trim())
        .map_err(|e| BedrockError::InvalidLogin(format!("SPKI base64: {e}")))?;
    PublicKey::from_public_key_der(&der)
        .map_err(|e| BedrockError::InvalidLogin(format!("SPKI P-384 key: {e}")))
}

fn parse_uuid_str(s: &str) -> Result<[u8; 16], BedrockError> {
    let mut hex_bytes = [0u8; 32];
    let mut count = 0usize;
    for b in s.bytes() {
        if b == b'-' {
            continue;
        }
        if count >= 32 || !b.is_ascii_hexdigit() {
            return Err(BedrockError::InvalidLogin("invalid UUID format".into()));
        }
        hex_bytes[count] = b;
        count += 1;
    }
    if count != 32 {
        return Err(BedrockError::InvalidLogin("truncated UUID".into()));
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = std::str::from_utf8(&hex_bytes[i * 2..i * 2 + 2])
            .map_err(|_| BedrockError::InvalidLogin("bad hex".into()))?;
        *slot = u8::from_str_radix(pair, 16)
            .map_err(|_| BedrockError::InvalidLogin("bad hex digit".into()))?;
    }
    Ok(out)
}

/// Derives Bedrock's deterministic OIDC UUIDv3 using RFC 1321 MD5 (`pocket-auth-1-xuid:<xuid>`).
#[must_use]
pub fn derive_uuid_from_xuid(xuid: &str) -> [u8; 16] {
    if xuid.is_empty() {
        return [0, 0, 0, 0, 0, 0, 0x30, 0, 0x80, 0, 0, 0, 0, 0, 0, 1];
    }
    let mut preimage = Vec::with_capacity("pocket-auth-1-xuid:".len() + xuid.len());
    preimage.extend_from_slice(b"pocket-auth-1-xuid:");
    preimage.extend_from_slice(xuid.as_bytes());
    let mut digest = md5_digest(&preimage);
    digest[6] = (digest[6] & 0x0F) | 0x30;
    digest[8] = (digest[8] & 0x3F) | 0x80;
    digest
}

#[allow(clippy::unreadable_literal, clippy::many_single_char_names)]
fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(input.len() + 72);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476);
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in chunk.as_chunks::<4>().0.iter().enumerate() {
            m[i] = u32::from_le_bytes(*w);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use bytes::{BufMut, BytesMut};
    use p384::SecretKey;
    use p384::pkcs8::EncodePublicKey as _;
    use rand_core::OsRng;

    use super::*;

    #[test]
    fn modern_oidc_login_derives_md5_uuidv3_and_playfab_id() {
        let sk = SecretKey::random(&mut OsRng);
        let cpk = STANDARD.encode(sk.public_key().to_public_key_der().expect("spki").as_bytes());
        let claims = serde_json::json!({
            "cpk": cpk,
            "xid": "2535412345678901",
            "xname": "RockPlayer",
            "mid": "PLAYFAB123",
        });
        let jwt = format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES384"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes())
        );
        let env = serde_json::json!({ "AuthenticationType": 0, "Token": jwt }).to_string();

        let mut raw = BytesMut::new();
        raw.put_i32_le(env.len() as i32);
        raw.put_slice(env.as_bytes());

        let parsed = decode_login_request(&raw).expect("login");
        assert_eq!(parsed.display_name, "RockPlayer");
        assert_eq!(parsed.xuid, "2535412345678901");
        assert_eq!(parsed.playfab_id, "PLAYFAB123");
        assert_eq!(parsed.uuid, derive_uuid_from_xuid("2535412345678901"));
        assert_eq!(parsed.uuid[6] & 0xF0, 0x30);
        assert_eq!(parsed.uuid[8] & 0xC0, 0x80);
        assert_eq!(parsed.client_key, Some(sk.public_key()));
    }
}
