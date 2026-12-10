use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use p384::ecdsa::signature::{Signer as _, Verifier as _};
use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use p384::elliptic_curve::sec1::ToEncodedPoint as _;
use p384::pkcs8::{DecodePublicKey as _, EncodePublicKey as _};
use p384::{PublicKey, SecretKey};
use rand_core::OsRng;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::nethernet::NetherNetError;

const MAX_IDENTITY_B64_LEN: usize = 32 * 1024;
const JWT_CLOCK_LEEWAY_SECS: i64 = 60;

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct DtlsFingerprint {
    pub algorithm: String,
    pub digest: String,
}

#[derive(Clone)]
pub struct ServerIdentity {
    secret: SecretKey,
    domain: String,
}

impl std::fmt::Debug for ServerIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerIdentity")
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

impl ServerIdentity {
    #[must_use]
    pub fn generate(domain: impl Into<String>) -> Self {
        Self {
            secret: SecretKey::random(&mut OsRng),
            domain: domain.into(),
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.secret.public_key()
    }

    pub fn encode_sdp_identity(
        &self,
        fingerprints: &[DtlsFingerprint],
    ) -> Result<String, NetherNetError> {
        if fingerprints.is_empty() {
            return Err(NetherNetError::Identity(
                "cannot sign empty DTLS fingerprint list".into(),
            ));
        }

        let spki = self
            .secret
            .public_key()
            .to_public_key_der()
            .map_err(|e| NetherNetError::Identity(format!("encode SPKI DER: {e}")))?;
        let x5u = STANDARD.encode(spki.as_bytes());

        let now = unix_timestamp_secs() as i64;
        let header = serde_json::json!({ "alg": "ES384", "x5u": x5u });
        let claims = serde_json::json!({
            "exp": now + 60,
            "iat": now,
            "cpk": public_key_to_jwk(&self.secret.public_key())?,
        });

        let signing_key = SigningKey::from(&self.secret);
        let token = sign_es384_jws(&signing_key, &header, claims.to_string().as_bytes(), false)?;
        let fp_header = serde_json::json!({ "alg": "ES384" });
        let fp_payload = generate_fingerprints_json(fingerprints)?;
        let fp_sig = sign_es384_jws(&signing_key, &fp_header, fp_payload.as_bytes(), true)?;

        let remote = RemoteIdentity {
            assertion: IdentityAssertion {
                fingerprints: fp_sig,
                token,
            },
            idp: IdentityProvider {
                domain: self.domain.clone(),
                protocol: "default".into(),
            },
        };
        let json = serde_json::to_vec(&remote)
            .map_err(|e| NetherNetError::Identity(format!("serialize identity: {e}")))?;
        Ok(STANDARD.encode(json))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RemoteIdentity {
    #[serde(
        serialize_with = "serialize_assertion_as_string",
        deserialize_with = "deserialize_assertion_from_string"
    )]
    assertion: IdentityAssertion,
    idp: IdentityProvider,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct IdentityAssertion {
    fingerprints: String,
    token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct IdentityProvider {
    domain: String,
    protocol: String,
}

fn serialize_assertion_as_string<S: Serializer>(
    assertion: &IdentityAssertion,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    let nested = serde_json::to_string(assertion).map_err(serde::ser::Error::custom)?;
    serializer.serialize_str(&nested)
}

fn deserialize_assertion_from_string<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<IdentityAssertion, D::Error> {
    let raw = String::deserialize(deserializer)?;
    serde_json::from_str(&raw).map_err(serde::de::Error::custom)
}

pub fn generate_fingerprints_json(
    fingerprints: &[DtlsFingerprint],
) -> Result<String, NetherNetError> {
    let mut out = String::from(r#"{"fingerprint":["#);
    for (idx, fp) in fingerprints.iter().enumerate() {
        if idx != 0 {
            out.push(',');
        }
        out.push_str(r#"{"algorithm":"#);
        let alg = serde_json::to_string(&fp.algorithm)
            .map_err(|e| NetherNetError::Identity(e.to_string()))?;
        out.push_str(&alg);
        out.push_str(r#","digest":"#);
        let dig = serde_json::to_string(&fp.digest)
            .map_err(|e| NetherNetError::Identity(e.to_string()))?;
        out.push_str(&dig);
        out.push('}');
    }
    out.push_str("]}");
    Ok(out)
}

pub fn verify_remote_identity(
    b64_identity: &str,
    offer_fps: &[DtlsFingerprint],
) -> Result<PublicKey, NetherNetError> {
    if b64_identity.len() > MAX_IDENTITY_B64_LEN {
        return Err(NetherNetError::Identity(format!(
            "identity exceeds {MAX_IDENTITY_B64_LEN} bytes"
        )));
    }
    if offer_fps.is_empty() {
        return Err(NetherNetError::Identity("offer missing DTLS fingerprints".into()));
    }

    let raw_json = STANDARD
        .decode(b64_identity.as_bytes())
        .map_err(|e| NetherNetError::Identity(format!("invalid base64: {e}")))?;
    let remote: RemoteIdentity = serde_json::from_slice(&raw_json)
        .map_err(|e| NetherNetError::Identity(format!("invalid JSON: {e}")))?;
    if remote.idp.protocol != "default" {
        return Err(NetherNetError::Identity(format!(
            "unexpected protocol: {}",
            remote.idp.protocol
        )));
    }

    let (tok_hdr, tok_claims, tok_sig) = split_jws(&remote.assertion.token)?;
    if tok_claims.is_empty() || tok_sig.is_empty() {
        return Err(NetherNetError::Identity("empty token claims or signature".into()));
    }
    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(tok_hdr.as_bytes())
        .map_err(|e| NetherNetError::Identity(format!("bad header base64: {e}")))?;
    let hdr_val: serde_json::Value = serde_json::from_slice(&hdr_bytes)
        .map_err(|e| NetherNetError::Identity(format!("bad header JSON: {e}")))?;
    let alg = hdr_val
        .get("alg")
        .and_then(|v| v.as_str())
        .ok_or_else(|| NetherNetError::Identity("token missing alg".into()))?;
    if alg != "ES384" && alg != "RS256" {
        return Err(NetherNetError::Identity(format!("unsupported alg: {alg}")));
    }

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(tok_claims.as_bytes())
        .map_err(|e| NetherNetError::Identity(format!("bad claims base64: {e}")))?;
    let claims_val: serde_json::Value = serde_json::from_slice(&claims_bytes)
        .map_err(|e| NetherNetError::Identity(format!("bad claims JSON: {e}")))?;

    let now = unix_timestamp_secs() as i64;
    if let Some(exp) = claims_val.get("exp").and_then(|v| v.as_i64())
        && now - JWT_CLOCK_LEEWAY_SECS > exp
    {
        return Err(NetherNetError::Identity("identity token expired".into()));
    }
    if let Some(nbf) = claims_val.get("nbf").and_then(|v| v.as_i64())
        && now + JWT_CLOCK_LEEWAY_SECS < nbf
    {
        return Err(NetherNetError::Identity("identity token not valid yet".into()));
    }

    let cpk_val = claims_val
        .get("cpk")
        .ok_or_else(|| NetherNetError::Identity("token missing cpk claim".into()))?;
    let public_key = parse_cpk_value(cpk_val)?;

    let (fp_hdr, fp_payload, fp_sig_b64) = split_jws(&remote.assertion.fingerprints)?;
    if !fp_payload.is_empty() {
        return Err(NetherNetError::Identity(
            "detached fingerprint JWS must have empty payload".into(),
        ));
    }
    let fp_hdr_bytes = URL_SAFE_NO_PAD
        .decode(fp_hdr.as_bytes())
        .map_err(|e| NetherNetError::Identity(format!("bad fp header base64: {e}")))?;
    let fp_hdr_val: serde_json::Value = serde_json::from_slice(&fp_hdr_bytes)
        .map_err(|e| NetherNetError::Identity(format!("bad fp header JSON: {e}")))?;
    if fp_hdr_val.get("alg").and_then(|v| v.as_str()) != Some("ES384") {
        return Err(NetherNetError::Identity("fingerprint alg must be ES384".into()));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(fp_sig_b64.as_bytes())
        .map_err(|e| NetherNetError::Identity(format!("bad fp sig base64: {e}")))?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| NetherNetError::Identity(format!("invalid ES384 signature: {e}")))?;

    let canonical_fps = generate_fingerprints_json(offer_fps)?;
    let signing_input = format!("{fp_hdr}.{}", URL_SAFE_NO_PAD.encode(canonical_fps.as_bytes()));
    VerifyingKey::from(&public_key)
        .verify(signing_input.as_bytes(), &sig)
        .map_err(|_| NetherNetError::Identity("fingerprint signature verification failed".into()))?;

    Ok(public_key)
}

fn sign_es384_jws(
    signing_key: &SigningKey,
    header: &serde_json::Value,
    payload: &[u8],
    detached: bool,
) -> Result<String, NetherNetError> {
    let hdr_bytes =
        serde_json::to_vec(header).map_err(|e| NetherNetError::Identity(e.to_string()))?;
    let hdr_b64 = URL_SAFE_NO_PAD.encode(hdr_bytes);
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload);
    let signing_input = format!("{hdr_b64}.{payload_b64}");
    let sig: Signature = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    if detached {
        Ok(format!("{hdr_b64}..{sig_b64}"))
    } else {
        Ok(format!("{signing_input}.{sig_b64}"))
    }
}

fn split_jws(token: &str) -> Result<(&str, &str, &str), NetherNetError> {
    let mut parts = token.split('.');
    let p0 = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| NetherNetError::Identity("malformed JWS header".into()))?;
    let p1 = parts
        .next()
        .ok_or_else(|| NetherNetError::Identity("malformed JWS payload".into()))?;
    let p2 = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| NetherNetError::Identity("malformed JWS signature".into()))?;
    if parts.next().is_some() {
        return Err(NetherNetError::Identity("JWS exceeds 3 segments".into()));
    }
    Ok((p0, p1, p2))
}

fn public_key_to_jwk(pk: &PublicKey) -> Result<serde_json::Value, NetherNetError> {
    let point = pk.to_encoded_point(false);
    let bytes = point.as_bytes();
    if bytes.len() != 97 || bytes[0] != 0x04 {
        return Err(NetherNetError::Identity("invalid P-384 SEC1 point".into()));
    }
    Ok(serde_json::json!({
        "kty": "EC",
        "crv": "P-384",
        "x": URL_SAFE_NO_PAD.encode(&bytes[1..49]),
        "y": URL_SAFE_NO_PAD.encode(&bytes[49..97]),
    }))
}

fn parse_cpk_value(val: &serde_json::Value) -> Result<PublicKey, NetherNetError> {
    match val {
        serde_json::Value::String(b64) => {
            let der = STANDARD
                .decode(b64.as_bytes())
                .map_err(|e| NetherNetError::Identity(format!("bad cpk base64: {e}")))?;
            PublicKey::from_public_key_der(&der)
                .map_err(|e| NetherNetError::Identity(format!("invalid cpk SPKI key: {e}")))
        }
        serde_json::Value::Object(obj) => {
            if obj.get("kty").and_then(|v| v.as_str()) != Some("EC")
                || obj.get("crv").and_then(|v| v.as_str()) != Some("P-384")
            {
                return Err(NetherNetError::Identity("cpk JWK must be EC P-384".into()));
            }
            let x_b64 = obj
                .get("x")
                .and_then(|v| v.as_str())
                .ok_or_else(|| NetherNetError::Identity("cpk JWK missing x".into()))?;
            let y_b64 = obj
                .get("y")
                .and_then(|v| v.as_str())
                .ok_or_else(|| NetherNetError::Identity("cpk JWK missing y".into()))?;
            let x = URL_SAFE_NO_PAD
                .decode(x_b64.as_bytes())
                .map_err(|e| NetherNetError::Identity(format!("bad JWK x: {e}")))?;
            let y = URL_SAFE_NO_PAD
                .decode(y_b64.as_bytes())
                .map_err(|e| NetherNetError::Identity(format!("bad JWK y: {e}")))?;
            if x.len() != 48 || y.len() != 48 {
                return Err(NetherNetError::Identity("P-384 coordinates must be 48 bytes".into()));
            }
            let mut sec1 = [0u8; 97];
            sec1[0] = 0x04;
            sec1[1..49].copy_from_slice(&x);
            sec1[49..97].copy_from_slice(&y);
            PublicKey::from_sec1_bytes(&sec1)
                .map_err(|e| NetherNetError::Identity(format!("invalid P-384 JWK point: {e}")))
        }
        _ => Err(NetherNetError::Identity("cpk must be JWK or base64 SPKI".into())),
    }
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_identity_sign_verify_and_reject_tamper() {
        let id = ServerIdentity::generate("self");
        let fps = vec![DtlsFingerprint {
            algorithm: "sha-256".into(),
            digest: "AA:BB:CC:DD".into(),
        }];
        let encoded = id.encode_sdp_identity(&fps).expect("sign");
        assert_eq!(verify_remote_identity(&encoded, &fps).expect("verify"), id.public_key());

        let tampered = vec![DtlsFingerprint {
            algorithm: "sha-256".into(),
            digest: "AA:BB:CC:DE".into(),
        }];
        assert!(verify_remote_identity(&encoded, &tampered).is_err());
    }

    #[test]
    fn verifies_spki_string_cpk_client_identity() {
        let secret = SecretKey::random(&mut OsRng);
        let spki = secret.public_key().to_public_key_der().expect("spki");
        let now = unix_timestamp_secs() as i64;
        let claims = serde_json::json!({
            "exp": now + 60,
            "nbf": now - 10,
            "cpk": STANDARD.encode(spki.as_bytes()),
        });
        let hdr = serde_json::json!({ "alg": "RS256" });
        let signing_key = SigningKey::from(&secret);
        let token =
            sign_es384_jws(&signing_key, &hdr, claims.to_string().as_bytes(), false).expect("jwt");
        let fps = vec![DtlsFingerprint {
            algorithm: "sha-256".into(),
            digest: "11:22:33".into(),
        }];
        let fp_hdr = serde_json::json!({ "alg": "ES384" });
        let fp_json = generate_fingerprints_json(&fps).expect("json");
        let fp_sig = sign_es384_jws(&signing_key, &fp_hdr, fp_json.as_bytes(), true).expect("jws");

        let remote = RemoteIdentity {
            assertion: IdentityAssertion {
                fingerprints: fp_sig,
                token,
            },
            idp: IdentityProvider {
                domain: "https://authorization.franchise.minecraft-services.net".into(),
                protocol: "default".into(),
            },
        };
        let b64 = STANDARD.encode(serde_json::to_vec(&remote).expect("json"));
        assert_eq!(verify_remote_identity(&b64, &fps).expect("verify"), secret.public_key());
    }
}
