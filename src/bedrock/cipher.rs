use aes::Aes256;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ctr::Ctr32BE;
use ctr::cipher::{KeyIvInit as _, StreamCipher as _};
use p384::ecdh::diffie_hellman;
use p384::ecdsa::signature::Signer as _;
use p384::ecdsa::{Signature, SigningKey};
use p384::pkcs8::EncodePublicKey as _;
use p384::{PublicKey, SecretKey};
use rand_core::{OsRng, RngCore as _};
use sha2::{Digest as _, Sha256};

use crate::bedrock::BedrockError;

/// Bedrock AES-256-CTR stream cipher with per-packet 8-byte SHA-256 checksum trailer.
pub struct BedrockCipher {
    key: [u8; 32],
    stream: Ctr32BE<Aes256>,
    counter: u64,
}

impl BedrockCipher {
    #[must_use]
    pub fn new(key: [u8; 32]) -> Self {
        let mut iv = [0u8; 16];
        iv[..12].copy_from_slice(&key[..12]);
        iv[15] = 2;
        Self {
            key,
            stream: Ctr32BE::<Aes256>::new(&key.into(), &iv.into()),
            counter: 0,
        }
    }

    fn compute_tag(&self, plaintext: &[u8]) -> [u8; 8] {
        let mut hasher = Sha256::new();
        hasher.update(self.counter.to_le_bytes());
        hasher.update(plaintext);
        hasher.update(self.key);
        let digest = hasher.finalize();
        let mut tag = [0u8; 8];
        tag.copy_from_slice(&digest[..8]);
        tag
    }

    pub fn encrypt_body(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let tag = self.compute_tag(plaintext);
        self.counter = self.counter.wrapping_add(1);

        let mut out = Vec::with_capacity(plaintext.len() + 8);
        out.extend_from_slice(plaintext);
        out.extend_from_slice(&tag);
        self.stream.apply_keystream(&mut out);
        out
    }

    pub fn decrypt_body(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, BedrockError> {
        if ciphertext.len() < 8 {
            return Err(BedrockError::CiphertextTooShort);
        }
        let mut buf = ciphertext.to_vec();
        self.stream.apply_keystream(&mut buf);

        let payload_len = buf.len() - 8;
        let (plaintext, actual_tag) = buf.split_at(payload_len);
        let expected_tag = self.compute_tag(plaintext);
        self.counter = self.counter.wrapping_add(1);

        let mut diff = 0u8;
        for (a, b) in actual_tag.iter().zip(expected_tag.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(BedrockError::TamperedCiphertext);
        }
        buf.truncate(payload_len);
        Ok(buf)
    }
}

pub struct SessionCipher {
    pub encrypt: BedrockCipher,
    pub decrypt: BedrockCipher,
}

impl SessionCipher {
    #[must_use]
    pub fn from_shared_key(key: [u8; 32]) -> Self {
        Self {
            encrypt: BedrockCipher::new(key),
            decrypt: BedrockCipher::new(key),
        }
    }
}

pub struct ServerHandshake {
    secret: SecretKey,
    salt: [u8; 16],
}

impl ServerHandshake {
    #[must_use]
    pub fn generate() -> Self {
        let secret = SecretKey::random(&mut OsRng);
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        Self { secret, salt }
    }

    #[must_use]
    pub fn derive_cipher(&self, client_pub: &PublicKey) -> SessionCipher {
        let shared = diffie_hellman(self.secret.to_nonzero_scalar(), client_pub.as_affine());
        let mut hasher = Sha256::new();
        hasher.update(self.salt);
        hasher.update(shared.raw_secret_bytes());
        let key: [u8; 32] = hasher.finalize().into();
        SessionCipher::from_shared_key(key)
    }

    pub fn sign_handshake_jwt(&self) -> Result<String, BedrockError> {
        let spki = self
            .secret
            .public_key()
            .to_public_key_der()
            .map_err(|e| BedrockError::InvalidLogin(format!("SPKI DER: {e}")))?;
        let header = serde_json::json!({
            "alg": "ES384",
            "x5u": STANDARD.encode(spki.as_bytes()),
        });
        let claims = serde_json::json!({
            "salt": STANDARD.encode(self.salt),
        });
        let hdr_b64 = URL_SAFE_NO_PAD.encode(header.to_string().as_bytes());
        let claims_b64 = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
        let input = format!("{hdr_b64}.{claims_b64}");
        let sig: Signature = SigningKey::from(&self.secret).sign(input.as_bytes());
        Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_256_ctr_roundtrip_and_tamper_detection() {
        let srv = ServerHandshake::generate();
        let cli = ServerHandshake::generate();
        let cli_pub = cli.secret.public_key();
        let srv_pub = srv.secret.public_key();

        let shared_a = srv.derive_cipher(&cli_pub);
        let mut enc = shared_a.encrypt;
        let mut dec = BedrockCipher::new({
            let shared = diffie_hellman(cli.secret.to_nonzero_scalar(), srv_pub.as_affine());
            let mut h = Sha256::new();
            h.update(srv.salt);
            h.update(shared.raw_secret_bytes());
            h.finalize().into()
        });

        let pt = b"\x00\x05\x01hello";
        let mut ct = enc.encrypt_body(pt);
        assert_eq!(dec.decrypt_body(&ct).expect("decrypt"), pt);

        ct[0] ^= 0x01;
        assert!(matches!(
            dec.decrypt_body(&ct),
            Err(BedrockError::TamperedCiphertext)
        ));
    }
}
