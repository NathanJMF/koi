//! Domain-separated mutual HMAC-SHA256 authentication and AES-256-GCM IME secret encryption
//! matching `dev.koi.portal` (`PortalCrypto.kt`) byte-for-byte.

use std::fmt;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use hmac::{Hmac, Mac};
use koi_core::{is_valid_portal_token, KoiError, KoiResult};
use rand::rngs::OsRng;
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Prefix of every generated 256-bit Portal session token.
pub const PORTAL_TOKEN_PREFIX: &str = "koi_ptk_";
/// Domain separation prefix for mutual request/response HMAC-SHA256 key derivation.
pub const HMAC_KEY_DOMAIN: &[u8] = b"koi-portal-hmac-v1:";
/// Domain separation prefix for IME secret AES-256-GCM key derivation.
pub const AES_KEY_DOMAIN: &[u8] = b"koi-ime-aes256gcm-v1:";
/// AES-256-GCM nonce/IV length in bytes (96-bit).
pub const GCM_IV_BYTES: usize = 12;
/// AES-256-GCM authentication tag length in bytes (128-bit).
pub const GCM_TAG_BYTES: usize = 16;
/// Maximum allowed secret plaintext size in bytes (matches Keeper & Portal APK caps).
pub const MAX_SECRET_PLAINTEXT_BYTES: usize = 4096;

/// Generates a cryptographically random 256-bit Portal session token (`koi_ptk_<64-hex>`).
pub fn generate_portal_token() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(raw.as_mut());
    Zeroizing::new(format!("{PORTAL_TOKEN_PREFIX}{}", hex::encode(*raw)))
}

/// Generates a cryptographically random 32-character lowercase hexadecimal request nonce.
pub fn generate_nonce() -> String {
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    hex::encode(raw)
}

/// Computes lowercase hex-encoded SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// Encrypted AES-256-GCM payload for `POST /v1/ime/commit-text`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedSecretPayload {
    pub iv_b64: String,
    pub ciphertext_b64: String,
}

/// Domain-separated Portal session subkeys stored exclusively in zeroizing RAM.
///
/// The custom `Debug` implementation NEVER prints key bytes.
#[derive(Clone)]
pub struct PortalKeys {
    hmac_key: Zeroizing<[u8; 32]>,
    aes_key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for PortalKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortalKeys")
            .field("hmac_key", &"[REDACTED]")
            .field("aes_key", &"[REDACTED]")
            .finish()
    }
}

impl PortalKeys {
    /// Derives domain-separated HMAC and AES-256-GCM keys from a validated `koi_ptk_<64-hex>` token.
    ///
    /// - `hmac_key = SHA256(b"koi-portal-hmac-v1:" || token.as_bytes())`
    /// - `aes_key  = SHA256(b"koi-ime-aes256gcm-v1:" || token.as_bytes())`
    pub fn derive(token: &str) -> KoiResult<Self> {
        if !is_valid_portal_token(token) {
            return Err(KoiError::InvalidInput(
                "portal token must match ^koi_ptk_[0-9a-f]{64}$".to_string(),
            ));
        }

        let mut hmac_hasher = Sha256::new();
        hmac_hasher.update(HMAC_KEY_DOMAIN);
        hmac_hasher.update(token.as_bytes());
        let hmac_digest = hmac_hasher.finalize();
        let mut hmac_key = Zeroizing::new([0u8; 32]);
        hmac_key.copy_from_slice(&hmac_digest);

        let mut aes_hasher = Sha256::new();
        aes_hasher.update(AES_KEY_DOMAIN);
        aes_hasher.update(token.as_bytes());
        let aes_digest = aes_hasher.finalize();
        let mut aes_key = Zeroizing::new([0u8; 32]);
        aes_key.copy_from_slice(&aes_digest);

        Ok(Self { hmac_key, aes_key })
    }

    /// Computes canonical request HMAC-SHA256 hex:
    /// `HMAC-SHA256(hmac_key, "{METHOD}\n{REQUEST_TARGET}\n{NONCE}\n{TS}\n{SHA256_HEX(BODY)}")`.
    pub fn sign_request(
        &self,
        method: &str,
        request_target: &str,
        nonce: &str,
        ts: &str,
        body: &[u8],
    ) -> String {
        let canonical = format!(
            "{method}\n{request_target}\n{nonce}\n{ts}\n{}",
            sha256_hex(body)
        );
        hex::encode(self.compute_hmac_bytes(canonical.as_bytes()))
    }

    /// Verifies a request HMAC-SHA256 hex digest in constant time.
    pub fn verify_request_hmac(
        &self,
        method: &str,
        request_target: &str,
        nonce: &str,
        ts: &str,
        body: &[u8],
        provided_hex: &str,
    ) -> KoiResult<()> {
        let provided = decode_lower_hex_32(provided_hex)
            .ok_or_else(|| KoiError::PortalError("invalid request HMAC format".to_string()))?;
        let canonical = format!(
            "{method}\n{request_target}\n{nonce}\n{ts}\n{}",
            sha256_hex(body)
        );
        let expected = self.compute_hmac_bytes(canonical.as_bytes());
        if expected.ct_eq(&provided).into() {
            Ok(())
        } else {
            Err(KoiError::PortalError(
                "request HMAC verification failed".to_string(),
            ))
        }
    }

    /// Computes canonical server response HMAC-SHA256 hex:
    /// `HMAC-SHA256(hmac_key, "portal-resp\n{NONCE}\n{STATUS}\n{SHA256_HEX(RESP_BODY)}")`.
    pub fn sign_response(&self, nonce: &str, status: u16, resp_body: &[u8]) -> String {
        let canonical = format!("portal-resp\n{nonce}\n{status}\n{}", sha256_hex(resp_body));
        hex::encode(self.compute_hmac_bytes(canonical.as_bytes()))
    }

    /// Verifies `X-Koi-Server-Hmac` in constant time (`subtle::ConstantTimeEq`).
    /// Fails closed with [`KoiError::PortalError`] on any missing/malformed/mismatched signature.
    pub fn verify_response_hmac(
        &self,
        nonce: &str,
        status: u16,
        resp_body: &[u8],
        provided_hex: &str,
    ) -> KoiResult<()> {
        let provided = decode_lower_hex_32(provided_hex).ok_or_else(|| {
            KoiError::PortalError("malformed X-Koi-Server-Hmac header".to_string())
        })?;
        let canonical = format!("portal-resp\n{nonce}\n{status}\n{}", sha256_hex(resp_body));
        let expected = self.compute_hmac_bytes(canonical.as_bytes());
        if expected.ct_eq(&provided).into() {
            Ok(())
        } else {
            Err(KoiError::PortalError(
                "X-Koi-Server-Hmac verification failed (unauthenticated or squatting peer)"
                    .to_string(),
            ))
        }
    }

    /// Encrypts `secret` in-place inside a `Zeroizing<Vec<u8>>` using AES-256-GCM (`ring::aead`),
    /// with a fresh random 12-byte IV and AAD = `"{expected_package}\0{nonce}"`.
    pub fn encrypt_secret(
        &self,
        expected_package: &str,
        nonce: &str,
        secret: &[u8],
    ) -> KoiResult<EncryptedSecretPayload> {
        let mut iv = Zeroizing::new([0u8; GCM_IV_BYTES]);
        OsRng.fill_bytes(iv.as_mut());
        self.encrypt_secret_with_iv(expected_package, nonce, secret, *iv)
    }

    /// Encrypts `secret` using an explicit 12-byte IV (primarily for deterministic vector tests).
    pub(crate) fn encrypt_secret_with_iv(
        &self,
        expected_package: &str,
        nonce: &str,
        secret: &[u8],
        iv: [u8; GCM_IV_BYTES],
    ) -> KoiResult<EncryptedSecretPayload> {
        if expected_package.is_empty() || nonce.is_empty() {
            return Err(KoiError::InvalidInput(
                "expected_package and nonce must not be empty".to_string(),
            ));
        }
        if secret.len() > MAX_SECRET_PLAINTEXT_BYTES {
            return Err(KoiError::InvalidInput(format!(
                "secret exceeds maximum length of {MAX_SECRET_PLAINTEXT_BYTES} bytes"
            )));
        }

        let unbound = UnboundKey::new(&AES_256_GCM, self.aes_key.as_slice())
            .map_err(|_| KoiError::InternalError("failed to construct AES-256-GCM key".into()))?;
        let key = LessSafeKey::new(unbound);

        let aad_str = format!("{expected_package}\0{nonce}");
        let mut in_out = Zeroizing::new(Vec::with_capacity(secret.len() + GCM_TAG_BYTES));
        in_out.extend_from_slice(secret);

        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(iv),
            Aad::from(aad_str.as_bytes()),
            &mut *in_out,
        )
        .map_err(|_| KoiError::InternalError("AES-256-GCM encryption failed".into()))?;

        Ok(EncryptedSecretPayload {
            iv_b64: BASE64_STANDARD.encode(iv),
            ciphertext_b64: BASE64_STANDARD.encode(in_out.as_slice()),
        })
    }

    /// Decrypts an AES-256-GCM payload into a `Zeroizing<Vec<u8>>` using AAD `"{expected_package}\0{nonce}"`.
    pub fn decrypt_secret(
        &self,
        expected_package: &str,
        nonce: &str,
        iv_b64: &str,
        ciphertext_b64: &str,
    ) -> KoiResult<Zeroizing<Vec<u8>>> {
        if expected_package.is_empty() || nonce.is_empty() {
            return Err(KoiError::InvalidInput(
                "expected_package and nonce must not be empty".to_string(),
            ));
        }
        let iv_vec = Zeroizing::new(
            BASE64_STANDARD
                .decode(iv_b64)
                .map_err(|_| KoiError::PortalError("invalid base64 IV".to_string()))?,
        );
        if iv_vec.len() != GCM_IV_BYTES {
            return Err(KoiError::PortalError(
                "GCM IV must be exactly 12 bytes".to_string(),
            ));
        }
        let mut iv = Zeroizing::new([0u8; GCM_IV_BYTES]);
        iv.copy_from_slice(&iv_vec);

        let mut buf = Zeroizing::new(
            BASE64_STANDARD
                .decode(ciphertext_b64)
                .map_err(|_| KoiError::PortalError("invalid base64 ciphertext".to_string()))?,
        );
        if buf.len() < GCM_TAG_BYTES || buf.len() > MAX_SECRET_PLAINTEXT_BYTES + GCM_TAG_BYTES {
            return Err(KoiError::PortalError(
                "ciphertext length out of bounds".to_string(),
            ));
        }

        let unbound = UnboundKey::new(&AES_256_GCM, self.aes_key.as_slice())
            .map_err(|_| KoiError::InternalError("failed to construct AES-256-GCM key".into()))?;
        let key = LessSafeKey::new(unbound);

        let aad_str = format!("{expected_package}\0{nonce}");
        let plaintext_slice = key
            .open_in_place(
                Nonce::assume_unique_for_key(*iv),
                Aad::from(aad_str.as_bytes()),
                &mut buf,
            )
            .map_err(|_| {
                KoiError::PortalError(
                    "AES-256-GCM decryption failed (tag or AAD mismatch)".to_string(),
                )
            })?;
        let plaintext_len = plaintext_slice.len();
        buf.truncate(plaintext_len);
        Ok(buf)
    }

    fn compute_hmac_bytes(&self, msg: &[u8]) -> [u8; 32] {
        let mut mac =
            HmacSha256::new_from_slice(self.hmac_key.as_slice()).expect("HMAC accepts 32-byte key");
        mac.update(msg);
        let result = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&result);
        out
    }
}

fn decode_lower_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    if hex_str.len() != 64
        || !hex_str
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut out).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_token_and_nonce_match_format_and_keys_are_domain_separated() {
        let t1 = generate_portal_token();
        let t2 = generate_portal_token();
        assert_ne!(t1.as_str(), t2.as_str());
        assert!(is_valid_portal_token(&t1));
        assert!(is_valid_portal_token(&t2));

        let n1 = generate_nonce();
        let n2 = generate_nonce();
        assert_ne!(n1, n2);
        assert_eq!(n1.len(), 32);
        assert!(n1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

        let keys = PortalKeys::derive(&t1).unwrap();
        assert_ne!(keys.hmac_key.as_slice(), keys.aes_key.as_slice());

        // Debug representation must never leak key material.
        let dbg = format!("{keys:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&hex::encode(*keys.hmac_key)));
        assert!(!dbg.contains(&hex::encode(*keys.aes_key)));

        // Invalid token format rejected fail-closed.
        assert!(PortalKeys::derive("koi_ptk_short").is_err());
        assert!(PortalKeys::derive(&format!("ftk_{}", "a".repeat(64))).is_err());
        assert!(PortalKeys::derive(&format!("koi_ptk_{}", "A".repeat(64))).is_err());
    }

    #[test]
    fn hmac_request_and_response_roundtrip_and_tamper_rejection() {
        let token = format!("koi_ptk_{}", "0123456789abcdef".repeat(4));
        let keys = PortalKeys::derive(&token).unwrap();
        let nonce = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let ts = "1734480000123";
        let req_body = br#"{"x":120,"y":340}"#;

        let req_sig = keys.sign_request("POST", "/v1/action/tap", nonce, ts, req_body);
        assert_eq!(req_sig.len(), 64);
        assert!(keys
            .verify_request_hmac("POST", "/v1/action/tap", nonce, ts, req_body, &req_sig)
            .is_ok());

        // Method, path, nonce, ts, or body tamper must fail.
        assert!(keys
            .verify_request_hmac("GET", "/v1/action/tap", nonce, ts, req_body, &req_sig)
            .is_err());
        assert!(keys
            .verify_request_hmac("POST", "/v1/action/swipe", nonce, ts, req_body, &req_sig)
            .is_err());
        assert!(keys
            .verify_request_hmac("POST", "/v1/action/tap", nonce, ts, b"{}", &req_sig)
            .is_err());

        // Response HMAC verification & tamper detection.
        let resp_body = br#"{"ok":true,"version":"0.1.0"}"#;
        let resp_sig = keys.sign_response(nonce, 200, resp_body);
        assert!(keys
            .verify_response_hmac(nonce, 200, resp_body, &resp_sig)
            .is_ok());

        // Flip one hex char in signature.
        let mut tampered_sig = resp_sig.clone();
        let replacement = if tampered_sig.starts_with('a') {
            "b"
        } else {
            "a"
        };
        tampered_sig.replace_range(0..1, replacement);
        assert!(keys
            .verify_response_hmac(nonce, 200, resp_body, &tampered_sig)
            .is_err());

        // Status mismatch, nonce mismatch, body tamper, and uppercase hex all rejected.
        assert!(keys
            .verify_response_hmac(nonce, 500, resp_body, &resp_sig)
            .is_err());
        assert!(keys
            .verify_response_hmac(
                "ffffffffffffffffffffffffffffffff",
                200,
                resp_body,
                &resp_sig
            )
            .is_err());
        assert!(keys
            .verify_response_hmac(nonce, 200, br#"{"ok":false}"#, &resp_sig)
            .is_err());
        assert!(keys
            .verify_response_hmac(nonce, 200, resp_body, &resp_sig.to_ascii_uppercase())
            .is_err());

        // Different token must fail verification.
        let other_keys = PortalKeys::derive(&generate_portal_token()).unwrap();
        assert!(other_keys
            .verify_response_hmac(nonce, 200, resp_body, &resp_sig)
            .is_err());
    }

    #[test]
    fn aes_256_gcm_roundtrip_and_aad_or_ciphertext_tamper_rejection() {
        let token = generate_portal_token();
        let keys = PortalKeys::derive(&token).unwrap();
        let nonce = generate_nonce();
        let expected_pkg = "com.example.banking";
        let secret = b"SuperSecret!Pass#2026-unicode-\xc3\xa9";

        let encrypted = keys.encrypt_secret(expected_pkg, &nonce, secret).unwrap();

        let decrypted = keys
            .decrypt_secret(
                expected_pkg,
                &nonce,
                &encrypted.iv_b64,
                &encrypted.ciphertext_b64,
            )
            .unwrap();
        assert_eq!(decrypted.as_slice(), secret);

        // Wrong expectedPackage in AAD MUST fail authentication.
        assert!(keys
            .decrypt_secret(
                "com.evil.phishing",
                &nonce,
                &encrypted.iv_b64,
                &encrypted.ciphertext_b64
            )
            .is_err());

        // Wrong nonce in AAD MUST fail authentication.
        assert!(keys
            .decrypt_secret(
                expected_pkg,
                &generate_nonce(),
                &encrypted.iv_b64,
                &encrypted.ciphertext_b64
            )
            .is_err());

        // Tampered ciphertext byte MUST fail authentication.
        let mut raw_ct = BASE64_STANDARD.decode(&encrypted.ciphertext_b64).unwrap();
        raw_ct[0] ^= 0x01;
        let tampered_ct_b64 = BASE64_STANDARD.encode(&raw_ct);
        assert!(keys
            .decrypt_secret(expected_pkg, &nonce, &encrypted.iv_b64, &tampered_ct_b64)
            .is_err());

        // Oversized secret rejected fail-closed.
        let huge = vec![b'A'; MAX_SECRET_PLAINTEXT_BYTES + 1];
        assert!(keys.encrypt_secret(expected_pkg, &nonce, &huge).is_err());
    }
}
