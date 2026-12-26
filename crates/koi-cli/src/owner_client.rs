//! Pinned TLS 1.3 (`ring` ONLY) HTTPS client for Koi Owner Plane (`:17423`).
//!
//! Security invariants:
//! - Enforces TLS 1.3 exclusively via `rustls::crypto::ring::default_provider()`.
//! - Verifies exact leaf certificate SHA-256 fingerprint in constant time inside a custom
//!   `ServerCertVerifier` BEFORE any HTTP headers (`Authorization: Bearer fown_...`) are sent.
//! - Always sends `X-Fish-Protocol: 1` and `Authorization: Bearer <fown_...>` with zero
//!   `Origin` or `Sec-Fetch-Site` headers.

use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use http::{header, Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use koi_core::{OWNER_PROTOCOL_HEADER, OWNER_PROTOCOL_MAJOR};

use crate::config::{decode_sha256_hex, OwnerCliConfig};

/// Custom `rustls` certificate verifier enforcing exact leaf DER SHA-256 pinning (TLS 1.3 ONLY).
#[derive(Debug)]
pub struct PinnedSha256CertVerifier {
    expected_sha256: [u8; 32],
    supported_algs: WebPkiSupportedAlgorithms,
}

impl PinnedSha256CertVerifier {
    /// Creates a new [`PinnedSha256CertVerifier`] expecting `expected_sha256` leaf digest.
    #[allow(deprecated)]
    pub fn new(expected_sha256: [u8; 32]) -> Self {
        let supported_algs =
            rustls::crypto::ring::default_provider().signature_verification_algorithms;
        Self {
            expected_sha256,
            supported_algs,
        }
    }

    /// Constant-time 32-byte digest comparison.
    pub fn matches_der(&self, cert_der: &[u8]) -> bool {
        let digest = Sha256::digest(cert_der);
        let mut diff = 0u8;
        for (a, b) in digest.iter().zip(self.expected_sha256.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl ServerCertVerifier for PinnedSha256CertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        if self.matches_der(end_entity.as_ref()) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidMessage(
            rustls::InvalidMessage::InvalidContentType,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

/// Builds a TLS 1.3-only `ring` `ClientConfig` pinning `expected_sha256`.
#[allow(deprecated)]
pub fn build_pinned_tls13_client_config(expected_sha256: [u8; 32]) -> Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedSha256CertVerifier::new(expected_sha256));
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("failed to configure TLS 1.3-only rustls client")?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(config)
}

/// HTTPS client for Koi Owner Plane (`:17423`) using TLS 1.3 + leaf SHA-256 pinning.
#[derive(Debug, Clone)]
pub struct OwnerHttpsClient {
    config: OwnerCliConfig,
}

impl OwnerHttpsClient {
    /// Creates a new [`OwnerHttpsClient`].
    pub fn new(config: OwnerCliConfig) -> Self {
        Self { config }
    }

    /// Executes an authenticated `GET`, `POST`, or `DELETE` against the Owner Plane.
    pub async fn request(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value> {
        let expected_sha256 = decode_sha256_hex(&self.config.cert_sha256)?;
        let tls_config = build_pinned_tls13_client_config(expected_sha256)?;
        let connector = TlsConnector::from(Arc::new(tls_config));

        let full_url = format!("{}{}", self.config.url.trim_end_matches('/'), path);
        let uri: Uri = full_url
            .parse()
            .with_context(|| format!("invalid Owner Plane URI '{full_url}'"))?;
        if uri.scheme_str() != Some("https") {
            bail!("Owner Plane requires https:// (got '{full_url}')");
        }

        let host = uri
            .host()
            .ok_or_else(|| anyhow!("Owner Plane URI missing host: '{full_url}'"))?;
        let bare_host = host.trim_start_matches('[').trim_end_matches(']');
        let port = uri.port_u16().unwrap_or(443);
        let connect_addr = if bare_host.contains(':') {
            format!("[{bare_host}]:{port}")
        } else {
            format!("{bare_host}:{port}")
        };
        let host_header = connect_addr.clone();

        let server_name = ServerName::try_from(bare_host.to_string())
            .map_err(|_| anyhow!("invalid TLS server name '{bare_host}'"))?;

        let tcp = TcpStream::connect(&connect_addr)
            .await
            .with_context(|| format!("failed to connect to Koi Owner Plane at {connect_addr}"))?;
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .context("TLS 1.3 handshake or leaf SHA-256 pin verification failed")?;

        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = http1::handshake(io)
            .await
            .context("Owner Plane HTTP/1.1 handshake failed")?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req_path = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or(path);

        let serialized = match body {
            Some(v) => Some(serde_json::to_string(&v)?),
            None => None,
        };

        let mut builder = Request::builder()
            .method(method)
            .uri(req_path)
            .header(header::HOST, host_header)
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", self.config.token),
            )
            .header(OWNER_PROTOCOL_HEADER, OWNER_PROTOCOL_MAJOR.to_string())
            .header(header::ACCEPT, "application/json");

        let payload = if let Some(json_str) = serialized {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Bytes::from(json_str)
        } else {
            Bytes::new()
        };

        let req = builder
            .body(Full::new(payload))
            .context("failed to build Owner Plane HTTP request")?;

        let resp = sender
            .send_request(req)
            .await
            .context("Owner Plane HTTPS request failed")?;
        let status = resp.status().as_u16();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .context("failed to read Owner Plane response body")?
            .to_bytes();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let parsed: Value = serde_json::from_str(&text).unwrap_or_else(|_| {
            serde_json::json!({
                "ok": false,
                "error": {
                    "code": "invalid_response",
                    "message": format!("non-JSON Owner Plane response (HTTP {status}): {text}")
                }
            })
        });

        if (200..300).contains(&status) {
            return Ok(parsed);
        }

        let err_code = parsed
            .pointer("/error/code")
            .and_then(Value::as_str)
            .unwrap_or("http_error");
        let err_msg = parsed
            .pointer("/error/message")
            .and_then(Value::as_str)
            .unwrap_or(text.as_str());
        bail!("Owner Plane error ({status} {err_code}): {err_msg}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_verifier_accepts_matching_der_and_rejects_mismatch() {
        let cert_der = b"synthetic-leaf-certificate-der-bytes";
        let digest = Sha256::digest(cert_der);
        let mut expected = [0u8; 32];
        expected.copy_from_slice(&digest);

        let verifier = PinnedSha256CertVerifier::new(expected);
        assert!(verifier.matches_der(cert_der));
        assert!(!verifier.matches_der(b"tampered-certificate-der-bytes"));

        // Ensure TLS 1.3 client config builds cleanly with ring provider.
        assert!(build_pinned_tls13_client_config(expected).is_ok());
    }
}
