//! Mandatory TLS 1.3 (`rustls` + `ring` ONLY) certificate bootstrap, pinning, and server config.

use std::collections::BTreeSet;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use koi_core::{KoiError, KoiResult};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256,
};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use tracing::warn;
use zeroize::Zeroizing;

/// Required X.509 subject Organizational Unit (`OU=fish-node`) for Fishtank compatibility.
pub const FISH_NODE_OU: &str = "fish-node";
/// Maximum certificate validity period in days (`<= 365d`).
pub const MAX_CERT_VALIDITY_DAYS: u32 = 365;
/// Default auto-renewal threshold in days (`< 7d` remaining).
pub const DEFAULT_RENEW_BEFORE_DAYS: i64 = 7;

/// Returns the `rustls` `ring` crypto provider (Koi strictly forbids `aws-lc-rs` / `aws-lc-sys`).
#[allow(deprecated)]
pub fn ring_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Installs the `rustls` `ring` crypto provider as process default (idempotent).
pub fn ensure_ring_crypto_provider() {
    let _ = ring_crypto_provider().install_default();
}

/// Computes the exact 64-character lowercase hexadecimal SHA-256 digest of a DER certificate.
pub fn compute_cert_sha256(cert_der: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(cert_der);
    hex::encode(hasher.finalize())
}

/// Options governing self-signed node TLS certificate bootstrap and renewal.
#[derive(Debug, Clone)]
pub struct TlsBootstrapOptions {
    pub node_id: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub extra_bind_ips: Vec<IpAddr>,
    pub extra_dns_names: Vec<String>,
    pub validity_days: u32,
    pub renew_before_days: i64,
}

impl TlsBootstrapOptions {
    /// Creates default bootstrap options writing to `<data_dir>/tls/node.{crt,key}`.
    pub fn for_data_dir(node_id: impl Into<String>, data_dir: &Path) -> Self {
        let tls_dir = data_dir.join("tls");
        Self {
            node_id: node_id.into(),
            cert_path: tls_dir.join("node.crt"),
            key_path: tls_dir.join("node.key"),
            extra_bind_ips: Vec::new(),
            extra_dns_names: Vec::new(),
            validity_days: MAX_CERT_VALIDITY_DAYS,
            renew_before_days: DEFAULT_RENEW_BEFORE_DAYS,
        }
    }
}

/// Loaded or generated node TLS certificate material and pin metadata.
#[derive(Clone)]
pub struct TlsCertMaterial {
    pub cert_pem: String,
    pub key_pem: Zeroizing<String>,
    pub cert_der: Vec<u8>,
    pub cert_sha256: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub not_after: DateTime<Utc>,
    pub san_entries: Vec<String>,
    pub san_drift_warning: Option<String>,
}

impl std::fmt::Debug for TlsCertMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsCertMaterial")
            .field("cert_sha256", &self.cert_sha256)
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("not_after", &self.not_after)
            .field("san_entries", &self.san_entries)
            .field("san_drift_warning", &self.san_drift_warning)
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

/// Builds the canonical deduplicated set of SAN strings (`DNS:...` / `IP:...`) for a node cert.
fn build_desired_sans(
    extra_bind_ips: &[IpAddr],
    extra_dns_names: &[String],
) -> (Vec<SanType>, BTreeSet<String>) {
    let mut san_types = Vec::new();
    let mut dns_set = BTreeSet::new();
    let mut ip_set = BTreeSet::new();
    let mut canonical_labels = BTreeSet::new();

    dns_set.insert("localhost".to_string());
    if let Ok(os_host) = hostname::get() {
        let host = os_host.to_string_lossy().trim().to_ascii_lowercase();
        if !host.is_empty() && host.parse::<IpAddr>().is_err() && is_valid_san_dns(&host) {
            dns_set.insert(host);
        }
    }
    for name in extra_dns_names {
        let cleaned = name.trim().to_ascii_lowercase();
        if !cleaned.is_empty() && cleaned.parse::<IpAddr>().is_err() && is_valid_san_dns(&cleaned) {
            dns_set.insert(cleaned);
        }
    }

    ip_set.insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
    ip_set.insert(IpAddr::V6(Ipv6Addr::LOCALHOST));
    for &ip in extra_bind_ips {
        let unwrapped = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        if !unwrapped.is_unspecified() {
            ip_set.insert(unwrapped);
        }
    }

    for dns in dns_set {
        if let Ok(ia5) = dns.clone().try_into() {
            san_types.push(SanType::DnsName(ia5));
            canonical_labels.insert(format!("DNS:{dns}"));
        }
    }
    for ip in ip_set {
        san_types.push(SanType::IpAddress(ip));
        canonical_labels.insert(format!("IP:{ip}"));
    }

    (san_types, canonical_labels)
}

fn is_valid_san_dns(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn extract_san_labels(params: &CertificateParams) -> BTreeSet<String> {
    let mut labels = BTreeSet::new();
    for san in &params.subject_alt_names {
        match san {
            SanType::DnsName(dns) => {
                labels.insert(format!("DNS:{}", dns.as_str().to_ascii_lowercase()));
            }
            SanType::IpAddress(ip) => {
                labels.insert(format!("IP:{ip}"));
            }
            _ => {}
        }
    }
    labels
}

/// Generated self-signed ECDSA P-256 node certificate material prior to persistence.
#[derive(Clone)]
pub struct GeneratedNodeCert {
    pub cert_pem: String,
    pub key_pem: Zeroizing<String>,
    pub cert_der: Vec<u8>,
    pub not_after: DateTime<Utc>,
    pub san_entries: Vec<String>,
}

/// Generates a new self-signed ECDSA P-256 X.509 v3 node certificate conforming to Fishtank `v0.4.2`:
/// - ECDSA P-256 (`PKCS_ECDSA_P256_SHA256`)
/// - Subject: `OU=fish-node`, `CN=<node_id>`
/// - Validity `<= 365d`
/// - `BasicConstraints: CA:FALSE`
/// - `KeyUsage: digitalSignature`
/// - `ExtendedKeyUsage: serverAuth`
/// - SANs: `localhost`, local hostname, `127.0.0.1`, `::1`, plus configured bind IPs / DNS names
pub fn generate_self_signed_node_cert(
    node_id: &str,
    extra_bind_ips: &[IpAddr],
    extra_dns_names: &[String],
    validity_days: u32,
) -> KoiResult<GeneratedNodeCert> {
    ensure_ring_crypto_provider();

    let capped_days = validity_days.clamp(1, MAX_CERT_VALIDITY_DAYS) as i64;
    let now_utc = Utc::now();
    // 5-minute backdate for clock skew while keeping total validity strictly <= 365 days.
    let not_before_utc = now_utc - ChronoDuration::minutes(5);
    let not_after_utc = now_utc + ChronoDuration::days(capped_days) - ChronoDuration::minutes(10);

    let nb_sys: std::time::SystemTime = not_before_utc.into();
    let na_sys: std::time::SystemTime = not_after_utc.into();

    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationalUnitName, FISH_NODE_OU);
    dn.push(DnType::CommonName, node_id);

    let (san_types, san_labels) = build_desired_sans(extra_bind_ips, extra_dns_names);

    let mut params = CertificateParams::default();
    params.distinguished_name = dn;
    params.subject_alt_names = san_types;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = nb_sys.into();
    params.not_after = na_sys.into();

    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| {
        KoiError::InternalError(format!("failed to generate ECDSA P-256 keypair: {e}"))
    })?;
    let cert = params.self_signed(&key_pair).map_err(|e| {
        KoiError::InternalError(format!("failed to self-sign node TLS certificate: {e}"))
    })?;

    let cert_pem = cert.pem();
    let key_pem = Zeroizing::new(key_pair.serialize_pem());
    let cert_der = cert.der().to_vec();

    Ok(GeneratedNodeCert {
        cert_pem,
        key_pem,
        cert_der,
        not_after: not_after_utc,
        san_entries: san_labels.into_iter().collect(),
    })
}

/// Loads an existing node certificate from disk or generates a fresh one when missing/corrupt/expiring.
///
/// Pin-stability invariant:
/// - Auto-renews ONLY when `< renew_before_days` (default `7d`) remain before expiry.
/// - NEVER silently rotates on SAN drift so Fishtank pinned leaf SHA-256 stays valid;
///   logs a warning and records `san_drift_warning` when bind SANs differ from the persisted cert.
pub fn load_or_generate_node_cert(opts: &TlsBootstrapOptions) -> KoiResult<TlsCertMaterial> {
    ensure_ring_crypto_provider();

    let (_, desired_sans) = build_desired_sans(&opts.extra_bind_ips, &opts.extra_dns_names);

    if opts.cert_path.exists() && opts.key_path.exists() {
        match try_load_existing_cert(&opts.cert_path, &opts.key_path) {
            Ok(loaded) => {
                let remaining = loaded.not_after.signed_duration_since(Utc::now());
                let renew_threshold = ChronoDuration::days(opts.renew_before_days.max(0));
                if remaining >= renew_threshold {
                    let missing: Vec<String> = desired_sans
                        .difference(&loaded.existing_sans)
                        .cloned()
                        .collect();
                    let san_drift_warning = if !missing.is_empty() {
                        let msg = format!(
                            "Existing node TLS certificate at '{}' is missing configured SANs {:?}; keeping existing certificate so Fishtank SHA-256 pins remain intact (delete cert/key manually to re-issue)",
                            opts.cert_path.display(),
                            missing
                        );
                        warn!("{msg}");
                        Some(msg)
                    } else {
                        None
                    };

                    let cert_sha256 = compute_cert_sha256(&loaded.cert_der);
                    return Ok(TlsCertMaterial {
                        cert_pem: loaded.cert_pem,
                        key_pem: loaded.key_pem,
                        cert_der: loaded.cert_der,
                        cert_sha256,
                        cert_path: opts.cert_path.clone(),
                        key_path: opts.key_path.clone(),
                        not_after: loaded.not_after,
                        san_entries: loaded.existing_sans.into_iter().collect(),
                        san_drift_warning,
                    });
                }
                warn!(
                    cert_path = %opts.cert_path.display(),
                    days_remaining = remaining.num_days(),
                    "Node TLS certificate expires within renewal window; regenerating"
                );
            }
            Err(e) => {
                warn!(
                    cert_path = %opts.cert_path.display(),
                    error = %e,
                    "Existing node TLS certificate/key invalid; regenerating"
                );
            }
        }
    }

    let generated = generate_self_signed_node_cert(
        &opts.node_id,
        &opts.extra_bind_ips,
        &opts.extra_dns_names,
        opts.validity_days,
    )?;

    persist_cert_and_key(
        &opts.cert_path,
        &opts.key_path,
        &generated.cert_pem,
        &generated.key_pem,
    )?;
    let cert_sha256 = compute_cert_sha256(&generated.cert_der);

    Ok(TlsCertMaterial {
        cert_pem: generated.cert_pem,
        key_pem: generated.key_pem,
        cert_der: generated.cert_der,
        cert_sha256,
        cert_path: opts.cert_path.clone(),
        key_path: opts.key_path.clone(),
        not_after: generated.not_after,
        san_entries: generated.san_entries,
        san_drift_warning: None,
    })
}

struct LoadedExistingCert {
    cert_pem: String,
    key_pem: Zeroizing<String>,
    cert_der: Vec<u8>,
    not_after: DateTime<Utc>,
    existing_sans: BTreeSet<String>,
}

fn try_load_existing_cert(cert_path: &Path, key_path: &Path) -> KoiResult<LoadedExistingCert> {
    let cert_pem = std::fs::read_to_string(cert_path).map_err(|e| {
        KoiError::InternalError(format!(
            "failed to read cert '{}': {e}",
            cert_path.display()
        ))
    })?;
    let key_pem = Zeroizing::new(std::fs::read_to_string(key_path).map_err(|e| {
        KoiError::InternalError(format!("failed to read key '{}': {e}", key_path.display()))
    })?);

    // Validate PEM cert chain and private key parse cleanly for rustls.
    let certs = parse_cert_chain(&cert_pem)?;
    let _key = parse_private_key(&key_pem)?;
    let cert_der = certs[0].as_ref().to_vec();

    // Parse certificate metadata (not_after, SANs) via rcgen's x509-parser integration.
    let parsed_params = CertificateParams::from_ca_cert_pem(&cert_pem).map_err(|e| {
        KoiError::InternalError(format!("failed to parse X.509 certificate metadata: {e}"))
    })?;
    let not_after_sys: std::time::SystemTime = parsed_params.not_after.into();
    let not_after: DateTime<Utc> = not_after_sys.into();
    let existing_sans = extract_san_labels(&parsed_params);

    Ok(LoadedExistingCert {
        cert_pem,
        key_pem,
        cert_der,
        not_after,
        existing_sans,
    })
}

fn persist_cert_and_key(
    cert_path: &Path,
    key_path: &Path,
    cert_pem: &str,
    key_pem: &str,
) -> KoiResult<()> {
    if let Some(parent) = cert_path.parent() {
        create_dir_owner_only(parent)?;
    }
    if let Some(parent) = key_path.parent() {
        create_dir_owner_only(parent)?;
    }
    write_file_owner_only(cert_path, cert_pem.as_bytes())?;
    write_file_owner_only(key_path, key_pem.as_bytes())?;
    Ok(())
}

fn create_dir_owner_only(dir: &Path) -> KoiResult<()> {
    std::fs::create_dir_all(dir).map_err(|e| {
        KoiError::InternalError(format!(
            "failed to create directory '{}': {e}",
            dir.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(dir, perms).map_err(|e| {
            KoiError::InternalError(format!(
                "failed to chmod 0700 directory '{}': {e}",
                dir.display()
            ))
        })?;
    }
    Ok(())
}

fn write_file_owner_only(path: &Path, content: &[u8]) -> KoiResult<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| {
                KoiError::InternalError(format!("failed to open '{}': {e}", path.display()))
            })?;
        f.write_all(content).map_err(|e| {
            KoiError::InternalError(format!("failed to write '{}': {e}", path.display()))
        })?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
            KoiError::InternalError(format!("failed to chmod 0600 '{}': {e}", path.display()))
        })?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, content).map_err(|e| {
            KoiError::InternalError(format!("failed to write '{}': {e}", path.display()))
        })?;
    }
    Ok(())
}

fn parse_cert_chain(cert_pem: &str) -> KoiResult<Vec<CertificateDer<'static>>> {
    let mut reader = Cursor::new(cert_pem.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| KoiError::InvalidInput(format!("invalid PEM certificate chain: {e}")))?;
    if certs.is_empty() {
        return Err(KoiError::InvalidInput(
            "PEM certificate file contains zero certificates".to_string(),
        ));
    }
    Ok(certs)
}

fn parse_private_key(key_pem: &str) -> KoiResult<PrivateKeyDer<'static>> {
    let mut reader = Cursor::new(key_pem.as_bytes());
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| KoiError::InvalidInput(format!("invalid PEM private key: {e}")))?
        .ok_or_else(|| KoiError::InvalidInput("PEM private key file contains no key".to_string()))
}

/// Builds a strict TLS 1.3-only `rustls::ServerConfig` using ONLY the `ring` crypto provider.
///
/// When `client_ca_pem` is provided, configures a `WebPkiClientVerifier` backed by the dedicated
/// Owner Client CA (requiring a client cert when `mtls_only == true`, or permitting optional mTLS
/// alongside Bearer tokens when `mtls_only == false`).
pub fn build_tls13_server_config(
    cert_pem: &str,
    key_pem: &str,
    client_ca_pem: Option<&str>,
    mtls_only: bool,
) -> KoiResult<Arc<ServerConfig>> {
    ensure_ring_crypto_provider();

    if mtls_only && client_ca_pem.is_none() {
        return Err(KoiError::InvalidInput(
            "mtls_only requires a dedicated Owner Client CA certificate".to_string(),
        ));
    }

    let cert_chain = parse_cert_chain(cert_pem)?;
    let private_key = parse_private_key(key_pem)?;
    let provider = Arc::new(ring_crypto_provider());

    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| KoiError::InternalError(format!("failed to configure TLS 1.3: {e}")))?;

    let config = if let Some(ca_pem) = client_ca_pem {
        let ca_certs = parse_cert_chain(ca_pem)?;
        let mut root_store = RootCertStore::empty();
        for cert in ca_certs {
            root_store.add(cert).map_err(|e| {
                KoiError::InvalidInput(format!("invalid Owner Client CA certificate: {e}"))
            })?;
        }
        let mut verifier_builder =
            WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider);
        if !mtls_only {
            verifier_builder = verifier_builder.allow_unauthenticated();
        }
        let verifier = verifier_builder.build().map_err(|e| {
            KoiError::InternalError(format!("failed to build mTLS client verifier: {e}"))
        })?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(cert_chain, private_key)
            .map_err(|e| KoiError::InvalidInput(format!("invalid TLS server cert/key pair: {e}")))?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)
            .map_err(|e| KoiError::InvalidInput(format!("invalid TLS server cert/key pair: {e}")))?
    };

    Ok(Arc::new(config))
}

/// Generates a self-signed ECDSA P-256 CA + signed client certificate (helper for mTLS testing).
#[cfg(test)]
pub(crate) fn generate_test_mtls_ca_and_client() -> (String, String, String) {
    use rcgen::BasicConstraints;
    ensure_ring_crypto_provider();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "koi-test-client-ca");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut client_params = CertificateParams::default();
    client_params.is_ca = IsCa::ExplicitNoCa;
    client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let mut client_dn = DistinguishedName::new();
    client_dn.push(DnType::CommonName, "owner-workstation");
    client_params.distinguished_name = client_dn;
    let client_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let client_cert = client_params
        .signed_by(&client_key, &ca_cert, &ca_key)
        .unwrap();

    (ca_cert.pem(), client_cert.pem(), client_key.serialize_pem())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    use uuid::Uuid;

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("koi-owner-tls-test-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Debug)]
    struct PinnedSha256Verifier {
        expected_sha256: String,
    }

    impl ServerCertVerifier for PinnedSha256Verifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            let actual = compute_cert_sha256(end_entity.as_ref());
            if actual == self.expected_sha256 {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::General(format!(
                    "pin mismatch: expected {}, got {actual}",
                    self.expected_sha256
                )))
            }
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("TLS 1.2 is forbidden".to_string()))
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &ring_crypto_provider().signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            ring_crypto_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    #[test]
    fn generates_ecdsa_p256_fish_node_cert_and_preserves_pin_on_san_drift() {
        let tmp = TempDirGuard::new();
        let mut opts = TlsBootstrapOptions::for_data_dir("koi-test-node", tmp.path());

        let mat1 = load_or_generate_node_cert(&opts).unwrap();
        assert_eq!(mat1.cert_sha256.len(), 64);
        assert!(mat1
            .cert_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert!(mat1.san_drift_warning.is_none());
        assert!(mat1.san_entries.contains(&"DNS:localhost".to_string()));
        assert!(mat1.san_entries.contains(&"IP:127.0.0.1".to_string()));
        assert!(mat1.san_entries.contains(&"IP:::1".to_string()));

        // Verify subject OU=fish-node, CN=koi-test-node, CA:FALSE, KeyUsage, EKU.
        let parsed = CertificateParams::from_ca_cert_pem(&mat1.cert_pem).unwrap();
        assert_eq!(
            parsed
                .distinguished_name
                .get(&DnType::OrganizationalUnitName),
            Some(&rcgen::DnValue::Utf8String(FISH_NODE_OU.to_string()))
        );
        assert_eq!(
            parsed.distinguished_name.get(&DnType::CommonName),
            Some(&rcgen::DnValue::Utf8String("koi-test-node".to_string()))
        );
        assert_eq!(parsed.is_ca, IsCa::ExplicitNoCa);
        assert!(parsed
            .key_usages
            .contains(&KeyUsagePurpose::DigitalSignature));
        assert!(parsed
            .extended_key_usages
            .contains(&ExtendedKeyUsagePurpose::ServerAuth));

        // Add a new bind IP -> MUST NOT rotate cert/pin; MUST log & return SAN drift warning!
        opts.extra_bind_ips
            .push(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
        let mat2 = load_or_generate_node_cert(&opts).unwrap();
        assert_eq!(
            mat1.cert_sha256, mat2.cert_sha256,
            "pin must NOT silently rotate on SAN drift"
        );
        assert!(mat2.san_drift_warning.is_some());
    }

    #[test]
    fn auto_renews_when_remaining_validity_is_below_7_days() {
        let tmp = TempDirGuard::new();
        let mut opts = TlsBootstrapOptions::for_data_dir("koi-renew-node", tmp.path());
        opts.validity_days = 5; // < 7 days remaining!
        opts.renew_before_days = 7;

        let mat1 = load_or_generate_node_cert(&opts).unwrap();
        opts.validity_days = 365;
        let mat2 = load_or_generate_node_cert(&opts).unwrap();
        assert_ne!(
            mat1.cert_sha256, mat2.cert_sha256,
            "cert with <7d remaining must auto-renew"
        );
    }

    #[tokio::test]
    async fn live_tls13_handshake_succeeds_and_rejects_tls12_client_hello() {
        let tmp = TempDirGuard::new();
        let opts = TlsBootstrapOptions::for_data_dir("koi-live-tls", tmp.path());
        let mat = load_or_generate_node_cert(&opts).unwrap();
        let server_cfg =
            build_tls13_server_config(&mat.cert_pem, &mat.key_pem, None, false).unwrap();
        let acceptor = TlsAcceptor::from(server_cfg);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 1. Valid TLS 1.3 client with pinned leaf SHA-256 succeeds and negotiates TLS 1.3.
        let accept_task = {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(stream).await.unwrap();
                assert_eq!(
                    tls.get_ref().1.protocol_version(),
                    Some(rustls::ProtocolVersion::TLSv1_3)
                );
                let mut buf = [0u8; 4];
                tls.read_exact(&mut buf).await.unwrap();
                tls.write_all(b"pong").await.unwrap();
                tls.shutdown().await.unwrap();

                // 2. Second connection: raw TLS 1.2-only ClientHello MUST be rejected!
                let (stream2, _) = listener.accept().await.unwrap();
                let res = acceptor.accept(stream2).await;
                assert!(res.is_err(), "TLS 1.2-only ClientHello must be rejected");
            })
        };

        let client_cfg =
            rustls::ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinnedSha256Verifier {
                    expected_sha256: mat.cert_sha256.clone(),
                }))
                .with_no_client_auth();

        let connector = TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let server_name = ServerName::try_from("localhost").unwrap();
        let mut client_tls = connector.connect(server_name, tcp).await.unwrap();
        assert_eq!(
            client_tls.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        client_tls.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        client_tls.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");

        // 2. Send a crafted minimal TLS 1.2-only ClientHello (legacy_version=0x0303, no supported_versions ext).
        let mut raw_tcp = TcpStream::connect(addr).await.unwrap();
        let tls12_client_hello: &[u8] = &[
            0x16, 0x03, 0x01, 0x00, 0x2f, // Record: Handshake, TLS 1.0, len 47
            0x01, 0x00, 0x00, 0x2b, // Handshake: ClientHello, len 43
            0x03, 0x03, // Client version: TLS 1.2
            // 32 bytes random
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31, 0x00, // session id len 0
            0x00, 0x02, 0xc0,
            0x2f, // 1 TLS 1.2 cipher suite (TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
            0x01, 0x00, // compression methods: null
            0x00, 0x00, // extensions length 0 (no TLS 1.3 supported_versions)
        ];
        raw_tcp.write_all(tls12_client_hello).await.unwrap();
        let mut resp = [0u8; 16];
        let n = raw_tcp.read(&mut resp).await.unwrap_or(0);
        // Server either responds with a TLS alert (content type 0x15) or closes connection.
        if n > 0 {
            assert_eq!(
                resp[0], 0x15,
                "expected TLS alert record for TLS 1.2 rejection"
            );
        }

        accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn mtls_only_accepts_signed_client_cert_and_rejects_missing_client_cert() {
        let tmp = TempDirGuard::new();
        let opts = TlsBootstrapOptions::for_data_dir("koi-mtls-test", tmp.path());
        let mat = load_or_generate_node_cert(&opts).unwrap();
        let (ca_pem, client_cert_pem, client_key_pem) = generate_test_mtls_ca_and_client();

        let server_cfg =
            build_tls13_server_config(&mat.cert_pem, &mat.key_pem, Some(&ca_pem), true).unwrap();
        let acceptor = TlsAcceptor::from(server_cfg);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            // 1. Client with valid Client CA-signed cert succeeds
            let (s1, _) = listener.accept().await.unwrap();
            let tls1 = acceptor.accept(s1).await.unwrap();
            assert!(tls1
                .get_ref()
                .1
                .peer_certificates()
                .is_some_and(|c| !c.is_empty()));

            // 2. Client without client cert is rejected at TLS handshake
            let (s2, _) = listener.accept().await.unwrap();
            assert!(acceptor.accept(s2).await.is_err());
        });

        let client_certs = parse_cert_chain(&client_cert_pem).unwrap();
        let client_key = parse_private_key(&client_key_pem).unwrap();
        let mtls_client_cfg =
            rustls::ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinnedSha256Verifier {
                    expected_sha256: mat.cert_sha256.clone(),
                }))
                .with_client_auth_cert(client_certs, client_key)
                .unwrap();

        let tcp1 = TcpStream::connect(addr).await.unwrap();
        let _ok = TlsConnector::from(Arc::new(mtls_client_cfg))
            .connect(ServerName::try_from("localhost").unwrap(), tcp1)
            .await
            .unwrap();

        let no_cert_client_cfg =
            rustls::ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinnedSha256Verifier {
                    expected_sha256: mat.cert_sha256.clone(),
                }))
                .with_no_client_auth();

        let tcp2 = TcpStream::connect(addr).await.unwrap();
        let mut c2 = TlsConnector::from(Arc::new(no_cert_client_cfg))
            .connect(ServerName::try_from("localhost").unwrap(), tcp2)
            .await;
        // In TLS 1.3, server alert arrives on first read after client Finished.
        if let Ok(ref mut stream) = c2 {
            let mut b = [0u8; 1];
            assert!(stream.read(&mut b).await.is_err() || stream.read(&mut b).await.unwrap() == 0);
        }

        server_task.await.unwrap();
    }
}
