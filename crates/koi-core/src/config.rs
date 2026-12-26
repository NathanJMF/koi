//! Koi runtime configuration loading, defaults, and strict security validation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::error::{KoiError, KoiResult};
use crate::origin_map::{normalize_https_origin, OriginMapper};
use crate::validate::{
    is_loopback_host, validate_canonical_cidr, validate_node_id, validate_scrcpy_version,
};

/// Default Agent Plane bind host (strictly loopback).
pub const DEFAULT_AGENT_HOST: &str = "127.0.0.1";
/// Default Agent Plane port (coexists beside Fish's `:17420`).
pub const DEFAULT_AGENT_PORT: u16 = 17422;
/// Default Owner Plane bind host.
pub const DEFAULT_OWNER_HOST: &str = "127.0.0.1";
/// Default Owner Plane port (coexists beside Fish's `:17421`).
pub const DEFAULT_OWNER_PORT: u16 = 17423;
/// Default Keeper consumer identifier.
pub const DEFAULT_KEEPER_CONSUMER_ID: &str = "koi";
/// Default `scrcpy-server` version string matching the bundled JAR.
pub const DEFAULT_SCRCPY_SERVER_VERSION: &str = "5.2";
/// Default maximum upload size for `phone_push_media` (512 MiB).
pub const DEFAULT_MAX_MEDIA_PUSH_BYTES: u64 = 536_870_912;
/// Default maximum concurrent managed phone sessions.
pub const DEFAULT_MAX_SESSIONS: u32 = 16;
/// Default Redroid Docker image for the `stock` profile.
pub const DEFAULT_REDROID_STOCK_IMAGE: &str = "redroid/redroid:14.0.0_64only-latest";

/// Runtime configuration loaded from `~/.koi/config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KoiConfig {
    pub node_id: String,
    pub node_name: String,
    pub agent_host: String,
    pub agent_port: u16,
    pub owner_host: String,
    pub owner_port: u16,
    pub owner_allowed_cidrs: Vec<String>,
    pub owner_tls_cert_path: Option<PathBuf>,
    pub owner_tls_key_path: Option<PathBuf>,
    pub owner_client_ca_cert_path: Option<PathBuf>,
    pub mtls_only: bool,
    pub keeper_consumer_id: String,
    pub keeper_auto_pair: bool,
    pub adb_path: Option<PathBuf>,
    pub portal_apk_path: Option<PathBuf>,
    pub scrcpy_server_path: Option<PathBuf>,
    pub scrcpy_server_version: String,
    pub ffmpeg_path: Option<PathBuf>,
    pub max_media_push_bytes: u64,
    pub max_sessions: u32,
    pub data_dir: Option<PathBuf>,
    pub redroid_images: BTreeMap<String, String>,
    pub origins: BTreeMap<String, String>,
}

impl Default for KoiConfig {
    fn default() -> Self {
        let mut redroid_images = BTreeMap::new();
        redroid_images.insert("stock".to_string(), DEFAULT_REDROID_STOCK_IMAGE.to_string());
        Self {
            node_id: "koi-node-01".to_string(),
            node_name: "Koi Android Node".to_string(),
            agent_host: DEFAULT_AGENT_HOST.to_string(),
            agent_port: DEFAULT_AGENT_PORT,
            owner_host: DEFAULT_OWNER_HOST.to_string(),
            owner_port: DEFAULT_OWNER_PORT,
            owner_allowed_cidrs: Vec::new(),
            owner_tls_cert_path: None,
            owner_tls_key_path: None,
            owner_client_ca_cert_path: None,
            mtls_only: false,
            keeper_consumer_id: DEFAULT_KEEPER_CONSUMER_ID.to_string(),
            keeper_auto_pair: true,
            adb_path: None,
            portal_apk_path: None,
            scrcpy_server_path: None,
            scrcpy_server_version: DEFAULT_SCRCPY_SERVER_VERSION.to_string(),
            ffmpeg_path: None,
            max_media_push_bytes: DEFAULT_MAX_MEDIA_PUSH_BYTES,
            max_sessions: DEFAULT_MAX_SESSIONS,
            data_dir: None,
            redroid_images,
            origins: BTreeMap::new(),
        }
    }
}

impl KoiConfig {
    /// Default Koi state directory (`~/.koi`).
    pub fn default_data_dir() -> KoiResult<PathBuf> {
        dirs::home_dir()
            .map(|h| h.join(".koi"))
            .ok_or_else(|| KoiError::InternalError("unable to resolve home directory".to_string()))
    }

    /// Default configuration file path (`~/.koi/config.toml`).
    pub fn default_config_path() -> KoiResult<PathBuf> {
        Ok(Self::default_data_dir()?.join("config.toml"))
    }

    /// Effective data directory (`self.data_dir` or `~/.koi`).
    pub fn resolved_data_dir(&self) -> KoiResult<PathBuf> {
        match &self.data_dir {
            Some(dir) => Ok(dir.clone()),
            None => Self::default_data_dir(),
        }
    }

    /// Loads configuration from `path` (returning validated defaults if the file does not exist).
    pub fn load_from_path(path: &Path) -> KoiResult<Self> {
        if !path.exists() {
            let mut cfg = Self::default();
            cfg.validate_and_normalize()?;
            return Ok(cfg);
        }
        let raw = std::fs::read_to_string(path).map_err(|e| {
            KoiError::InvalidInput(format!(
                "failed to read config file '{}': {e}",
                path.display()
            ))
        })?;
        Self::parse_toml(&raw)
    }

    /// Loads configuration from `~/.koi/config.toml` (or validated defaults when absent).
    pub fn load_default() -> KoiResult<Self> {
        let path = Self::default_config_path()?;
        Self::load_from_path(&path)
    }

    /// Parses TOML config text, validates all security invariants, and normalizes `[origins]`.
    pub fn parse_toml(raw: &str) -> KoiResult<Self> {
        let mut cfg: Self = toml::from_str(raw)
            .map_err(|e| KoiError::InvalidInput(format!("invalid config.toml: {e}")))?;
        cfg.validate_and_normalize()?;
        Ok(cfg)
    }

    /// Validates all security & schema invariants and normalizes `[origins]` in place.
    pub fn validate_and_normalize(&mut self) -> KoiResult<()> {
        validate_node_id(&self.node_id)?;

        if self.node_name.is_empty() || self.node_name.len() > 120 {
            return Err(KoiError::InvalidInput(
                "node_name must be between 1 and 120 characters".to_string(),
            ));
        }

        if !is_loopback_host(&self.agent_host) {
            return Err(KoiError::InvalidInput(format!(
                "agent_host '{}' must be a loopback IP address (127.0.0.1 or ::1)",
                self.agent_host
            )));
        }

        if self.agent_port == 0 || self.owner_port == 0 {
            return Err(KoiError::InvalidInput(
                "agent_port and owner_port must be non-zero".to_string(),
            ));
        }

        if self.owner_host.parse::<std::net::IpAddr>().is_err() {
            return Err(KoiError::InvalidInput(format!(
                "owner_host '{}' must be a valid IP address",
                self.owner_host
            )));
        }

        // Validate every CIDR strictly (rejects 0.0.0.0/0, ::/0, non-canonical host bits, IPv4-mapped IPv6).
        for cidr in &self.owner_allowed_cidrs {
            validate_canonical_cidr(cidr)?;
        }

        if !is_loopback_host(&self.owner_host) && self.owner_allowed_cidrs.is_empty() {
            return Err(KoiError::InvalidInput(
                "non-loopback owner_host requires explicit owner_allowed_cidrs".to_string(),
            ));
        }

        if self.mtls_only && self.owner_client_ca_cert_path.is_none() {
            return Err(KoiError::InvalidInput(
                "mtls_only requires owner_client_ca_cert_path".to_string(),
            ));
        }

        if self.keeper_consumer_id.is_empty()
            || self.keeper_consumer_id.len() > 128
            || self.keeper_consumer_id.contains('\0')
        {
            return Err(KoiError::InvalidInput(
                "keeper_consumer_id must be 1..=128 non-NUL characters".to_string(),
            ));
        }

        validate_scrcpy_version(&self.scrcpy_server_version)?;

        if self.max_media_push_bytes == 0 {
            return Err(KoiError::InvalidInput(
                "max_media_push_bytes must be >= 1".to_string(),
            ));
        }

        if self.max_sessions == 0 {
            return Err(KoiError::InvalidInput(
                "max_sessions must be >= 1".to_string(),
            ));
        }

        // Normalize and validate `[origins]` to canonical WHATWG `https://host[:port]`.
        let mut normalized = BTreeMap::new();
        for (pkg, raw_origin) in &self.origins {
            if pkg.is_empty()
                || pkg.len() > 255
                || !pkg.bytes().all(|b| (0x21..=0x7e).contains(&b))
                || pkg.split('.').any(str::is_empty)
            {
                return Err(KoiError::InvalidInput(format!(
                    "invalid package key '{pkg}' in [origins]"
                )));
            }
            let canon = normalize_https_origin(raw_origin)?;
            normalized.insert(pkg.clone(), canon);
        }
        self.origins = normalized;

        Ok(())
    }

    /// Parses and returns all validated `owner_allowed_cidrs` as [`IpNet`] values.
    pub fn parsed_owner_allowed_cidrs(&self) -> KoiResult<Vec<IpNet>> {
        self.owner_allowed_cidrs
            .iter()
            .map(|c| validate_canonical_cidr(c))
            .collect()
    }

    /// Builds an [`OriginMapper`] merging built-in mappings with this config's `[origins]`.
    pub fn build_origin_mapper(&self) -> KoiResult<OriginMapper> {
        OriginMapper::new(&self.origins)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        let mut cfg = KoiConfig::default();
        assert!(cfg.validate_and_normalize().is_ok());
        assert_eq!(cfg.agent_host, "127.0.0.1");
        assert_eq!(cfg.agent_port, 17422);
        assert_eq!(cfg.owner_host, "127.0.0.1");
        assert_eq!(cfg.owner_port, 17423);
    }

    #[test]
    fn rejects_non_loopback_agent_host() {
        let err = KoiConfig::parse_toml(r#"agent_host = "0.0.0.0""#).unwrap_err();
        assert_eq!(err.error_code(), "invalid_input");

        let err2 = KoiConfig::parse_toml(r#"agent_host = "192.0.2.10""#).unwrap_err();
        assert_eq!(err2.error_code(), "invalid_input");

        assert!(KoiConfig::parse_toml(r#"agent_host = "::1""#).is_ok());
    }

    #[test]
    fn non_loopback_owner_host_requires_explicit_non_wildcard_cidrs() {
        assert!(KoiConfig::parse_toml(r#"owner_host = "0.0.0.0""#).is_err());
        assert!(KoiConfig::parse_toml(
            r#"
                owner_host = "0.0.0.0"
                owner_allowed_cidrs = ["0.0.0.0/0"]
                "#
        )
        .is_err());
        assert!(KoiConfig::parse_toml(
            r#"
                owner_host = "::"
                owner_allowed_cidrs = ["::/0"]
                "#
        )
        .is_err());
        assert!(KoiConfig::parse_toml(
            r#"
                owner_host = "192.0.2.10"
                owner_allowed_cidrs = ["192.0.2.0/24", "127.0.0.0/8"]
                "#
        )
        .is_ok());
    }

    #[test]
    fn validates_node_id_scrcpy_version_and_normalizes_origins() {
        let cfg = KoiConfig::parse_toml(
            r#"
            node_id = "worker_01.main-a"
            scrcpy_server_version = "5.2.1"

            [origins]
            "com.example.app" = "HTTPS://Login.Example.COM:443/"
            "com.example.port" = "https://Api.Example.ORG:8443/"
            "#,
        )
        .unwrap();

        assert_eq!(
            cfg.origins.get("com.example.app").map(String::as_str),
            Some("https://login.example.com")
        );
        assert_eq!(
            cfg.origins.get("com.example.port").map(String::as_str),
            Some("https://api.example.org:8443")
        );

        assert!(KoiConfig::parse_toml(r#"node_id = "bad/id""#).is_err());
        assert!(KoiConfig::parse_toml(r#"scrcpy_server_version = "5.2;id""#).is_err());
        assert!(KoiConfig::parse_toml(
            r#"
                [origins]
                "com.example.bad" = "http://insecure.example.com"
                "#
        )
        .is_err());
        assert!(KoiConfig::parse_toml(
            r#"
                [origins]
                "com.example.bad" = "https://example.com/with/path"
                "#
        )
        .is_err());
    }

    #[test]
    fn loads_missing_file_as_defaults_and_existing_file_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist.toml");
        let default_cfg = KoiConfig::load_from_path(&missing).unwrap();
        assert_eq!(default_cfg.owner_port, 17423);

        let present = dir.path().join("config.toml");
        std::fs::write(&present, "node_id = \"custom-node\"\nowner_port = 17500\n").unwrap();
        let loaded = KoiConfig::load_from_path(&present).unwrap();
        assert_eq!(loaded.node_id, "custom-node");
        assert_eq!(loaded.owner_port, 17500);
    }
}
