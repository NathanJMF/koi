//! Configuration resolution for `koi` CLI (Agent Plane and Owner Plane).
//!
//! Resolution order:
//! 1. Explicit CLI flag overrides
//! 2. Environment variables (`KOI_AGENT_URL`, `KOI_AGENT_TOKEN`, `KOI_OWNER_URL`,
//!    `KOI_OWNER_TOKEN`, `KOI_OWNER_CERT_SHA256`)
//! 3. `~/.koi/runtime.json`, `~/.koi/agent-token`, and `~/.koi/owner-token`

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use koi_core::KoiConfig;

/// Default loopback Agent Plane URL.
pub const DEFAULT_KOI_AGENT_URL: &str = "http://127.0.0.1:17422";
/// Default loopback Owner Plane URL.
pub const DEFAULT_KOI_OWNER_URL: &str = "https://127.0.0.1:17423";

/// Discovery metadata persisted by `koi-runtime` to `~/.koi/runtime.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeDiscoveryInfo {
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub node_name: Option<String>,
    #[serde(default)]
    pub owner_url: Option<String>,
    #[serde(default)]
    pub agent_url: Option<String>,
    #[serde(default)]
    pub cert_sha256: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
}

/// Resolved connection settings for Agent Plane HTTP / MCP calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCliConfig {
    pub url: String,
    pub token: String,
}

/// Resolved connection settings for pinned TLS 1.3 Owner Plane admin calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerCliConfig {
    pub url: String,
    pub token: String,
    pub cert_sha256: String,
    pub node_id: Option<String>,
    pub node_name: Option<String>,
    pub owner_token_path: PathBuf,
}

/// Overrides passed from CLI flags when resolving Agent Plane config.
#[derive(Debug, Clone, Default)]
pub struct AgentConfigOverrides {
    pub url: Option<String>,
    pub token: Option<String>,
}

/// Overrides passed from CLI flags when resolving Owner Plane config.
#[derive(Debug, Clone, Default)]
pub struct OwnerConfigOverrides {
    pub url: Option<String>,
    pub token: Option<String>,
    pub cert_sha256: Option<String>,
}

/// Returns the default Koi state directory (`~/.koi`).
pub fn default_koi_dir() -> Result<PathBuf> {
    KoiConfig::default_data_dir().map_err(|e| anyhow!("{e}"))
}

/// Validates and normalizes an Agent Plane URL (`http://...`, no embedded credentials, no trailing slash).
pub fn normalize_agent_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !trimmed.starts_with("http://") {
        bail!("Invalid KOI_AGENT_URL \"{raw}\": Agent Plane requires loopback http:// URL");
    }
    let after_scheme = &trimmed["http://".len()..];
    if after_scheme.is_empty()
        || after_scheme.contains('@')
        || after_scheme.contains(char::is_whitespace)
    {
        bail!("Invalid KOI_AGENT_URL \"{raw}\": malformed authority or embedded credentials");
    }
    Ok(trimmed.to_string())
}

/// Validates and normalizes an Owner Plane URL (`https://...`, no embedded credentials, no trailing slash).
pub fn normalize_owner_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !trimmed.starts_with("https://") {
        bail!("Invalid KOI_OWNER_URL \"{raw}\": Owner Plane requires https:// (mandatory TLS 1.3)");
    }
    let after_scheme = &trimmed["https://".len()..];
    if after_scheme.is_empty()
        || after_scheme.contains('@')
        || after_scheme.contains(char::is_whitespace)
    {
        bail!("Invalid KOI_OWNER_URL \"{raw}\": malformed authority or embedded credentials");
    }
    Ok(trimmed.to_string())
}

/// Validates and normalizes a 64-hex SHA-256 certificate fingerprint (stripping optional colons).
pub fn normalize_sha256_hex(raw: &str) -> Result<String> {
    let normalized: String = raw
        .trim()
        .chars()
        .filter(|c| *c != ':')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if normalized.len() != 64
        || !normalized
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!(
            "Invalid SHA-256 certificate fingerprint \"{raw}\": expected 64 hexadecimal characters"
        );
    }
    Ok(normalized)
}

/// Decodes a validated 64-hex SHA-256 fingerprint into 32 raw bytes.
pub fn decode_sha256_hex(hex_str: &str) -> Result<[u8; 32]> {
    let norm = normalize_sha256_hex(hex_str)?;
    let mut out = [0u8; 32];
    let bytes = norm.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex byte"),
    }
}

/// Reads a sensitive file while rejecting symlinks and (on Unix) group/world-accessible modes.
fn read_sensitive_file(path: &Path) -> Result<Option<String>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("failed to stat '{}'", path.display())),
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        bail!(
            "refusing to read '{}': expected a regular file (symlinks rejected)",
            path.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if (mode & 0o077) != 0 {
            bail!(
                "refusing to read '{}': file permissions are too broad (run chmod 600)",
                path.display()
            );
        }
    }

    let content =
        fs::read_to_string(path).with_context(|| format!("failed to read '{}'", path.display()))?;
    Ok(Some(content))
}

/// Reads and parses `~/.koi/runtime.json` if present.
pub fn read_runtime_discovery(path: &Path) -> Result<Option<RuntimeDiscoveryInfo>> {
    let Some(raw) = read_sensitive_file(path)? else {
        return Ok(None);
    };
    let mut info: RuntimeDiscoveryInfo = serde_json::from_str(&raw)
        .with_context(|| format!("invalid JSON in '{}'", path.display()))?;
    if let Some(ref url) = info.agent_url {
        info.agent_url = Some(normalize_agent_url(url)?);
    }
    if let Some(ref url) = info.owner_url {
        info.owner_url = Some(normalize_owner_url(url)?);
    }
    if let Some(ref fp) = info.cert_sha256 {
        info.cert_sha256 = Some(normalize_sha256_hex(fp)?);
    }
    Ok(Some(info))
}

/// Reads a trimmed bearer token from disk if present and non-empty.
pub fn read_token_file(path: &Path) -> Result<Option<String>> {
    let Some(raw) = read_sensitive_file(path)? else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_string()))
    }
}

/// Resolves Agent Plane configuration from overrides, process env, and `~/.koi/*`.
pub fn resolve_agent_config(overrides: &AgentConfigOverrides) -> Result<AgentCliConfig> {
    let koi_dir = default_koi_dir()?;
    let env_map: HashMap<String, String> = std::env::vars().collect();
    resolve_agent_config_with(overrides, &env_map, &koi_dir)
}

/// Pure testable resolver for Agent Plane configuration.
pub fn resolve_agent_config_with(
    overrides: &AgentConfigOverrides,
    env: &HashMap<String, String>,
    koi_dir: &Path,
) -> Result<AgentCliConfig> {
    let runtime_path = koi_dir.join("runtime.json");
    let token_path = koi_dir.join("agent-token");
    let runtime = read_runtime_discovery(&runtime_path)?;

    let raw_url = overrides
        .url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            env.get("KOI_AGENT_URL")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| runtime.as_ref().and_then(|r| r.agent_url.as_deref()))
        .unwrap_or(DEFAULT_KOI_AGENT_URL);
    let url = normalize_agent_url(raw_url)?;

    let token = overrides
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            env.get("KOI_AGENT_TOKEN")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or(read_token_file(&token_path)?)
        .ok_or_else(|| {
            anyhow!(
                "missing Koi Agent bearer token: set KOI_AGENT_TOKEN or ensure '{}' exists",
                token_path.display()
            )
        })?;

    Ok(AgentCliConfig { url, token })
}

/// Resolves Owner Plane configuration from overrides, process env, and `~/.koi/*`.
pub fn resolve_owner_config(overrides: &OwnerConfigOverrides) -> Result<OwnerCliConfig> {
    let koi_dir = default_koi_dir()?;
    let env_map: HashMap<String, String> = std::env::vars().collect();
    resolve_owner_config_with(overrides, &env_map, &koi_dir)
}

/// Pure testable resolver for Owner Plane configuration.
pub fn resolve_owner_config_with(
    overrides: &OwnerConfigOverrides,
    env: &HashMap<String, String>,
    koi_dir: &Path,
) -> Result<OwnerCliConfig> {
    let runtime_path = koi_dir.join("runtime.json");
    let token_path = koi_dir.join("owner-token");
    let runtime = read_runtime_discovery(&runtime_path)?;

    let raw_url = overrides
        .url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            env.get("KOI_OWNER_URL")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| runtime.as_ref().and_then(|r| r.owner_url.as_deref()))
        .unwrap_or(DEFAULT_KOI_OWNER_URL);
    let url = normalize_owner_url(raw_url)?;

    let token = overrides
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            env.get("KOI_OWNER_TOKEN")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or(read_token_file(&token_path)?)
        .ok_or_else(|| {
            anyhow!(
                "missing Koi Owner bearer token: set KOI_OWNER_TOKEN or ensure '{}' exists",
                token_path.display()
            )
        })?;

    let raw_pin = overrides
        .cert_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            env.get("KOI_OWNER_CERT_SHA256")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| runtime.as_ref().and_then(|r| r.cert_sha256.as_deref()))
        .ok_or_else(|| {
            anyhow!(
                "missing Owner TLS certificate pin: set KOI_OWNER_CERT_SHA256 or ensure '{}' contains certSha256",
                runtime_path.display()
            )
        })?;
    let cert_sha256 = normalize_sha256_hex(raw_pin)?;

    Ok(OwnerCliConfig {
        url,
        token,
        cert_sha256,
        node_id: runtime.as_ref().and_then(|r| r.node_id.clone()),
        node_name: runtime.as_ref().and_then(|r| r.node_name.clone()),
        owner_token_path: token_path,
    })
}

fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            if stripped.as_bytes().get(1) == Some(&b':') {
                return PathBuf::from(stripped);
            }
        }
    }
    path
}

fn canonical_display_path(path: &Path) -> PathBuf {
    let abs = fs::canonicalize(path).unwrap_or_else(|_| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        }
    });
    strip_windows_verbatim_prefix(abs)
}

/// Builds a strict Layer 1 `~/.fishtank/nodes.json` entry (zero trailing slash, absolute
/// `tokenFilePath`, `mode: "pinned_sha256"`, `auth.mode: "token_file"`).
pub fn build_fishtank_snippet(cfg: &OwnerCliConfig) -> Value {
    let abs_token_path = canonical_display_path(&cfg.owner_token_path);
    json!({
        "nodeId": cfg.node_id.clone().unwrap_or_else(|| "koi-node-01".to_string()),
        "name": cfg.node_name.clone().unwrap_or_else(|| "Koi Android Node".to_string()),
        "url": cfg.url.trim_end_matches('/'),
        "tls": {
            "mode": "pinned_sha256",
            "leafSha256": cfg.cert_sha256
        },
        "auth": {
            "mode": "token_file",
            "tokenFilePath": abs_token_path.to_string_lossy()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_agent_and_owner_config_from_files_and_env() {
        let dir = std::env::temp_dir().join(format!("koi-cli-cfg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let agent_tok = format!("ftk_{}", "11".repeat(32));
        let owner_tok = format!("fown_{}", "22".repeat(32));
        let cert_fp = "ab".repeat(32);

        fs::write(dir.join("agent-token"), format!("{agent_tok}\n")).unwrap();
        fs::write(dir.join("owner-token"), format!("{owner_tok}\n")).unwrap();
        fs::write(
            dir.join("runtime.json"),
            serde_json::to_string(&json!({
                "nodeId": "koi-test-01",
                "nodeName": "Test Phone Node",
                "agentUrl": "http://127.0.0.1:17422/",
                "ownerUrl": "https://127.0.0.1:17423/",
                "certSha256": cert_fp,
                "pid": 4242
            }))
            .unwrap(),
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in ["agent-token", "owner-token", "runtime.json"] {
                fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o600)).unwrap();
            }
        }

        let empty_env = HashMap::new();
        let ac =
            resolve_agent_config_with(&AgentConfigOverrides::default(), &empty_env, &dir).unwrap();
        assert_eq!(ac.url, "http://127.0.0.1:17422");
        assert_eq!(ac.token, agent_tok);

        let oc =
            resolve_owner_config_with(&OwnerConfigOverrides::default(), &empty_env, &dir).unwrap();
        assert_eq!(oc.url, "https://127.0.0.1:17423");
        assert_eq!(oc.token, owner_tok);
        assert_eq!(oc.cert_sha256, cert_fp);
        assert_eq!(oc.node_id.as_deref(), Some("koi-test-01"));

        // Env overrides file values.
        let mut env = HashMap::new();
        let env_tok = format!("ftk_{}", "99".repeat(32));
        env.insert(
            "KOI_AGENT_URL".to_string(),
            "http://127.0.0.1:18000/".to_string(),
        );
        env.insert("KOI_AGENT_TOKEN".to_string(), env_tok.clone());
        let ac2 = resolve_agent_config_with(&AgentConfigOverrides::default(), &env, &dir).unwrap();
        assert_eq!(ac2.url, "http://127.0.0.1:18000");
        assert_eq!(ac2.token, env_tok);

        // Snippet format matches strict Layer 1 Fishtank schema (and strips Windows \\?\ prefix).
        let snippet = build_fishtank_snippet(&oc);
        assert_eq!(snippet["url"], "https://127.0.0.1:17423");
        assert_eq!(snippet["tls"]["mode"], "pinned_sha256");
        assert_eq!(snippet["tls"]["leafSha256"], cert_fp);
        assert_eq!(snippet["auth"]["mode"], "token_file");
        let token_file_path = snippet["auth"]["tokenFilePath"].as_str().unwrap();
        assert!(token_file_path.contains("owner-token"));
        assert!(!token_file_path.starts_with(r"\\?\"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalizes_sha256_fingerprints_and_rejects_bad_urls() {
        let colon_fp = (0..32).map(|_| "AB").collect::<Vec<_>>().join(":");
        assert_eq!(normalize_sha256_hex(&colon_fp).unwrap(), "ab".repeat(32));
        assert!(normalize_sha256_hex("not-hex").is_err());
        assert!(normalize_owner_url("http://127.0.0.1:17423").is_err());
        assert!(normalize_agent_url("https://127.0.0.1:17422").is_err());
    }
}
