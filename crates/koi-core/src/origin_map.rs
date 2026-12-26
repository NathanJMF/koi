//! Deterministic Android package name to Keeper-compatible canonical HTTPS origin mapper.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;

use sha2::{Digest, Sha256};

use crate::error::{KoiError, KoiResult};

/// Built-in authoritative package-to-HTTPS-origin mappings.
pub const BUILTIN_ORIGINS: &[(&str, &str)] = &[
    ("com.zhiliaoapp.musically", "https://www.tiktok.com"),
    ("com.ss.android.ugc.trill", "https://www.tiktok.com"),
    ("com.instagram.android", "https://www.instagram.com"),
    ("com.google.android.youtube", "https://accounts.google.com"),
    (
        "com.google.android.apps.youtube.creator",
        "https://accounts.google.com",
    ),
    ("com.twitter.android", "https://x.com"),
    ("com.reddit.frontpage", "https://www.reddit.com"),
    ("com.discord", "https://discord.com"),
];

const FALLBACK_SUFFIX: &str = ".android.invalid";
const MAX_DNS_LABEL_LEN: usize = 63;
const MAX_DNS_HOST_LEN: usize = 253;

/// Validates a DNS or IPv4 host string using Keeper `v0.5.0` `origin.rs` rules
/// plus RFC 1035 label (`<= 63`) and hostname (`<= 253`) bounds.
///
/// Every `.`-separated label must be non-empty, `<= 63` bytes, start and end with
/// ASCII alphanumeric (`[a-zA-Z0-9]`), and contain only `[a-zA-Z0-9-]`.
/// Underscores (`_`) and empty labels are strictly rejected.
pub fn is_valid_keeper_dns_host(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_DNS_HOST_LEN {
        return false;
    }
    host.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= MAX_DNS_LABEL_LEN
            && bytes[0].is_ascii_alphanumeric()
            && bytes[bytes.len() - 1].is_ascii_alphanumeric()
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    })
}

/// Validates and normalizes an HTTPS origin string to canonical WHATWG format
/// (`https://host[:port]`, lowercase host, stripping default `:443` and trailing `/`).
///
/// Rejects non-HTTPS schemes, userinfo (`@`), percent-encoding in authority (`%`),
/// queries (`?`), fragments (`#`), backslashes (`\`), non-root paths, control/whitespace
/// bytes, invalid ports (`0` or `> 65535`), and hosts failing [`is_valid_keeper_dns_host`].
pub fn normalize_https_origin(raw: &str) -> KoiResult<String> {
    if raw.is_empty() || raw.len() > 2048 || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(KoiError::InvalidInput(
            "origin must be printable non-whitespace ASCII (1..=2048 bytes)".to_string(),
        ));
    }
    if raw.contains('?') || raw.contains('#') || raw.contains('\\') {
        return Err(KoiError::InvalidInput(
            "origin cannot contain query, fragment, or backslash characters".to_string(),
        ));
    }

    let (scheme_str, after_scheme) = raw
        .split_once("://")
        .ok_or_else(|| KoiError::InvalidInput("origin must begin with https://".to_string()))?;
    if !scheme_str.eq_ignore_ascii_case("https") {
        return Err(KoiError::InvalidInput(
            "origin must use https:// scheme".to_string(),
        ));
    }

    let (netloc, raw_path) = match after_scheme.find('/') {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, ""),
    };
    if !raw_path.is_empty() && raw_path != "/" {
        return Err(KoiError::InvalidInput(
            "origin cannot contain a non-root path".to_string(),
        ));
    }
    if netloc.is_empty() {
        return Err(KoiError::InvalidInput(
            "origin authority cannot be empty".to_string(),
        ));
    }
    if netloc.contains('@') || netloc.contains('%') {
        return Err(KoiError::InvalidInput(
            "origin cannot contain userinfo or percent-encoded authority".to_string(),
        ));
    }

    let (normalized_host, port_opt, is_ipv6) = if let Some(rest) = netloc.strip_prefix('[') {
        let (addr_part, after_bracket) = rest
            .split_once(']')
            .ok_or_else(|| KoiError::InvalidInput("unclosed IPv6 bracket in origin".to_string()))?;
        if addr_part.is_empty()
            || !addr_part
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(KoiError::InvalidInput(
                "invalid IPv6 address in origin".to_string(),
            ));
        }
        let port = if after_bracket.is_empty() {
            None
        } else if let Some(port_str) = after_bracket.strip_prefix(':') {
            Some(parse_port(port_str)?)
        } else {
            return Err(KoiError::InvalidInput(
                "invalid authority trailing bytes after IPv6 bracket".to_string(),
            ));
        };
        let ip: Ipv6Addr = addr_part
            .parse()
            .map_err(|_| KoiError::InvalidInput("invalid IPv6 address in origin".to_string()))?;
        (ip.to_string(), port, true)
    } else {
        let (host_part, port) = match netloc.split_once(':') {
            Some((h, port_str)) => (h, Some(parse_port(port_str)?)),
            None => (netloc, None),
        };
        if !is_valid_keeper_dns_host(host_part) {
            return Err(KoiError::InvalidInput(format!(
                "origin host '{host_part}' is not a valid Keeper DNS host"
            )));
        }
        (host_part.to_ascii_lowercase(), port, false)
    };

    let authority_host = if is_ipv6 {
        format!("[{normalized_host}]")
    } else {
        normalized_host
    };

    match port_opt {
        None | Some(443) => Ok(format!("https://{authority_host}")),
        Some(port) => Ok(format!("https://{authority_host}:{port}")),
    }
}

fn parse_port(port_str: &str) -> KoiResult<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(KoiError::InvalidInput("invalid port in origin".to_string()));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| KoiError::InvalidInput("port out of range in origin".to_string()))?;
    if port == 0 {
        return Err(KoiError::InvalidInput(
            "port 0 is forbidden in origin".to_string(),
        ));
    }
    Ok(port)
}

fn sha256_hex_prefix(input: &str, hex_chars: usize) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let full = hex::encode(digest);
    full[..hex_chars].to_string()
}

fn encode_segment_case_preserving(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len() + 8);
    for b in segment.bytes() {
        match b {
            b'a'..=b'z' | b'0'..=b'9' => out.push(b as char),
            b'-' => out.push_str("-h-"),
            b'_' => out.push_str("-u-"),
            b'$' => out.push_str("-d-"),
            other => {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "-x{other:02x}-");
            }
        }
    }
    out
}

/// Computes the deterministic, bijective (injective below truncation length), Keeper-DNS-safe
/// fallback origin `https://<encoded>.android.invalid` for an arbitrary Android package name.
pub fn fallback_origin_for_package(package: &str) -> KoiResult<String> {
    if package.is_empty()
        || package.len() > 255
        || !package.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(KoiError::InvalidInput(
            "package name must be printable non-whitespace ASCII (1..=255 bytes)".to_string(),
        ));
    }

    let mut labels = Vec::new();
    for raw_seg in package.split('.') {
        if raw_seg.is_empty() {
            return Err(KoiError::InvalidInput(
                "package name cannot contain empty dot-separated segments".to_string(),
            ));
        }
        let encoded = encode_segment_case_preserving(raw_seg);
        let wrapped = format!("p{encoded}p");
        let label = if wrapped.len() <= MAX_DNS_LABEL_LEN {
            wrapped
        } else {
            // Structurally disjoint from `p...p`: starts & ends with `t`, exact length 63:
            // 1 ('t') + 35 (encoded prefix) + 2 ("-z") + 24 (96-bit SHA-256 hex) + 1 ('t') = 63.
            let prefix = &encoded[..35];
            let hash24 = sha256_hex_prefix(raw_seg, 24);
            format!("t{prefix}-z{hash24}t")
        };
        debug_assert!(label.len() <= MAX_DNS_LABEL_LEN);
        labels.push(label);
    }

    let candidate_host = format!("{}{}", labels.join("."), FALLBACK_SUFFIX);
    let final_host = if candidate_host.len() <= MAX_DNS_HOST_LEN {
        candidate_host
    } else {
        // Structurally disjoint from both `p...p` and `t...t`.
        let hash32 = sha256_hex_prefix(package, 32);
        format!("q-{hash32}{FALLBACK_SUFFIX}")
    };

    debug_assert!(is_valid_keeper_dns_host(&final_host));
    Ok(format!("https://{final_host}"))
}

/// Maps Android package names to canonical Keeper-compatible HTTPS origins.
#[derive(Debug, Clone)]
pub struct OriginMapper {
    entries: BTreeMap<String, String>,
}

impl Default for OriginMapper {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl OriginMapper {
    /// Creates an [`OriginMapper`] containing only the built-in social/app mappings.
    pub fn with_defaults() -> Self {
        let mut entries = BTreeMap::new();
        for &(pkg, origin) in BUILTIN_ORIGINS {
            entries.insert(pkg.to_string(), origin.to_string());
        }
        Self { entries }
    }

    /// Creates an [`OriginMapper`] starting from built-ins and applying validated, normalized
    /// `[origins]` overrides from `config.toml`.
    pub fn new(overrides: &BTreeMap<String, String>) -> KoiResult<Self> {
        let mut mapper = Self::with_defaults();
        for (pkg, raw_origin) in overrides {
            if pkg.is_empty()
                || pkg.len() > 255
                || !pkg.bytes().all(|b| (0x21..=0x7e).contains(&b))
                || pkg.split('.').any(str::is_empty)
            {
                return Err(KoiError::InvalidInput(format!(
                    "invalid package name in [origins]: '{pkg}'"
                )));
            }
            let normalized = normalize_https_origin(raw_origin)?;
            mapper.entries.insert(pkg.clone(), normalized);
        }
        Ok(mapper)
    }

    /// Resolves `package` to its canonical WHATWG HTTPS origin (`https://host[:port]`).
    pub fn map_package(&self, package: &str) -> KoiResult<String> {
        if let Some(mapped) = self.entries.get(package) {
            return Ok(mapped.clone());
        }
        fallback_origin_for_package(package)
    }

    /// Returns the explicit mapping table (built-ins merged with config overrides).
    pub fn explicit_mappings(&self) -> &BTreeMap<String, String> {
        &self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_host(origin: &str) -> &str {
        origin
            .strip_prefix("https://")
            .expect("origin must start with https://")
    }

    #[test]
    fn builtin_mappings_resolve_canonically() {
        let mapper = OriginMapper::with_defaults();
        assert_eq!(
            mapper.map_package("com.zhiliaoapp.musically").unwrap(),
            "https://www.tiktok.com"
        );
        assert_eq!(
            mapper.map_package("com.ss.android.ugc.trill").unwrap(),
            "https://www.tiktok.com"
        );
        assert_eq!(
            mapper.map_package("com.instagram.android").unwrap(),
            "https://www.instagram.com"
        );
        assert_eq!(
            mapper.map_package("com.google.android.youtube").unwrap(),
            "https://accounts.google.com"
        );
        assert_eq!(
            mapper
                .map_package("com.google.android.apps.youtube.creator")
                .unwrap(),
            "https://accounts.google.com"
        );
        assert_eq!(
            mapper.map_package("com.twitter.android").unwrap(),
            "https://x.com"
        );
        assert_eq!(
            mapper.map_package("com.reddit.frontpage").unwrap(),
            "https://www.reddit.com"
        );
        assert_eq!(
            mapper.map_package("com.discord").unwrap(),
            "https://discord.com"
        );
    }

    #[test]
    fn config_overrides_normalize_and_override_builtins() {
        let mut overrides = BTreeMap::new();
        overrides.insert(
            "com.discord".to_string(),
            "HTTPS://Canary.Discord.COM:443/".to_string(),
        );
        overrides.insert(
            "com.example.custom".to_string(),
            "https://Auth.Example.ORG:8443/".to_string(),
        );

        let mapper = OriginMapper::new(&overrides).unwrap();
        assert_eq!(
            mapper.map_package("com.discord").unwrap(),
            "https://canary.discord.com"
        );
        assert_eq!(
            mapper.map_package("com.example.custom").unwrap(),
            "https://auth.example.org:8443"
        );
    }

    #[test]
    fn normalize_https_origin_rejects_invalid_inputs() {
        assert_eq!(
            normalize_https_origin("HTTPS://Example.COM:443/").unwrap(),
            "https://example.com"
        );
        assert_eq!(
            normalize_https_origin("https://example.com:8443").unwrap(),
            "https://example.com:8443"
        );
        assert_eq!(
            normalize_https_origin("https://[2001:0db8::1]:443/").unwrap(),
            "https://[2001:db8::1]"
        );
        assert_eq!(
            normalize_https_origin("https://[2001:0db8::1]:8443/").unwrap(),
            "https://[2001:db8::1]:8443"
        );

        for bad in [
            "http://example.com",
            "https://example.com/login",
            "https://example.com/?a=1",
            "https://example.com/#frag",
            "https://user:pass@example.com",
            "https://bad_underscore.example.com",
            "https://-leading.example.com",
            "https://trailing-.example.com",
            "https://example.com:0",
            "https://example.com:99999",
            "https://example.com\\path",
            "https://example.com//",
        ] {
            assert!(
                normalize_https_origin(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn fallback_encoding_preserves_case_and_prevents_collisions() {
        let upper = fallback_origin_for_package("com.example.Bank").unwrap();
        let lower = fallback_origin_for_package("com.example.bank").unwrap();
        assert_ne!(upper, lower);
        assert!(is_valid_keeper_dns_host(extract_host(&upper)));
        assert!(is_valid_keeper_dns_host(extract_host(&lower)));
        assert_eq!(upper, "https://pcomp.pexamplep.p-x42-ankp.android.invalid");
        assert_eq!(lower, "https://pcomp.pexamplep.pbankp.android.invalid");

        // Non-collision between trailing underscore and suffix `0p`.
        let a = fallback_origin_for_package("com.app_").unwrap();
        let b = fallback_origin_for_package("com.app_0p").unwrap();
        assert_ne!(a, b);
        assert!(is_valid_keeper_dns_host(extract_host(&a)));
        assert!(is_valid_keeper_dns_host(extract_host(&b)));

        // Non-collision between `_` and literal `-u-`.
        let c = fallback_origin_for_package("com.a_b").unwrap();
        let d = fallback_origin_for_package("com.a-u-b").unwrap();
        assert_ne!(c, d);
        assert!(is_valid_keeper_dns_host(extract_host(&c)));
        assert!(is_valid_keeper_dns_host(extract_host(&d)));
    }

    #[test]
    fn fallback_label_63_vs_64_boundary_and_p_vs_t_disjointness() {
        // 61 lowercase chars -> `p` + 61 + `p` = 63 chars (normal `p...p` label)
        let seg_61 = "a".repeat(61);
        let origin_63 = fallback_origin_for_package(&format!("com.{seg_61}")).unwrap();
        let host_63 = extract_host(&origin_63);
        let label_63 = host_63.split('.').nth(1).unwrap();
        assert_eq!(label_63.len(), 63);
        assert!(label_63.starts_with('p') && label_63.ends_with('p'));
        assert!(is_valid_keeper_dns_host(host_63));

        // 62 lowercase chars -> `p` + 62 + `p` = 64 > 63 -> hashed `t<35>-z<24>t` (length 63)
        let seg_62 = "a".repeat(62);
        let origin_64 = fallback_origin_for_package(&format!("com.{seg_62}")).unwrap();
        let host_64 = extract_host(&origin_64);
        let label_64 = host_64.split('.').nth(1).unwrap();
        assert_eq!(label_64.len(), 63);
        assert!(label_64.starts_with('t') && label_64.ends_with('t'));
        assert!(is_valid_keeper_dns_host(host_64));
        assert_ne!(label_63, label_64);

        // Even if a raw segment literally looks like a hashed label, its `p...p` wrapper
        // is structurally disjoint from `t...t`.
        let spoof_raw = label_64.to_string();
        let spoof_origin = fallback_origin_for_package(&format!("com.{spoof_raw}")).unwrap();
        let spoof_host = extract_host(&spoof_origin);
        assert_ne!(spoof_origin, origin_64);
        assert!(is_valid_keeper_dns_host(spoof_host));
    }

    #[test]
    fn fallback_collapses_hostnames_over_253_chars_to_q_hash() {
        let seg = "a".repeat(50);
        let long_pkg = format!("{seg}.{seg}.{seg}.{seg}.{seg}");
        assert!(long_pkg.len() <= 255);
        let origin = fallback_origin_for_package(&long_pkg).unwrap();
        let host = extract_host(&origin);
        assert!(host.starts_with("q-"));
        assert!(host.ends_with(".android.invalid"));
        assert!(host.len() <= 253);
        assert!(is_valid_keeper_dns_host(host));
        assert_eq!(normalize_https_origin(&origin).unwrap(), origin);
    }
}
