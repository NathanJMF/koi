//! Shared input validators and POSIX shell quoting helpers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

use ipnet::IpNet;
use regex::Regex;
use url::{Host, Url};

use crate::error::{KoiError, KoiResult};

/// Allowed media file extensions for `phone_push_media` (lowercase, without leading dot).
pub const ALLOWED_MEDIA_EXTENSIONS: &[&str] = &[
    "mp4", "mov", "webm", "mkv", "jpg", "jpeg", "png", "webp", "gif", "mp3", "m4a", "wav",
];

fn adb_serial_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9._:-]{1,128}$").expect("valid regex"))
}

fn android_package_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$").expect("valid regex")
    })
}

fn media_filename_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$").expect("valid regex"))
}

fn node_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9._-]{1,64}$").expect("valid regex"))
}

fn session_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9_-]{1,128}$").expect("valid regex"))
}

fn scrcpy_version_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9]+(\.[0-9]+)*$").expect("valid regex"))
}

fn owner_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^fown_[0-9a-f]{64}$").expect("valid regex"))
}

fn agent_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^ftk_[0-9a-f]{64}$").expect("valid regex"))
}

fn portal_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^koi_ptk_[0-9a-f]{64}$").expect("valid regex"))
}

fn secret_ref_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^kpref_[0-9a-f]{64}$").expect("valid regex"))
}

/// Validates an ADB device serial (`^[a-zA-Z0-9._:-]{1,128}$`, no leading `-`).
pub fn validate_adb_serial(serial: &str) -> KoiResult<()> {
    if serial.is_empty() || serial.starts_with('-') || !adb_serial_re().is_match(serial) {
        return Err(KoiError::InvalidInput(
            "invalid ADB serial: must match ^[a-zA-Z0-9._:-]{1,128}$ without leading '-'"
                .to_string(),
        ));
    }
    Ok(())
}

/// Validates an Android package name (`^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$`, max 255 chars).
pub fn validate_android_package(package: &str) -> KoiResult<()> {
    if package.is_empty() || package.len() > 255 || !android_package_re().is_match(package) {
        return Err(KoiError::InvalidInput(
            "invalid Android package name".to_string(),
        ));
    }
    Ok(())
}

/// Validates a node identifier (`^[a-zA-Z0-9._-]{1,64}$`).
pub fn validate_node_id(node_id: &str) -> KoiResult<()> {
    if !node_id_re().is_match(node_id) {
        return Err(KoiError::InvalidInput(
            "node_id must match ^[a-zA-Z0-9._-]{1,64}$".to_string(),
        ));
    }
    Ok(())
}

/// Validates a Fish/Koi session identifier (`^[a-zA-Z0-9_-]{1,128}$`).
pub fn validate_session_id(session_id: &str) -> KoiResult<()> {
    if !session_id_re().is_match(session_id) {
        return Err(KoiError::InvalidInput(
            "sessionId must match ^[a-zA-Z0-9_-]{1,128}$".to_string(),
        ));
    }
    Ok(())
}

/// Validates a `scrcpy-server` version string (`^[0-9]+(\.[0-9]+)*$`).
pub fn validate_scrcpy_version(version: &str) -> KoiResult<()> {
    if !scrcpy_version_re().is_match(version) {
        return Err(KoiError::InvalidInput(
            "scrcpy_server_version must match ^[0-9]+(\\.[0-9]+)*$".to_string(),
        ));
    }
    Ok(())
}

/// Returns `true` if `token` matches `^fown_[0-9a-f]{64}$`.
pub fn is_valid_owner_token(token: &str) -> bool {
    owner_token_re().is_match(token)
}

/// Returns `true` if `token` matches `^ftk_[0-9a-f]{64}$`.
pub fn is_valid_agent_token(token: &str) -> bool {
    agent_token_re().is_match(token)
}

/// Returns `true` if `token` matches `^koi_ptk_[0-9a-f]{64}$`.
pub fn is_valid_portal_token(token: &str) -> bool {
    portal_token_re().is_match(token)
}

/// Returns `true` if `secret_ref` matches `^kpref_[0-9a-f]{64}$`.
pub fn is_valid_secret_ref(secret_ref: &str) -> bool {
    secret_ref_re().is_match(secret_ref)
}

/// Validates a sanitized remote media filename (`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`, no `..`).
pub fn validate_media_filename(name: &str) -> KoiResult<()> {
    if !media_filename_re().is_match(name) || name.contains("..") {
        return Err(KoiError::InvalidInput(
            "media filename must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$ without '..'".to_string(),
        ));
    }
    Ok(())
}

/// Validates that a media filename carries an allowlisted extension.
pub fn validate_media_extension(filename: &str) -> KoiResult<()> {
    let ext = filename
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .ok_or_else(|| KoiError::InvalidInput("media file must have an extension".to_string()))?;
    if !ALLOWED_MEDIA_EXTENSIONS.contains(&ext.as_str()) {
        return Err(KoiError::InvalidInput(format!(
            "disallowed media extension '.{ext}'"
        )));
    }
    Ok(())
}

/// Checks whether an IPv4 address is loopback, private, link-local, CGNAT, unspecified, broadcast, or multicast.
pub fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 0b0100_0000;
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || is_cgnat
}

/// Checks whether an IPv6 address is loopback, unspecified, ULA (`fc00::/7`), link-local (`fe80::/10`),
/// multicast, or an IPv4-mapped address pointing to a non-public IPv4 address.
pub fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_non_public_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_ula || is_link_local
}

/// Validates an `http://` or `https://` URL.
///
/// Rejects control characters, surrounding whitespace, unsupported schemes (`javascript:`, `file:`,
/// `data:`, etc.), and—when `allow_lan_targets` is `false`—loopback, private, link-local, ULA,
/// CGNAT, `localhost`, `.local`, and `.home.arpa` hosts.
pub fn validate_http_url(raw: &str, allow_lan_targets: bool) -> KoiResult<Url> {
    if raw.is_empty()
        || raw.len() > 8192
        || raw.trim() != raw
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(KoiError::InvalidInput(
            "URL contains invalid or control characters".to_string(),
        ));
    }

    let parsed =
        Url::parse(raw).map_err(|e| KoiError::InvalidInput(format!("invalid URL: {e}")))?;

    match parsed.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(KoiError::InvalidInput(format!(
                "disallowed URL scheme '{scheme}': only http:// and https:// are permitted"
            )));
        }
    }

    let host = parsed
        .host()
        .ok_or_else(|| KoiError::InvalidInput("URL must contain a valid host".to_string()))?;

    if !allow_lan_targets {
        match host {
            Host::Ipv4(ip) => {
                if is_non_public_ipv4(ip) {
                    return Err(KoiError::Forbidden(
                        "private or loopback target requires allow_lan_targets scope".to_string(),
                    ));
                }
            }
            Host::Ipv6(ip) => {
                if is_non_public_ipv6(ip) {
                    return Err(KoiError::Forbidden(
                        "private or loopback target requires allow_lan_targets scope".to_string(),
                    ));
                }
            }
            Host::Domain(domain) => {
                let lower = domain.trim_end_matches('.').to_ascii_lowercase();
                if lower == "localhost"
                    || lower.ends_with(".localhost")
                    || lower.ends_with(".local")
                    || lower.ends_with(".home.arpa")
                {
                    return Err(KoiError::Forbidden(
                        "local hostname target requires allow_lan_targets scope".to_string(),
                    ));
                }
                if let Ok(ip) = lower.parse::<IpAddr>() {
                    let blocked = match ip {
                        IpAddr::V4(v4) => is_non_public_ipv4(v4),
                        IpAddr::V6(v6) => is_non_public_ipv6(v6),
                    };
                    if blocked {
                        return Err(KoiError::Forbidden(
                            "private or loopback target requires allow_lan_targets scope"
                                .to_string(),
                        ));
                    }
                }
            }
        }
    }

    Ok(parsed)
}

/// Validates a navigation URL (`about:blank`, `http://`, or `https://`).
pub fn validate_navigation_url(raw: &str, allow_lan_targets: bool) -> KoiResult<()> {
    if raw == "about:blank" {
        return Ok(());
    }
    validate_http_url(raw, allow_lan_targets)?;
    Ok(())
}

/// Validates a canonical CIDR block for `owner_allowed_cidrs`.
///
/// Rejects wildcards (`0.0.0.0/0`, `::/0`), non-canonical host bits (`192.0.2.1/24`),
/// IPv4-mapped IPv6 ranges (`::ffff:0:0/96`), and malformed strings.
pub fn validate_canonical_cidr(raw: &str) -> KoiResult<IpNet> {
    if raw.trim() != raw || !raw.contains('/') {
        return Err(KoiError::InvalidInput(format!("invalid CIDR: {raw}")));
    }
    let net: IpNet = raw
        .parse()
        .map_err(|_| KoiError::InvalidInput(format!("invalid CIDR: {raw}")))?;

    if net.prefix_len() == 0 {
        return Err(KoiError::InvalidInput(format!(
            "wildcard CIDR '{raw}' is forbidden"
        )));
    }
    if net.network() != net.addr() {
        return Err(KoiError::InvalidInput(format!(
            "CIDR '{raw}' must use canonical network address '{}'",
            net.trunc()
        )));
    }
    if let IpNet::V6(v6_net) = net {
        if v6_net.addr().to_ipv4_mapped().is_some() {
            return Err(KoiError::InvalidInput(format!(
                "IPv4-mapped IPv6 CIDR '{raw}' is forbidden"
            )));
        }
    }
    Ok(net)
}

/// Returns `true` if `host` parses as a loopback IP address (`127.0.0.0/8` or `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    host.parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// POSIX single-quotes `arg` for safe inclusion in an Android `/system/bin/sh` command.
///
/// Rejects NUL (`\0`), CR (`\r`), and LF (`\n`), and escapes `'` as `'\''`.
pub fn posix_single_quote(arg: &str) -> KoiResult<String> {
    if arg.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(KoiError::InvalidInput(
            "shell argument cannot contain NUL, CR, or LF bytes".to_string(),
        ));
    }
    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    Ok(quoted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adb_serial_validation_blocks_injection_and_leading_dash() {
        for good in [
            "emulator-5554",
            "127.0.0.1:5555",
            "R5CR12345AB",
            "usb_device.1:2-3",
        ] {
            assert!(validate_adb_serial(good).is_ok(), "expected valid: {good}");
        }

        for bad in [
            "",
            "-s",
            "-e",
            "--version",
            "abc;rm -rf /",
            "abc$(id)",
            "abc`id`",
            "abc|cat",
            "abc&id",
            "abc\nid",
            "abc\0id",
            "abc def",
            &"a".repeat(129),
        ] {
            assert!(
                validate_adb_serial(bad).is_err(),
                "expected invalid: {bad:?}"
            );
        }
    }

    #[test]
    fn android_package_validation() {
        for good in [
            "dev.koi.portal",
            "com.zhiliaoapp.musically",
            "com.example.app_2",
            "A1.B2_3",
        ] {
            assert!(
                validate_android_package(good).is_ok(),
                "expected valid: {good}"
            );
        }

        for bad in [
            "",
            "single",
            "1com.example",
            "com..example",
            "com.example.",
            ".com.example",
            "com.example;id",
            "com.example$(id)",
            "com.example`id`",
            "com.example-dash",
            "com.example/act",
        ] {
            assert!(
                validate_android_package(bad).is_err(),
                "expected invalid: {bad:?}"
            );
        }
    }

    #[test]
    fn http_url_validation_and_lan_policy() {
        assert!(validate_http_url("https://www.example.com/path?a=1", false).is_ok());
        assert!(validate_http_url("http://93.184.216.34/test", false).is_ok());

        for bad_scheme in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,hi",
            "ftp://example.com/",
            "https://example.com/\nfoo",
            " https://example.com/",
        ] {
            assert!(
                validate_http_url(bad_scheme, true).is_err(),
                "expected scheme rejection: {bad_scheme:?}"
            );
        }

        let mut lan_urls: Vec<String> = vec![
            "http://127.0.0.1:8080/".to_string(),
            "http://[::1]:8080/".to_string(),
            "https://169.254.1.1/".to_string(),
            "http://localhost:3000/".to_string(),
            "https://printer.local/".to_string(),
            "https://[fc00::1]/".to_string(),
            "https://[fe80::1]/".to_string(),
            "https://[::ffff:127.0.0.1]/".to_string(),
        ];
        // Construct RFC 1918 & CGNAT test targets programmatically to keep the repo free of private IP literals.
        for ip in [
            Ipv4Addr::new(10, 0, 0, 5),
            Ipv4Addr::new(172, 16, 0, 5),
            Ipv4Addr::new(192, 168, 250, 2),
            Ipv4Addr::new(100, 64, 0, 5),
        ] {
            lan_urls.push(format!("https://{ip}/"));
        }

        for lan_url in &lan_urls {
            assert!(
                validate_http_url(lan_url, false).is_err(),
                "expected LAN blocked: {lan_url}"
            );
            assert!(
                validate_http_url(lan_url, true).is_ok(),
                "expected LAN allowed when opted-in: {lan_url}"
            );
        }
    }

    #[test]
    fn media_filename_and_extension_validation() {
        assert!(validate_media_filename("clip_01-final.mp4").is_ok());
        assert!(validate_media_extension("clip_01-final.MP4").is_ok());
        assert!(validate_media_extension("photo.webp").is_ok());

        for bad in [
            "",
            ".hidden.mp4",
            "-dash.mp4",
            "../escape.mp4",
            "a/b.mp4",
            "a\\b.mp4",
            "a;id.mp4",
            "a$(id).mp4",
            "a b.mp4",
            &format!("{}.mp4", "a".repeat(126)),
        ] {
            assert!(
                validate_media_filename(bad).is_err(),
                "expected invalid filename: {bad:?}"
            );
        }

        assert!(validate_media_extension("script.sh").is_err());
        assert!(validate_media_extension("payload.apk").is_err());
        assert!(validate_media_extension("noext").is_err());
    }

    #[test]
    fn posix_single_quote_neutralizes_metacharacters_and_rejects_control_breaks() {
        assert_eq!(posix_single_quote("hello").unwrap(), "'hello'");
        assert_eq!(
            posix_single_quote("$(rm -rf /); & | `id`").unwrap(),
            "'$(rm -rf /); & | `id`'"
        );
        assert_eq!(posix_single_quote("a'b'c").unwrap(), "'a'\\''b'\\''c'");
        assert!(posix_single_quote("bad\0arg").is_err());
        assert!(posix_single_quote("bad\narg").is_err());
        assert!(posix_single_quote("bad\rarg").is_err());
    }

    #[test]
    fn canonical_cidr_validation_matches_fish_vectors() {
        for valid in [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "198.51.100.0/24",
            "100.64.0.0/10",
            "192.0.2.10/32",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
            "2001:db8::/32",
        ] {
            assert!(
                validate_canonical_cidr(valid).is_ok(),
                "expected valid: {valid}"
            );
        }

        for invalid in [
            "0.0.0.0/0",
            "::/0",
            "203.0.113.1/24",
            "fe80::1/10",
            "fc00::1/7",
            "::ffff:198.51.100.0/120",
            "10.0.0.1",
            "10.0.0.0/33",
            "::1/129",
            "*",
        ] {
            assert!(
                validate_canonical_cidr(invalid).is_err(),
                "expected invalid: {invalid}"
            );
        }
    }
}
