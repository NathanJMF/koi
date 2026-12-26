//! Secret and credential scrubber for logs, activity summaries, and error messages.

use std::sync::{OnceLock, RwLock};

use regex::Regex;
use zeroize::Zeroizing;

/// Replacement placeholder for redacted secrets and tokens.
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

fn token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:kpref|ftk|fown|koi_ptk)_[0-9a-fA-F]{16,128}\b").expect("valid regex")
    })
}

fn bearer_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bBearer[ \t]+[A-Za-z0-9._~+/=-]{8,}").expect("valid regex"))
}

/// Thread-safe secret redactor scrubbing static token patterns (`kpref_`, `ftk_`, `fown_`,
/// `koi_ptk_`, `Bearer ...`) and any dynamically registered secret byte values.
#[derive(Debug, Default)]
pub struct Redactor {
    dynamic_secrets: RwLock<Vec<Zeroizing<Vec<u8>>>>,
}

impl Redactor {
    /// Creates an empty [`Redactor`] with built-in token and Bearer scrubbing rules.
    pub fn new() -> Self {
        Self {
            dynamic_secrets: RwLock::new(Vec::new()),
        }
    }

    /// Registers a secret byte slice so subsequent `scrub` / `scrub_bytes` calls replace it.
    /// Empty slices are ignored. Stored inside `Zeroizing<Vec<u8>>`.
    pub fn register_secret(&self, secret: &[u8]) {
        if secret.is_empty() {
            return;
        }
        let mut guard = self
            .dynamic_secrets
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if !guard.iter().any(|existing| existing.as_slice() == secret) {
            guard.push(Zeroizing::new(secret.to_vec()));
            // Longest-first avoids partial redaction when one secret is a substring of another.
            guard.sort_by_key(|a| std::cmp::Reverse(a.len()));
        }
    }

    /// Removes a previously registered secret byte slice (zeroizing its buffer on drop).
    pub fn unregister_secret(&self, secret: &[u8]) {
        let mut guard = self
            .dynamic_secrets
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|existing| existing.as_slice() != secret);
    }

    /// Clears and zeroizes all dynamically registered secret buffers.
    pub fn clear_dynamic_secrets(&self) {
        let mut guard = self
            .dynamic_secrets
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }

    /// Scrubs all known token formats, Bearer headers, and registered dynamic secrets from `input`.
    pub fn scrub(&self, input: &str) -> String {
        let mut text = Self::scrub_static(input);
        let guard = self
            .dynamic_secrets
            .read()
            .unwrap_or_else(|e| e.into_inner());
        for secret in guard.iter() {
            if let Ok(secret_str) = std::str::from_utf8(secret.as_slice()) {
                if !secret_str.is_empty() && text.contains(secret_str) {
                    text = text.replace(secret_str, REDACTED_PLACEHOLDER);
                }
            }
        }
        text
    }

    /// Scrubs both built-in patterns and dynamic secret byte sequences from arbitrary byte data.
    pub fn scrub_bytes(&self, input: &[u8]) -> Vec<u8> {
        let mut buf = if let Ok(s) = std::str::from_utf8(input) {
            Self::scrub_static(s).into_bytes()
        } else {
            input.to_vec()
        };

        let guard = self
            .dynamic_secrets
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let placeholder = REDACTED_PLACEHOLDER.as_bytes();
        for secret in guard.iter() {
            let needle = secret.as_slice();
            if needle.is_empty() || needle.len() > buf.len() {
                continue;
            }
            buf = replace_bytes(&buf, needle, placeholder);
        }
        buf
    }

    /// Scrubs static token patterns (`kpref_...`, `ftk_...`, `fown_...`, `koi_ptk_...`, `Bearer ...`)
    /// without needing a [`Redactor`] instance.
    pub fn scrub_static(input: &str) -> String {
        let pass1 = bearer_re().replace_all(input, "Bearer [REDACTED]");
        token_re()
            .replace_all(&pass1, REDACTED_PLACEHOLDER)
            .into_owned()
    }
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if i + needle.len() <= haystack.len() && &haystack[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_all_koi_fish_keeper_tokens_and_bearer_headers() {
        let kpref = format!("kpref_{}", "a1".repeat(32));
        let ftk = format!("ftk_{}", "b2".repeat(32));
        let fown = format!("fown_{}", "c3".repeat(32));
        let ptk = format!("koi_ptk_{}", "d4".repeat(32));

        let msg = format!(
            "Authorization: Bearer {fown} | ref={kpref} agent={ftk} portal={ptk} other=bearer superSecretHeaderToken99"
        );
        let scrubbed = Redactor::scrub_static(&msg);
        assert!(!scrubbed.contains(&kpref));
        assert!(!scrubbed.contains(&ftk));
        assert!(!scrubbed.contains(&fown));
        assert!(!scrubbed.contains(&ptk));
        assert!(!scrubbed.contains("superSecretHeaderToken99"));
        assert!(scrubbed.contains("Bearer [REDACTED]"));
        assert!(scrubbed.contains("ref=[REDACTED]"));
        assert!(scrubbed.contains("agent=[REDACTED]"));
        assert!(scrubbed.contains("portal=[REDACTED]"));
    }

    #[test]
    fn scrubs_dynamic_secret_strings_and_raw_bytes() {
        let redactor = Redactor::new();
        redactor.register_secret(b"MyTopSecretPass!42");
        redactor.register_secret(b"TopSecret");

        let scrubbed = redactor.scrub("failed login with MyTopSecretPass!42 and TopSecret");
        assert!(!scrubbed.contains("MyTopSecretPass!42"));
        assert!(!scrubbed.contains("TopSecret"));
        assert_eq!(scrubbed, "failed login with [REDACTED] and [REDACTED]");

        // Raw non-UTF8 byte buffer containing a binary secret.
        redactor.register_secret(&[0xde, 0xad, 0xbe, 0xef]);
        let raw = redactor.scrub_bytes(&[0x01, 0xde, 0xad, 0xbe, 0xef, 0x02]);
        let mut expected = vec![0x01];
        expected.extend_from_slice(REDACTED_PLACEHOLDER.as_bytes());
        expected.push(0x02);
        assert_eq!(raw, expected);

        redactor.unregister_secret(b"MyTopSecretPass!42");
        let after = redactor.scrub("MyTopSecretPass!42");
        // Substring "TopSecret" is still registered until cleared
        assert!(after.contains("[REDACTED]"));

        redactor.clear_dynamic_secrets();
        assert_eq!(redactor.scrub("TopSecret"), "TopSecret");
    }
}
