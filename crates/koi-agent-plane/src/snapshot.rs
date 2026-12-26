//! Compact `@eN` YAML accessibility snapshot engine, persistent tainted/password redaction,
//! and per-session ref cache with stale-epoch enforcement.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

use koi_core::{BoundingBox, KoiError, KoiResult, Redactor, UiNode, UiTree};

/// Unconditional placeholder emitted for password or Keeper-tainted UI nodes.
pub const KEEPER_REDACTED_VALUE: &str = "[REDACTED:keeper]";
/// Default maximum YAML character budget for `phone_snapshot`.
pub const DEFAULT_SNAPSHOT_MAX_CHARS: usize = 32_000;
/// Minimum allowed `max_chars` override.
pub const MIN_SNAPSHOT_MAX_CHARS: usize = 512;
/// Maximum allowed `max_chars` override.
pub const MAX_SNAPSHOT_MAX_CHARS: usize = 200_000;

/// Options controlling `@eN` YAML snapshot generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotOptions {
    pub interactive_only: bool,
    pub max_chars: usize,
}

impl Default for SnapshotOptions {
    fn default() -> Self {
        Self {
            interactive_only: false,
            max_chars: DEFAULT_SNAPSHOT_MAX_CHARS,
        }
    }
}

/// Resolved UI element reference stored for `@eN` lookup at a specific `ui_epoch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedRef {
    pub ref_id: String,
    pub node_index: usize,
    pub class_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    pub bounds: BoundingBox,
    pub clickable: bool,
    pub long_clickable: bool,
    pub editable: bool,
    pub scrollable: bool,
    pub checkable: bool,
    pub checked: bool,
    pub focused: bool,
    pub enabled: bool,
    pub is_password: bool,
    pub tainted: bool,
    pub in_web_view: bool,
}

/// Result returned by [`build_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotResult {
    pub yaml: String,
    pub refs: HashMap<String, ResolvedRef>,
    pub ui_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    pub truncated: bool,
    pub redaction_rects: Vec<BoundingBox>,
}

/// Collects all redaction rectangles from a [`UiTree`]: both the Portal-supplied
/// `tree.redaction_rects` and the bounding boxes of every node where
/// `node.is_password || node.tainted` (surviving password eye-toggle reveals and TOTP fields).
pub fn collect_redaction_rects(tree: &UiTree) -> Vec<BoundingBox> {
    let mut rects = Vec::new();
    for &r in &tree.redaction_rects {
        if !r.is_empty() && !rects.contains(&r) {
            rects.push(r);
        }
    }
    collect_node_redaction_rects(&tree.nodes, &mut rects);
    rects
}

fn collect_node_redaction_rects(nodes: &[UiNode], out: &mut Vec<BoundingBox>) {
    for node in nodes {
        if (node.is_password || node.tainted)
            && !node.bounds.is_empty()
            && !out.contains(&node.bounds)
        {
            out.push(node.bounds);
        }
        if !node.children.is_empty() {
            collect_node_redaction_rects(&node.children, out);
        }
    }
}

/// Unions redaction rectangles from multiple trees (e.g. pre-capture and post-capture `/v1/tree`).
pub fn union_redaction_rects(first: &[BoundingBox], second: &[BoundingBox]) -> Vec<BoundingBox> {
    let mut merged = Vec::with_capacity(first.len() + second.len());
    for &r in first.iter().chain(second.iter()) {
        if !r.is_empty() && !merged.contains(&r) {
            merged.push(r);
        }
    }
    merged
}

/// Converts a [`UiTree`] into a compact indented YAML snapshot with sequential `@e1`, `@e2`, ...
/// refs and unconditional `[REDACTED:keeper]` redaction for every password or tainted node.
pub fn build_snapshot(
    tree: &UiTree,
    ui_epoch: u64,
    origin: Option<String>,
    options: SnapshotOptions,
) -> SnapshotResult {
    let max_chars = options
        .max_chars
        .clamp(MIN_SNAPSHOT_MAX_CHARS, MAX_SNAPSHOT_MAX_CHARS);
    let redaction_rects = collect_redaction_rects(tree);

    let mut yaml = String::new();
    let mut refs = HashMap::new();
    let mut next_ref: usize = 1;
    let mut truncated = false;

    for node in &tree.nodes {
        if truncated {
            break;
        }
        render_node(
            node,
            0,
            options.interactive_only,
            max_chars,
            &mut next_ref,
            &mut refs,
            &mut yaml,
            &mut truncated,
        );
    }

    if truncated {
        let marker = "# ... truncated\n";
        if yaml.len() + marker.len() <= max_chars {
            yaml.push_str(marker);
        }
    }

    SnapshotResult {
        yaml,
        refs,
        ui_epoch,
        package_name: tree.package_name.clone(),
        activity_name: tree.activity_name.clone(),
        origin,
        truncated,
        redaction_rects,
    }
}

fn is_interactive(node: &UiNode) -> bool {
    node.clickable || node.long_clickable || node.editable || node.scrollable || node.checkable
}

fn short_class_name(class_name: &str) -> &str {
    let trimmed = class_name.trim();
    if trimmed.is_empty() {
        return "View";
    }
    trimmed.rsplit('.').next().unwrap_or(trimmed)
}

fn short_resource_id(resource_id: &str) -> &str {
    let trimmed = resource_id.trim();
    if let Some((_, id)) = trimmed.rsplit_once(":id/") {
        return id;
    }
    trimmed
}

fn escape_yaml_quoted(raw: &str) -> String {
    let scrubbed = Redactor::scrub_static(raw);
    let mut out = String::with_capacity(scrubbed.len() + 2);
    for ch in scrubbed.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn render_node(
    node: &UiNode,
    depth: usize,
    interactive_only: bool,
    max_chars: usize,
    next_ref: &mut usize,
    refs: &mut HashMap<String, ResolvedRef>,
    yaml: &mut String,
    truncated: &mut bool,
) {
    if *truncated {
        return;
    }

    let interactive = is_interactive(node);
    let sensitive = node.is_password || node.tainted;
    let has_label = !node.text.trim().is_empty()
        || node
            .content_desc
            .as_deref()
            .is_some_and(|d| !d.trim().is_empty());
    let has_resource_id = node
        .resource_id
        .as_deref()
        .is_some_and(|r| !r.trim().is_empty());

    let visible_or_nonempty = node.visible || !node.bounds.is_empty();
    let should_emit = if interactive_only {
        visible_or_nonempty && (interactive || sensitive)
    } else {
        visible_or_nonempty && (interactive || sensitive || has_label || has_resource_id)
    };

    let child_depth = if should_emit {
        let mut line = String::new();
        for _ in 0..depth {
            line.push_str("  ");
        }
        line.push_str("- ");
        line.push_str(short_class_name(&node.class_name));

        // Assign sequential @eN ref to interactive or sensitive nodes (or all emitted nodes in full mode).
        let assign_ref = interactive || sensitive || !interactive_only;
        let assigned_ref = if assign_ref {
            let id = format!("@e{}", *next_ref);
            *next_ref += 1;
            let _ = write!(&mut line, " {id}");
            Some(id)
        } else {
            None
        };

        // MANDATORY REDACTION: for ANY password or tainted node, unconditionally emit
        // `[REDACTED:keeper]` and strip `text`, `content_desc`, and any hint text!
        if sensitive {
            let _ = write!(&mut line, " \"{KEEPER_REDACTED_VALUE}\"");
        } else {
            let text_trimmed = node.text.trim();
            let desc_trimmed = node.content_desc.as_deref().map(str::trim).unwrap_or("");
            if !text_trimmed.is_empty() {
                let _ = write!(&mut line, " \"{}\"", escape_yaml_quoted(text_trimmed));
            } else if !desc_trimmed.is_empty() {
                let _ = write!(&mut line, " \"{}\"", escape_yaml_quoted(desc_trimmed));
            }
            if !text_trimmed.is_empty() && !desc_trimmed.is_empty() && desc_trimmed != text_trimmed
            {
                let _ = write!(&mut line, " desc=\"{}\"", escape_yaml_quoted(desc_trimmed));
            }
        }

        if let Some(res_id) = node.resource_id.as_deref().map(str::trim) {
            if !res_id.is_empty() {
                let _ = write!(
                    &mut line,
                    " id={}",
                    escape_yaml_quoted(short_resource_id(res_id))
                );
            }
        }

        // Compact state/capability flags
        let mut flags: Vec<&'static str> = Vec::new();
        if node.clickable {
            flags.push("clickable");
        }
        if node.long_clickable {
            flags.push("long_clickable");
        }
        if node.editable {
            flags.push("editable");
        }
        if node.scrollable {
            flags.push("scrollable");
        }
        if node.checkable {
            flags.push(if node.checked { "checked" } else { "unchecked" });
        }
        if node.focused {
            flags.push("focused");
        }
        if !node.enabled && interactive {
            flags.push("disabled");
        }
        if node.is_password {
            flags.push("password");
        }
        if node.tainted {
            flags.push("tainted");
        }
        if node.in_web_view {
            flags.push("webview");
        }
        if !flags.is_empty() {
            let _ = write!(&mut line, " [{}]", flags.join(","));
        }
        line.push('\n');

        if yaml.len() + line.len() > max_chars {
            *truncated = true;
            return;
        }

        yaml.push_str(&line);
        if let Some(ref_id) = assigned_ref {
            refs.insert(
                ref_id.clone(),
                ResolvedRef {
                    ref_id,
                    node_index: node.index,
                    class_name: node.class_name.clone(),
                    resource_id: node.resource_id.clone(),
                    bounds: node.bounds,
                    clickable: node.clickable,
                    long_clickable: node.long_clickable,
                    editable: node.editable,
                    scrollable: node.scrollable,
                    checkable: node.checkable,
                    checked: node.checked,
                    focused: node.focused,
                    enabled: node.enabled,
                    is_password: node.is_password,
                    tainted: node.tainted,
                    in_web_view: node.in_web_view,
                },
            );
        }

        depth + 1
    } else {
        depth
    };

    for child in &node.children {
        if *truncated {
            break;
        }
        render_node(
            child,
            child_depth,
            interactive_only,
            max_chars,
            next_ref,
            refs,
            yaml,
            truncated,
        );
    }
}

/// Validates an optional caller-supplied `epoch` against the session's current `ui_epoch`.
pub fn check_epoch(expected_epoch: Option<u64>, current_ui_epoch: u64) -> KoiResult<()> {
    if let Some(expected) = expected_epoch {
        if expected != current_ui_epoch {
            return Err(KoiError::StaleRef(format!(
                "stale uiEpoch: caller supplied {expected}, current epoch is {current_ui_epoch}"
            )));
        }
    }
    Ok(())
}

/// Validates the syntax of an element ref (`@e<positive-integer>`).
pub fn is_valid_element_ref(raw: &str) -> bool {
    let Some(digits) = raw.strip_prefix("@e") else {
        return false;
    };
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits.parse::<usize>().is_ok_and(|n| n >= 1)
}

#[derive(Debug, Clone)]
struct CachedSessionRefs {
    ui_epoch: u64,
    refs: HashMap<String, ResolvedRef>,
}

/// Thread-safe per-session cache mapping `@eN` refs to [`ResolvedRef`] at their capture `ui_epoch`.
#[derive(Debug, Default)]
pub struct RefCache {
    sessions: RwLock<HashMap<String, CachedSessionRefs>>,
}

impl RefCache {
    /// Creates an empty [`RefCache`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores the ref table for `session_id` at `ui_epoch`.
    pub fn store(&self, session_id: &str, ui_epoch: u64, refs: HashMap<String, ResolvedRef>) {
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(session_id.to_string(), CachedSessionRefs { ui_epoch, refs });
    }

    /// Resolves `@eN` for `session_id`, enforcing both optional caller `expected_epoch` AND
    /// matching against `current_ui_epoch` (`409 stale_ref` if outdated or missing).
    pub fn resolve(
        &self,
        session_id: &str,
        ref_id: &str,
        expected_epoch: Option<u64>,
        current_ui_epoch: u64,
    ) -> KoiResult<ResolvedRef> {
        if !is_valid_element_ref(ref_id) {
            return Err(KoiError::InvalidInput(format!(
                "invalid element ref '{ref_id}': expected @e<N>"
            )));
        }
        check_epoch(expected_epoch, current_ui_epoch)?;

        let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        let cached = guard.get(session_id).ok_or_else(|| {
            KoiError::StaleRef(format!(
                "no cached snapshot for session '{session_id}'; call phone_snapshot first"
            ))
        })?;
        if cached.ui_epoch != current_ui_epoch {
            return Err(KoiError::StaleRef(format!(
                "cached snapshot epoch {} is stale (current uiEpoch is {current_ui_epoch}); call phone_snapshot again",
                cached.ui_epoch
            )));
        }
        cached.refs.get(ref_id).cloned().ok_or_else(|| {
            KoiError::StaleRef(format!(
                "element ref '{ref_id}' not found at uiEpoch {current_ui_epoch}"
            ))
        })
    }

    /// Removes cached refs for a stopped or closed session.
    pub fn clear_session(&self, session_id: &str) {
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        guard.remove(session_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_node(index: usize, class_name: &str, text: &str) -> UiNode {
        UiNode {
            index,
            class_name: class_name.to_string(),
            package_name: Some("com.example.app".to_string()),
            resource_id: None,
            text: text.to_string(),
            content_desc: None,
            bounds: BoundingBox {
                x: 10,
                y: 20,
                width: 200,
                height: 60,
            },
            clickable: false,
            long_clickable: false,
            editable: false,
            scrollable: false,
            checkable: false,
            checked: false,
            focused: false,
            enabled: true,
            visible: true,
            is_password: false,
            tainted: false,
            in_web_view: false,
            children: Vec::new(),
        }
    }

    #[test]
    fn builds_compact_yaml_with_sequential_refs_and_interactive_filter() {
        let mut root = sample_node(0, "android.widget.LinearLayout", "");
        let mut title = sample_node(1, "android.widget.TextView", "Welcome");
        title.bounds = BoundingBox {
            x: 0,
            y: 0,
            width: 400,
            height: 50,
        };
        let mut btn = sample_node(2, "android.widget.Button", "Continue");
        btn.clickable = true;
        btn.resource_id = Some("com.example.app:id/btn_continue".to_string());
        root.children = vec![title, btn];

        let tree = UiTree {
            package_name: Some("com.example.app".to_string()),
            activity_name: Some(".MainActivity".to_string()),
            screen_width: 720,
            screen_height: 1280,
            nodes: vec![root],
            redaction_rects: Vec::new(),
            captured_at_ms: 1000,
        };

        let full = build_snapshot(
            &tree,
            3,
            Some("https://example.com".to_string()),
            SnapshotOptions {
                interactive_only: false,
                max_chars: DEFAULT_SNAPSHOT_MAX_CHARS,
            },
        );
        assert_eq!(full.ui_epoch, 3);
        assert!(!full.truncated);
        assert!(full.yaml.contains("- TextView @e1 \"Welcome\""));
        assert!(full
            .yaml
            .contains("- Button @e2 \"Continue\" id=btn_continue [clickable]"));
        assert_eq!(full.refs.len(), 2);

        let interactive = build_snapshot(
            &tree,
            3,
            Some("https://example.com".to_string()),
            SnapshotOptions {
                interactive_only: true,
                max_chars: DEFAULT_SNAPSHOT_MAX_CHARS,
            },
        );
        assert!(!interactive.yaml.contains("Welcome"));
        assert!(interactive.yaml.contains("- Button @e1 \"Continue\""));
        assert_eq!(interactive.refs.len(), 1);
    }

    #[test]
    fn redacts_password_and_tainted_eye_toggle_nodes_unconditionally() {
        let mut pw = sample_node(1, "android.widget.EditText", "LeakedPassword123!");
        pw.editable = true;
        pw.is_password = true;
        pw.content_desc = Some("Password hint secret".to_string());
        pw.bounds = BoundingBox {
            x: 40,
            y: 200,
            width: 600,
            height: 90,
        };

        // Simulates an eye-toggle reveal where Android clears `is_password = false`
        // AFTER Keeper filled it, leaving `tainted = true`.
        let mut eye_toggled = sample_node(2, "android.widget.EditText", "RevealedTOTP998877");
        eye_toggled.editable = true;
        eye_toggled.is_password = false;
        eye_toggled.tainted = true;
        eye_toggled.content_desc = Some("RevealedTOTP998877".to_string());
        eye_toggled.bounds = BoundingBox {
            x: 40,
            y: 320,
            width: 600,
            height: 90,
        };

        let tree = UiTree {
            package_name: Some("com.example.bank".to_string()),
            activity_name: Some(".LoginActivity".to_string()),
            screen_width: 720,
            screen_height: 1280,
            nodes: vec![pw, eye_toggled],
            redaction_rects: Vec::new(),
            captured_at_ms: 2000,
        };

        let snap = build_snapshot(&tree, 5, None, SnapshotOptions::default());
        assert!(!snap.yaml.contains("LeakedPassword123!"));
        assert!(!snap.yaml.contains("Password hint secret"));
        assert!(!snap.yaml.contains("RevealedTOTP998877"));
        assert_eq!(snap.yaml.matches(KEEPER_REDACTED_VALUE).count(), 2);
        assert_eq!(snap.redaction_rects.len(), 2);
    }

    #[test]
    fn ref_cache_enforces_stale_epoch_rejection() {
        let cache = RefCache::new();
        let mut refs = HashMap::new();
        refs.insert(
            "@e1".to_string(),
            ResolvedRef {
                ref_id: "@e1".to_string(),
                node_index: 1,
                class_name: "android.widget.Button".to_string(),
                resource_id: None,
                bounds: BoundingBox {
                    x: 10,
                    y: 20,
                    width: 100,
                    height: 40,
                },
                clickable: true,
                long_clickable: false,
                editable: false,
                scrollable: false,
                checkable: false,
                checked: false,
                focused: false,
                enabled: true,
                is_password: false,
                tainted: false,
                in_web_view: false,
            },
        );
        cache.store("phone_0123456789abcdef", 7, refs);

        assert!(cache
            .resolve("phone_0123456789abcdef", "@e1", Some(7), 7)
            .is_ok());
        let err_caller = cache
            .resolve("phone_0123456789abcdef", "@e1", Some(6), 7)
            .unwrap_err();
        assert_eq!(err_caller.error_code(), "stale_ref");

        let err_advanced = cache
            .resolve("phone_0123456789abcdef", "@e1", None, 8)
            .unwrap_err();
        assert_eq!(err_advanced.error_code(), "stale_ref");
    }
}
