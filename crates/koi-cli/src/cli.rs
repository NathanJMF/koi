//! `clap` derive CLI argument definitions and target parsers for `koi`.

use std::path::PathBuf;

use anyhow::{bail, Result};
use clap::{Args, Parser, Subcommand};

/// Ultra-low-token CLI and stdio MCP bridge for Koi Android Agent Runtime.
#[derive(Debug, Parser)]
#[command(name = "koi", version, about = "Koi Android Agent Runtime CLI")]
pub struct Cli {
    /// Override Agent Plane URL (default: KOI_AGENT_URL or ~/.koi/runtime.json or http://127.0.0.1:17422)
    #[arg(long, global = true)]
    pub agent_url: Option<String>,

    /// Override Agent Plane bearer token (default: KOI_AGENT_TOKEN or ~/.koi/agent-token)
    #[arg(long, global = true)]
    pub agent_token: Option<String>,

    /// Override Owner Plane HTTPS URL (default: KOI_OWNER_URL or ~/.koi/runtime.json or https://127.0.0.1:17423)
    #[arg(long, global = true)]
    pub owner_url: Option<String>,

    /// Override Owner Plane bearer token (default: KOI_OWNER_TOKEN or ~/.koi/owner-token)
    #[arg(long, global = true)]
    pub owner_token: Option<String>,

    /// Override Owner Plane leaf TLS SHA-256 certificate pin (default: KOI_OWNER_CERT_SHA256 or ~/.koi/runtime.json)
    #[arg(long, global = true)]
    pub owner_cert_sha256: Option<String>,

    /// Output raw JSON responses instead of compact human/agent formatting
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Manage Android phone sessions (list, create, start, stop, attach)
    Phone {
        #[command(subcommand)]
        action: PhoneCommand,
    },

    /// Capture compact @eN YAML accessibility snapshot
    Snapshot {
        session_id: String,
        /// Show only interactive and sensitive elements
        #[arg(long)]
        interactive: bool,
        /// Maximum YAML characters to emit (default: 32000)
        #[arg(long)]
        max_chars: Option<usize>,
    },

    /// Tap an element by @eN ref or x,y coordinates
    Tap {
        session_id: String,
        /// Element ref (@eN) or pixel coordinates (x,y)
        target: String,
        /// Expected uiEpoch for stale-ref protection
        #[arg(long)]
        epoch: Option<u64>,
    },

    /// Long-press an element by @eN ref or x,y coordinates
    #[command(name = "long-press")]
    LongPress {
        session_id: String,
        /// Element ref (@eN) or pixel coordinates (x,y)
        target: String,
        /// Press duration in milliseconds (default: 600)
        #[arg(long)]
        duration_ms: Option<u32>,
        /// Expected uiEpoch for stale-ref protection
        #[arg(long)]
        epoch: Option<u64>,
    },

    /// Swipe in a direction (up|down|left|right) or coordinates (x1,y1,x2,y2)
    Swipe {
        session_id: String,
        /// Direction (up|down|left|right) or x1,y1,x2,y2
        spec: String,
        /// Swipe duration in milliseconds (default: 300)
        #[arg(long)]
        duration_ms: Option<u32>,
    },

    /// Focus an @eN element and type non-secret text via Koi IME
    Type {
        session_id: String,
        /// Element ref (@eN)
        ref_id: String,
        /// Non-secret text to commit
        text: String,
        /// Clear existing field contents before typing
        #[arg(long)]
        clear: bool,
        /// Press Enter after committing text
        #[arg(long)]
        submit: bool,
        /// Expected uiEpoch for stale-ref protection
        #[arg(long)]
        epoch: Option<u64>,
    },

    /// Send an Android navigation/input key (back|home|recents|enter|delete|tab|escape|volume_up|volume_down)
    Key { session_id: String, key: String },

    /// Launch an Android app by package name or open an http(s):// deep link
    #[command(name = "app-launch")]
    AppLaunch {
        session_id: String,
        /// Android package name (e.g. com.example.app) or http(s):// URL
        target: String,
    },

    /// Push a validated local media file to /sdcard/DCIM/Koi/ and scan MediaStore
    #[command(name = "push-media")]
    PushMedia {
        session_id: String,
        local_file: PathBuf,
    },

    /// Capture a redacted JPEG screenshot (optionally with Set-of-Mark @eN labels)
    Screenshot {
        session_id: String,
        /// Overlay Set-of-Mark @eN bounding boxes and corner labels
        #[arg(long)]
        annotated: bool,
        /// Write raw JPEG bytes to this file path
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Inject a Keeper kpref_<64-hex> secret into @eN without exposing plaintext
    #[command(name = "fill-secret")]
    FillSecret {
        session_id: String,
        /// Target editable element ref (@eN)
        ref_id: String,
        /// Single-use Keeper secret reference (kpref_<64-hex>)
        secret_ref: String,
        /// Clear existing input field before injecting
        #[arg(long)]
        clear: bool,
        /// Optional submit button ref (@eM) to tap after injection
        #[arg(long)]
        submit_ref: Option<String>,
        /// Expected uiEpoch for stale-ref protection
        #[arg(long)]
        epoch: Option<u64>,
    },

    /// Park session in needs_human state and wait for Owner Hand Back + humanNote
    #[command(name = "ask-human")]
    AskHuman {
        session_id: String,
        /// Reason (captcha|mfa|payment|agent_request|tls_pin|auth_401)
        #[arg(long, default_value = "agent_request")]
        reason: String,
        /// Message shown to the owner in Fishtank
        #[arg(long)]
        message: String,
        /// Timeout in seconds (default: 300)
        #[arg(long)]
        timeout_sec: Option<u64>,
    },

    /// Show detailed status for a phone session
    Status { session_id: String },

    /// Run thin stdio-to-HTTP JSON-RPC 2.0 MCP bridge
    Mcp,

    /// Owner Plane TLS 1.3 administrative commands
    Owner {
        #[command(subcommand)]
        action: OwnerCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum PhoneCommand {
    /// List phone sessions
    List {
        #[arg(long)]
        include_closed: bool,
    },
    /// Create a new managed phone session
    Create {
        #[arg(long)]
        backend: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        width: Option<u32>,
        #[arg(long)]
        height: Option<u32>,
    },
    /// Start an existing phone session
    Start { session_id: String },
    /// Stop or detach a phone session
    Stop { session_id: String },
    /// Attach an existing ADB device serial
    Attach {
        serial: String,
        #[arg(long)]
        label: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum OwnerCommand {
    /// Fetch Owner Plane node info
    Info,
    /// List all sessions on the Owner Plane
    Sessions {
        #[arg(long)]
        include_closed: bool,
    },
    /// Pause a session
    Pause {
        session_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Resume a paused session
    Resume { session_id: String },
    /// Trigger Keeper Consumer auto-pair
    #[command(name = "keeper-pair")]
    KeeperPair,
    /// Clear Keeper Consumer RAM pairing state
    #[command(name = "keeper-clear")]
    KeeperClear,
    /// Manage Owner/Agent tokens
    Tokens(OwnerTokensArgs),
    /// Print strict Layer 1 ~/.fishtank/nodes.json entry
    Snippet,
}

#[derive(Debug, Args)]
pub struct OwnerTokensArgs {
    #[command(subcommand)]
    pub action: Option<OwnerTokensAction>,
}

#[derive(Debug, Subcommand)]
pub enum OwnerTokensAction {
    /// List active and revoked tokens
    List,
    /// Issue a new Agent or Owner token
    Create {
        #[arg(long, default_value = "agent")]
        kind: String,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        allow_keeper_fill: bool,
        #[arg(long)]
        allow_lan_targets: bool,
        #[arg(long)]
        allow_file_upload: bool,
        #[arg(long)]
        ttl_sec: Option<u64>,
    },
    /// Revoke a token by tokenId
    Revoke { token_id: String },
}

/// Parsed target for `koi tap` and `koi long-press`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TapTarget {
    Ref(String),
    Coords(i32, i32),
}

/// Parses either `@eN` or `x,y` for `koi tap` / `koi long-press`.
pub fn parse_tap_target(raw: &str) -> Result<TapTarget> {
    let trimmed = raw.trim();
    if let Some(digits) = trimmed.strip_prefix("@e") {
        if !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
            && digits.parse::<usize>().is_ok_and(|n| n >= 1)
        {
            return Ok(TapTarget::Ref(trimmed.to_string()));
        }
        bail!("invalid element ref '{raw}': expected @e<positive-int>");
    }
    if let Some((xs, ys)) = trimmed.split_once(',') {
        let x: i32 = xs
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid x coordinate in '{raw}'"))?;
        let y: i32 = ys
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid y coordinate in '{raw}'"))?;
        if x < 0 || y < 0 {
            bail!("coordinates must be non-negative: '{raw}'");
        }
        return Ok(TapTarget::Coords(x, y));
    }
    bail!("invalid tap target '{raw}': expected @eN or x,y")
}

/// Parsed swipe specification for `koi swipe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwipeSpec {
    Direction(&'static str),
    Coords(i32, i32, i32, i32),
}

/// Parses either `up|down|left|right` or `x1,y1,x2,y2` for `koi swipe`.
pub fn parse_swipe_spec(raw: &str) -> Result<SwipeSpec> {
    let trimmed = raw.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "up" => return Ok(SwipeSpec::Direction("up")),
        "down" => return Ok(SwipeSpec::Direction("down")),
        "left" => return Ok(SwipeSpec::Direction("left")),
        "right" => return Ok(SwipeSpec::Direction("right")),
        _ => {}
    }
    let parts: Vec<&str> = trimmed.split(',').collect();
    if parts.len() == 4 {
        let x1: i32 = parts[0]
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid x1 in '{raw}'"))?;
        let y1: i32 = parts[1]
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid y1 in '{raw}'"))?;
        let x2: i32 = parts[2]
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid x2 in '{raw}'"))?;
        let y2: i32 = parts[3]
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid y2 in '{raw}'"))?;
        if x1 < 0 || y1 < 0 || x2 < 0 || y2 < 0 {
            bail!("swipe coordinates must be non-negative: '{raw}'");
        }
        return Ok(SwipeSpec::Coords(x1, y1, x2, y2));
    }
    bail!("invalid swipe spec '{raw}': expected up|down|left|right or x1,y1,x2,y2")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_agent_and_owner_cli_commands() {
        let cli = Cli::try_parse_from([
            "koi",
            "snapshot",
            "phone_0123456789abcdef",
            "--interactive",
            "--max-chars",
            "8000",
        ])
        .unwrap();
        match cli.command {
            Command::Snapshot {
                session_id,
                interactive,
                max_chars,
            } => {
                assert_eq!(session_id, "phone_0123456789abcdef");
                assert!(interactive);
                assert_eq!(max_chars, Some(8000));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_fill = Cli::try_parse_from([
            "koi",
            "fill-secret",
            "phone_0123456789abcdef",
            "@e3",
            &format!("kpref_{}", "a".repeat(64)),
            "--clear",
            "--submit-ref",
            "@e4",
        ])
        .unwrap();
        match cli_fill.command {
            Command::FillSecret {
                ref_id,
                clear,
                submit_ref,
                ..
            } => {
                assert_eq!(ref_id, "@e3");
                assert!(clear);
                assert_eq!(submit_ref.as_deref(), Some("@e4"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_human = Cli::try_parse_from([
            "koi",
            "ask-human",
            "phone_0123456789abcdef",
            "--reason",
            "mfa",
            "--message",
            "Approve 2FA prompt",
            "--timeout-sec",
            "120",
        ])
        .unwrap();
        match cli_human.command {
            Command::AskHuman {
                reason,
                message,
                timeout_sec,
                ..
            } => {
                assert_eq!(reason, "mfa");
                assert_eq!(message, "Approve 2FA prompt");
                assert_eq!(timeout_sec, Some(120));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_mcp = Cli::try_parse_from(["koi", "mcp"]).unwrap();
        assert!(matches!(cli_mcp.command, Command::Mcp));

        let cli_owner = Cli::try_parse_from([
            "koi",
            "owner",
            "pause",
            "phone_0123456789abcdef",
            "--reason",
            "maintenance",
        ])
        .unwrap();
        assert!(matches!(
            cli_owner.command,
            Command::Owner {
                action: OwnerCommand::Pause { .. }
            }
        ));

        let cli_tokens = Cli::try_parse_from(["koi", "owner", "tokens"]).unwrap();
        assert!(matches!(
            cli_tokens.command,
            Command::Owner {
                action: OwnerCommand::Tokens(_)
            }
        ));

        let cli_snippet = Cli::try_parse_from(["koi", "owner", "snippet"]).unwrap();
        assert!(matches!(
            cli_snippet.command,
            Command::Owner {
                action: OwnerCommand::Snippet
            }
        ));
    }

    #[test]
    fn parses_tap_targets_and_swipe_specs() {
        assert_eq!(
            parse_tap_target("@e12").unwrap(),
            TapTarget::Ref("@e12".to_string())
        );
        assert_eq!(
            parse_tap_target("360,640").unwrap(),
            TapTarget::Coords(360, 640)
        );
        assert!(parse_tap_target("@e0").is_err());
        assert!(parse_tap_target("-1,20").is_err());
        assert!(parse_tap_target("invalid").is_err());

        assert_eq!(parse_swipe_spec("up").unwrap(), SwipeSpec::Direction("up"));
        assert_eq!(
            parse_swipe_spec("LEFT").unwrap(),
            SwipeSpec::Direction("left")
        );
        assert_eq!(
            parse_swipe_spec("100,800,100,200").unwrap(),
            SwipeSpec::Coords(100, 800, 100, 200)
        );
        assert!(parse_swipe_spec("diagonal").is_err());
        assert!(parse_swipe_spec("10,20,30").is_err());
    }
}
