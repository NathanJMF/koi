//! Ultra-low-token CLI and stdio MCP bridge for Koi Android Agent Runtime.

mod agent_client;
mod cli;
mod config;
mod mcp_stdio;
mod owner_client;

use std::fs;

use anyhow::{bail, Context, Result};
use clap::Parser;
use http::Method;
use serde_json::{json, Value};

use crate::agent_client::AgentHttpClient;
use crate::cli::{
    parse_swipe_spec, parse_tap_target, Cli, Command, OwnerCommand, OwnerTokensAction,
    PhoneCommand, SwipeSpec, TapTarget,
};
use crate::config::{
    build_fishtank_snippet, resolve_agent_config, resolve_owner_config, AgentConfigOverrides,
    OwnerConfigOverrides,
};
use crate::mcp_stdio::run_mcp_stdio;
use crate::owner_client::OwnerHttpsClient;

#[tokio::main]
async fn main() {
    // Ensure ring crypto provider is installed globally (TLS 1.3 + ring ONLY).
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    if let Err(err) = run().await {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();

    let agent_overrides = AgentConfigOverrides {
        url: cli.agent_url.clone(),
        token: cli.agent_token.clone(),
    };
    let owner_overrides = OwnerConfigOverrides {
        url: cli.owner_url.clone(),
        token: cli.owner_token.clone(),
        cert_sha256: cli.owner_cert_sha256.clone(),
    };

    match cli.command {
        Command::Mcp => {
            let cfg = resolve_agent_config(&agent_overrides)?;
            let client = AgentHttpClient::new(cfg);
            run_mcp_stdio(client).await?;
            Ok(())
        }

        Command::Owner { action } => run_owner_command(action, &owner_overrides, cli.json).await,

        agent_cmd => {
            let cfg = resolve_agent_config(&agent_overrides)?;
            let client = AgentHttpClient::new(cfg);
            run_agent_command(agent_cmd, &client, cli.json).await
        }
    }
}

async fn run_agent_command(cmd: Command, client: &AgentHttpClient, raw_json: bool) -> Result<()> {
    match cmd {
        Command::Phone { action } => match action {
            PhoneCommand::List { include_closed } => {
                let res = client
                    .invoke_tool("phone_list", json!({ "includeClosed": include_closed }))
                    .await?;
                print_value(&res, raw_json);
            }
            PhoneCommand::Create {
                backend,
                name,
                profile,
                width,
                height,
            } => {
                let mut payload = serde_json::Map::new();
                if let Some(b) = backend {
                    payload.insert("backend".to_string(), json!(b));
                }
                if let Some(n) = name {
                    payload.insert("name".to_string(), json!(n));
                }
                if let Some(p) = profile {
                    payload.insert("profile".to_string(), json!(p));
                }
                if let Some(w) = width {
                    payload.insert("width".to_string(), json!(w));
                }
                if let Some(h) = height {
                    payload.insert("height".to_string(), json!(h));
                }
                let res = client
                    .invoke_tool("phone_create", Value::Object(payload))
                    .await?;
                print_value(&res, raw_json);
            }
            PhoneCommand::Start { session_id } => {
                let res = client
                    .invoke_tool("phone_start", json!({ "sessionId": session_id }))
                    .await?;
                print_value(&res, raw_json);
            }
            PhoneCommand::Stop { session_id } => {
                let res = client
                    .invoke_tool("phone_stop", json!({ "sessionId": session_id }))
                    .await?;
                print_value(&res, raw_json);
            }
            PhoneCommand::Attach { serial, label } => {
                let mut payload = serde_json::Map::new();
                payload.insert("serial".to_string(), json!(serial));
                if let Some(l) = label {
                    payload.insert("label".to_string(), json!(l));
                }
                let res = client
                    .invoke_tool("phone_attach", Value::Object(payload))
                    .await?;
                print_value(&res, raw_json);
            }
        },

        Command::Snapshot {
            session_id,
            interactive,
            max_chars,
        } => {
            let mut payload = serde_json::Map::new();
            payload.insert("sessionId".to_string(), json!(session_id));
            payload.insert("interactiveOnly".to_string(), json!(interactive));
            if let Some(mc) = max_chars {
                payload.insert("maxChars".to_string(), json!(mc));
            }
            let res = client
                .invoke_tool("phone_snapshot", Value::Object(payload))
                .await?;
            if raw_json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                let epoch = res["uiEpoch"].as_u64().unwrap_or(0);
                let pkg = res["packageName"].as_str().unwrap_or("unknown");
                let origin = res["origin"].as_str().unwrap_or("null");
                println!("# uiEpoch={epoch} package={pkg} origin={origin}");
                if let Some(yaml) = res["yaml"].as_str() {
                    print!("{yaml}");
                }
            }
        }

        Command::Tap {
            session_id,
            target,
            epoch,
        } => {
            let mut payload = serde_json::Map::new();
            payload.insert("sessionId".to_string(), json!(session_id));
            match parse_tap_target(&target)? {
                TapTarget::Ref(r) => {
                    payload.insert("ref".to_string(), json!(r));
                }
                TapTarget::Coords(x, y) => {
                    payload.insert("x".to_string(), json!(x));
                    payload.insert("y".to_string(), json!(y));
                }
            }
            if let Some(ep) = epoch {
                payload.insert("epoch".to_string(), json!(ep));
            }
            let res = client
                .invoke_tool("phone_tap", Value::Object(payload))
                .await?;
            print_value(&res, raw_json);
        }

        Command::LongPress {
            session_id,
            target,
            duration_ms,
            epoch,
        } => {
            let mut payload = serde_json::Map::new();
            payload.insert("sessionId".to_string(), json!(session_id));
            match parse_tap_target(&target)? {
                TapTarget::Ref(r) => {
                    payload.insert("ref".to_string(), json!(r));
                }
                TapTarget::Coords(x, y) => {
                    payload.insert("x".to_string(), json!(x));
                    payload.insert("y".to_string(), json!(y));
                }
            }
            if let Some(d) = duration_ms {
                payload.insert("durationMs".to_string(), json!(d));
            }
            if let Some(ep) = epoch {
                payload.insert("epoch".to_string(), json!(ep));
            }
            let res = client
                .invoke_tool("phone_long_press", Value::Object(payload))
                .await?;
            print_value(&res, raw_json);
        }

        Command::Swipe {
            session_id,
            spec,
            duration_ms,
        } => {
            let mut payload = serde_json::Map::new();
            payload.insert("sessionId".to_string(), json!(session_id));
            match parse_swipe_spec(&spec)? {
                SwipeSpec::Direction(dir) => {
                    payload.insert("direction".to_string(), json!(dir));
                }
                SwipeSpec::Coords(x1, y1, x2, y2) => {
                    payload.insert("x1".to_string(), json!(x1));
                    payload.insert("y1".to_string(), json!(y1));
                    payload.insert("x2".to_string(), json!(x2));
                    payload.insert("y2".to_string(), json!(y2));
                }
            }
            if let Some(d) = duration_ms {
                payload.insert("durationMs".to_string(), json!(d));
            }
            let res = client
                .invoke_tool("phone_swipe", Value::Object(payload))
                .await?;
            print_value(&res, raw_json);
        }

        Command::Type {
            session_id,
            ref_id,
            text,
            clear,
            submit,
            epoch,
        } => {
            let mut payload = serde_json::Map::new();
            payload.insert("sessionId".to_string(), json!(session_id));
            payload.insert("ref".to_string(), json!(ref_id));
            payload.insert("text".to_string(), json!(text));
            payload.insert("clear".to_string(), json!(clear));
            payload.insert("submit".to_string(), json!(submit));
            if let Some(ep) = epoch {
                payload.insert("epoch".to_string(), json!(ep));
            }
            let res = client
                .invoke_tool("phone_type", Value::Object(payload))
                .await?;
            print_value(&res, raw_json);
        }

        Command::Key { session_id, key } => {
            let res = client
                .invoke_tool("phone_key", json!({ "sessionId": session_id, "key": key }))
                .await?;
            print_value(&res, raw_json);
        }

        Command::AppLaunch { session_id, target } => {
            let res = client
                .invoke_tool(
                    "phone_app_launch",
                    json!({ "sessionId": session_id, "target": target }),
                )
                .await?;
            print_value(&res, raw_json);
        }

        Command::PushMedia {
            session_id,
            local_file,
        } => {
            let res = client
                .invoke_tool(
                    "phone_push_media",
                    json!({
                        "sessionId": session_id,
                        "localPath": local_file.to_string_lossy(),
                    }),
                )
                .await?;
            print_value(&res, raw_json);
        }

        Command::Screenshot {
            session_id,
            annotated,
            out,
        } => {
            let res = client
                .invoke_tool(
                    "phone_screenshot",
                    json!({
                        "sessionId": session_id,
                        "annotated": annotated,
                    }),
                )
                .await?;

            if let Some(out_path) = out {
                let b64 = res["dataBase64"]
                    .as_str()
                    .context("screenshot response missing dataBase64")?;
                let bytes = decode_base64(b64)?;
                fs::write(&out_path, &bytes).with_context(|| {
                    format!("failed to write screenshot to '{}'", out_path.display())
                })?;
                let mut meta = res.clone();
                if let Some(obj) = meta.as_object_mut() {
                    obj.remove("dataBase64");
                    obj.insert("savedTo".to_string(), json!(out_path.to_string_lossy()));
                    obj.insert("bytes".to_string(), json!(bytes.len()));
                }
                print_value(&meta, raw_json);
            } else {
                print_value(&res, raw_json);
            }
        }

        Command::FillSecret {
            session_id,
            ref_id,
            secret_ref,
            clear,
            submit_ref,
            epoch,
        } => {
            let mut payload = serde_json::Map::new();
            payload.insert("sessionId".to_string(), json!(session_id));
            payload.insert("ref".to_string(), json!(ref_id));
            payload.insert("secretRef".to_string(), json!(secret_ref));
            payload.insert("clear".to_string(), json!(clear));
            if let Some(sr) = submit_ref {
                payload.insert("submitRef".to_string(), json!(sr));
            }
            if let Some(ep) = epoch {
                payload.insert("epoch".to_string(), json!(ep));
            }
            let res = client
                .invoke_tool("phone_fill_secret", Value::Object(payload))
                .await?;
            print_value(&res, raw_json);
        }

        Command::AskHuman {
            session_id,
            reason,
            message,
            timeout_sec,
        } => {
            let mut payload = serde_json::Map::new();
            payload.insert("sessionId".to_string(), json!(session_id));
            payload.insert("reason".to_string(), json!(reason));
            payload.insert("message".to_string(), json!(message));
            if let Some(ts) = timeout_sec {
                payload.insert("timeoutSec".to_string(), json!(ts));
            }
            let res = client
                .invoke_tool("phone_ask_human", Value::Object(payload))
                .await?;
            print_value(&res, raw_json);
        }

        Command::Status { session_id } => {
            let res = client
                .invoke_tool("phone_status", json!({ "sessionId": session_id }))
                .await?;
            print_value(&res, raw_json);
        }

        Command::Mcp | Command::Owner { .. } => unreachable!(),
    }

    Ok(())
}

async fn run_owner_command(
    action: OwnerCommand,
    overrides: &OwnerConfigOverrides,
    raw_json: bool,
) -> Result<()> {
    let cfg = resolve_owner_config(overrides)?;

    if matches!(action, OwnerCommand::Snippet) {
        let snippet = build_fishtank_snippet(&cfg);
        println!("{}", serde_json::to_string_pretty(&snippet)?);
        return Ok(());
    }

    let client = OwnerHttpsClient::new(cfg);

    let res = match action {
        OwnerCommand::Info => {
            client
                .request(Method::GET, "/api/v1/owner/info", None)
                .await?
        }
        OwnerCommand::Sessions { include_closed } => {
            let path = if include_closed {
                "/api/v1/owner/sessions?includeClosed=true"
            } else {
                "/api/v1/owner/sessions"
            };
            client.request(Method::GET, path, None).await?
        }
        OwnerCommand::Pause { session_id, reason } => {
            let path = format!("/api/v1/owner/sessions/{session_id}/pause");
            let body = reason
                .map(|r| json!({ "reason": r }))
                .unwrap_or_else(|| json!({}));
            client.request(Method::POST, &path, Some(body)).await?
        }
        OwnerCommand::Resume { session_id } => {
            let path = format!("/api/v1/owner/sessions/{session_id}/resume");
            client.request(Method::POST, &path, Some(json!({}))).await?
        }
        OwnerCommand::KeeperPair => {
            client
                .request(
                    Method::POST,
                    "/api/v1/owner/keeper/auto-pair",
                    Some(json!({})),
                )
                .await?
        }
        OwnerCommand::KeeperClear => {
            client
                .request(Method::POST, "/api/v1/owner/keeper/clear", Some(json!({})))
                .await?
        }
        OwnerCommand::Tokens(args) => match args.action.unwrap_or(OwnerTokensAction::List) {
            OwnerTokensAction::List => {
                client
                    .request(Method::GET, "/api/v1/owner/tokens", None)
                    .await?
            }
            OwnerTokensAction::Create {
                kind,
                label,
                allow_keeper_fill,
                allow_lan_targets,
                allow_file_upload,
                ttl_sec,
            } => {
                let mut body = serde_json::Map::new();
                body.insert("kind".to_string(), json!(kind));
                if let Some(l) = label {
                    body.insert("label".to_string(), json!(l));
                }
                if kind == "agent" {
                    body.insert(
                        "scope".to_string(),
                        json!({
                            "allowKeeperFill": allow_keeper_fill,
                            "allowLanTargets": allow_lan_targets,
                            "allowFileUpload": allow_file_upload,
                        }),
                    );
                }
                if let Some(ttl) = ttl_sec {
                    body.insert("ttlSec".to_string(), json!(ttl));
                }
                client
                    .request(
                        Method::POST,
                        "/api/v1/owner/tokens",
                        Some(Value::Object(body)),
                    )
                    .await?
            }
            OwnerTokensAction::Revoke { token_id } => {
                let path = format!("/api/v1/owner/tokens/{token_id}");
                client.request(Method::DELETE, &path, None).await?
            }
        },
        OwnerCommand::Snippet => unreachable!(),
    };

    print_value(&res, raw_json);
    Ok(())
}

fn print_value(val: &Value, pretty: bool) {
    if pretty {
        println!(
            "{}",
            serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "{}",
            serde_json::to_string(val).unwrap_or_else(|_| "{}".to_string())
        );
    }
}

/// Minimal RFC 4648 standard base64 decoder for `koi screenshot --out <path>`.
fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => bail!("invalid base64 character"),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_decoder_roundtrips_standard_vectors() {
        assert_eq!(decode_base64("").unwrap(), b"");
        assert_eq!(decode_base64("Zg==").unwrap(), b"f");
        assert_eq!(decode_base64("Zm8=").unwrap(), b"fo");
        assert_eq!(decode_base64("Zm9v").unwrap(), b"foo");
        assert_eq!(decode_base64("Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(decode_base64("/9g=").unwrap(), &[0xFF, 0xD8]);
        assert!(decode_base64("not!valid").is_err());
    }
}
