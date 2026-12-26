//! Thin stdio-to-HTTP JSON-RPC 2.0 bridge (`koi mcp`).
//!
//! Reads newline-delimited JSON-RPC frames from `stdin`, forwards each to Koi Agent Plane
//! `POST http://127.0.0.1:17422/mcp` with `Authorization: Bearer <ftk_...>`, writes responses
//! to `stdout`, swallows `202 Accepted` notification responses silently, and maps malformed
//! inputs or HTTP/transport errors cleanly into JSON-RPC error envelopes without crashing.

use std::future::Future;

use anyhow::Result;
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::agent_client::AgentHttpClient;

/// Runs the production `koi mcp` stdio bridge using process `stdin`/`stdout`/`stderr`.
pub async fn run_mcp_stdio(client: AgentHttpClient) -> Result<()> {
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    let stderr = tokio::io::stderr();

    run_mcp_stdio_bridge(stdin, stdout, stderr, move |payload| {
        let client = client.clone();
        async move { client.post_mcp(payload).await }
    })
    .await
}

/// Generic testable stdio-to-HTTP JSON-RPC 2.0 framing bridge.
pub async fn run_mcp_stdio_bridge<R, W, E, F, Fut>(
    mut reader: R,
    mut writer: W,
    mut stderr: E,
    mut forward: F,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<(u16, String)>>,
{
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line).await?;
        if read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let envelope = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("Parse error: {err}")
                    }
                });
                write_json_line(&mut writer, &envelope).await?;
                continue;
            }
        };

        let rpc_id = extract_rpc_id(&parsed);
        let serialized = serde_json::to_string(&parsed)?;

        match forward(serialized).await {
            Ok((202, _)) => {
                // Notification accepted: MCP expects no stdout reply.
            }
            Ok((status, resp_body)) => {
                let body_trimmed = resp_body.trim();
                if body_trimmed.is_empty() {
                    if let Some(id) = rpc_id {
                        let envelope = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {
                                "code": -32000,
                                "message": format!("Agent Plane returned empty body with HTTP {status}")
                            }
                        });
                        write_json_line(&mut writer, &envelope).await?;
                    }
                    continue;
                }

                let resp_json: Value = match serde_json::from_str(body_trimmed) {
                    Ok(v) => v,
                    Err(_) => {
                        let _ = stderr
                            .write_all(
                                format!(
                                    "[koi mcp] Non-JSON response (HTTP {status}): {body_trimmed}\n"
                                )
                                .as_bytes(),
                            )
                            .await;
                        if let Some(id) = rpc_id {
                            let envelope = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {
                                    "code": -32000,
                                    "message": format!("Agent Plane returned non-JSON response (HTTP {status})")
                                }
                            });
                            write_json_line(&mut writer, &envelope).await?;
                        }
                        continue;
                    }
                };

                // Pass valid JSON-RPC 2.0 envelopes through verbatim.
                if resp_json.get("jsonrpc").and_then(Value::as_str) == Some("2.0") {
                    write_json_line(&mut writer, &resp_json).await?;
                    continue;
                }

                // Wrap HTTP-level error envelopes (e.g. 401/403) into JSON-RPC error responses.
                let err_msg = resp_json
                    .pointer("/error/message")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| format!("Agent Plane HTTP {status}"));
                let rpc_code = match status {
                    401 => -32001,
                    403 => -32003,
                    _ => -32000,
                };
                if let Some(id) = rpc_id {
                    let envelope = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": rpc_code,
                            "message": err_msg,
                            "data": { "httpStatus": status }
                        }
                    });
                    write_json_line(&mut writer, &envelope).await?;
                } else {
                    let _ = stderr
                        .write_all(format!("[koi mcp] HTTP {status}: {err_msg}\n").as_bytes())
                        .await;
                }
            }
            Err(err) => {
                let _ = stderr
                    .write_all(format!("[koi mcp] Transport error: {err}\n").as_bytes())
                    .await;
                if let Some(id) = rpc_id {
                    let envelope = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32000,
                            "message": format!("Failed to reach Koi Agent Plane: {err}")
                        }
                    });
                    write_json_line(&mut writer, &envelope).await?;
                }
            }
        }
    }

    writer.flush().await?;
    Ok(())
}

fn extract_rpc_id(val: &Value) -> Option<Value> {
    let obj = val.as_object()?;
    let id = obj.get("id")?;
    if id.is_string() || id.is_number() || id.is_null() {
        Some(id.clone())
    } else {
        None
    }
}

async fn write_json_line<W: AsyncWrite + Unpin>(writer: &mut W, payload: &Value) -> Result<()> {
    let mut line = serde_json::to_string(payload)?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stdio_bridge_handles_requests_202_notifications_malformed_json_and_http_errors() {
        let input = concat!(
            "\n",
            "not valid json\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"phone_list\"}}\n",
        );

        let reader = BufReader::new(input.as_bytes());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        run_mcp_stdio_bridge(reader, &mut stdout, &mut stderr, |body| async move {
            let v: Value = serde_json::from_str(&body).unwrap();
            match v["method"].as_str().unwrap() {
                "ping" => Ok((200, r#"{"jsonrpc":"2.0","id":1,"result":{}}"#.to_string())),
                "notifications/initialized" => Ok((202, String::new())),
                "tools/list" => Ok((
                    401,
                    r#"{"ok":false,"error":{"code":"unauthorized","message":"bad token"}}"#
                        .to_string(),
                )),
                "tools/call" => Err(anyhow::anyhow!("connection refused")),
                other => panic!("unexpected method {other}"),
            }
        })
        .await
        .unwrap();

        let out_str = String::from_utf8(stdout).unwrap();
        let lines: Vec<Value> = out_str
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();

        // 4 stdout lines: parse error, ping ok, 401 wrapped error, transport wrapped error
        // (notification 202 was silently swallowed!)
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0]["error"]["code"], -32700);
        assert_eq!(lines[1]["id"], 1);
        assert_eq!(lines[1]["result"], json!({}));
        assert_eq!(lines[2]["id"], 2);
        assert_eq!(lines[2]["error"]["code"], -32001);
        assert_eq!(lines[2]["error"]["message"], "bad token");
        assert_eq!(lines[3]["id"], 3);
        assert_eq!(lines[3]["error"]["code"], -32000);
        assert!(lines[3]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("connection refused"));
    }
}
