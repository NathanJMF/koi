//! Streamable HTTP JSON-RPC 2.0 MCP handler (`POST /mcp`).

use std::sync::Arc;

use http::StatusCode;
use serde_json::{json, Value};

use koi_core::{ErrorPayload, KoiError};

use crate::auth::AuthenticatedAgent;
use crate::tools::{tool_definitions, PhoneScreenshotResponse, ToolRouter};

/// MCP protocol versions accepted by Koi Agent Plane.
pub const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];
/// Default negotiated MCP protocol version.
pub const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2025-03-26";
/// Server name advertised in MCP `initialize`.
pub const MCP_SERVER_NAME: &str = "koi";
/// Server version advertised in MCP `initialize`.
pub const MCP_SERVER_VERSION: &str = "0.1.0";

/// HTTP response emitted by [`McpHandler::handle_message`].
#[derive(Debug, Clone)]
pub struct McpHttpResponse {
    pub status: StatusCode,
    /// `None` for accepted JSON-RPC notifications (`202 Accepted` with empty body).
    pub body: Option<Value>,
}

/// Streamable HTTP JSON-RPC 2.0 MCP dispatcher backed by [`ToolRouter`].
pub struct McpHandler {
    router: Arc<ToolRouter>,
    server_name: String,
    version: String,
}

impl McpHandler {
    /// Creates a new [`McpHandler`] serving the 17-tool Koi catalog.
    pub fn new(router: Arc<ToolRouter>) -> Self {
        Self {
            router,
            server_name: MCP_SERVER_NAME.to_string(),
            version: MCP_SERVER_VERSION.to_string(),
        }
    }

    /// Handles a single decoded JSON-RPC 2.0 payload on `POST /mcp`.
    pub async fn handle_message(
        &self,
        payload: Value,
        agent: &AuthenticatedAgent,
    ) -> McpHttpResponse {
        let Some(obj) = payload.as_object() else {
            return McpHttpResponse {
                status: StatusCode::BAD_REQUEST,
                body: Some(make_rpc_error(
                    Value::Null,
                    -32600,
                    "Invalid Request: expected JSON-RPC 2.0 object",
                    None,
                )),
            };
        };

        let has_id = obj.contains_key("id");
        let id = obj
            .get("id")
            .filter(|v| v.is_string() || v.is_number() || v.is_null())
            .cloned()
            .unwrap_or(Value::Null);

        let jsonrpc_ok = obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
        let method = obj.get("method").and_then(Value::as_str).unwrap_or("");
        if !jsonrpc_ok || method.is_empty() {
            return McpHttpResponse {
                status: StatusCode::BAD_REQUEST,
                body: Some(make_rpc_error(
                    id,
                    -32600,
                    "Invalid Request: jsonrpc must be \"2.0\" and method must be a non-empty string",
                    None,
                )),
            };
        }

        // JSON-RPC 2.0 Notification (no `id` field): acknowledge with 202 Accepted and empty body.
        if !has_id {
            return McpHttpResponse {
                status: StatusCode::ACCEPTED,
                body: None,
            };
        }

        let params = obj
            .get("params")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();

        match method {
            "initialize" => {
                let requested = params.get("protocolVersion").and_then(Value::as_str);
                let negotiated = match requested {
                    Some(v) if SUPPORTED_MCP_PROTOCOL_VERSIONS.contains(&v) => v,
                    _ => DEFAULT_MCP_PROTOCOL_VERSION,
                };
                McpHttpResponse {
                    status: StatusCode::OK,
                    body: Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": negotiated,
                            "capabilities": {
                                "tools": {}
                            },
                            "serverInfo": {
                                "name": self.server_name,
                                "version": self.version
                            }
                        }
                    })),
                }
            }

            "ping" => McpHttpResponse {
                status: StatusCode::OK,
                body: Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {}
                })),
            },

            "tools/list" => McpHttpResponse {
                status: StatusCode::OK,
                body: Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": tool_definitions()
                    }
                })),
            },

            "tools/call" => {
                let Some(tool_name) = params
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    return McpHttpResponse {
                        status: StatusCode::OK,
                        body: Some(make_rpc_error(
                            id,
                            -32602,
                            "Invalid params: tools/call requires a non-empty string \"name\"",
                            None,
                        )),
                    };
                };

                let tool_args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                match self.router.invoke(tool_name, tool_args, agent).await {
                    Ok(result) => McpHttpResponse {
                        status: StatusCode::OK,
                        body: Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": format_mcp_tool_success(tool_name, result)
                        })),
                    },
                    Err(err) => self.format_mcp_tool_error(id, err),
                }
            }

            other => McpHttpResponse {
                status: StatusCode::OK,
                body: Some(make_rpc_error(
                    id,
                    -32601,
                    &format!("Method not found: {other}"),
                    None,
                )),
            },
        }
    }

    fn format_mcp_tool_error(&self, id: Value, err: KoiError) -> McpHttpResponse {
        let scrubbed_msg = self.router.redactor().scrub(&err.to_string());
        let payload = ErrorPayload {
            code: err.error_code().to_string(),
            message: scrubbed_msg.clone(),
            retryable: err.retryable(),
            details: None,
        };
        let payload_json = serde_json::to_value(&payload).unwrap_or_else(|_| json!({}));

        match err {
            KoiError::ScopeDenied(_) | KoiError::Forbidden(_) => McpHttpResponse {
                status: StatusCode::FORBIDDEN,
                body: Some(make_rpc_error(
                    id,
                    -32003,
                    &scrubbed_msg,
                    Some(payload_json),
                )),
            },
            KoiError::InvalidInput(_) => McpHttpResponse {
                status: StatusCode::OK,
                body: Some(make_rpc_error(
                    id,
                    -32602,
                    &scrubbed_msg,
                    Some(payload_json),
                )),
            },
            _ => McpHttpResponse {
                status: StatusCode::OK,
                body: Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "isError": true,
                        "content": [
                            {
                                "type": "text",
                                "text": serde_json::to_string(&payload).unwrap_or_default()
                            }
                        ],
                        "structuredContent": payload_json
                    }
                })),
            },
        }
    }
}

fn format_mcp_tool_success(tool_name: &str, result: Value) -> Value {
    if tool_name == "phone_screenshot" {
        if let Ok(shot) = serde_json::from_value::<PhoneScreenshotResponse>(result.clone()) {
            let meta = json!({
                "sessionId": shot.session_id,
                "mimeType": shot.mime_type,
                "width": shot.width,
                "height": shot.height,
                "redacted": shot.redacted,
                "annotated": shot.annotated,
                "redactionCount": shot.redaction_count,
                "labelCount": shot.label_count,
                "uiEpoch": shot.ui_epoch,
            });
            return json!({
                "content": [
                    {
                        "type": "image",
                        "data": shot.data_base64,
                        "mimeType": shot.mime_type
                    },
                    {
                        "type": "text",
                        "text": serde_json::to_string(&meta).unwrap_or_default()
                    }
                ],
                "structuredContent": result,
                "isError": false
            });
        }
    }

    json!({
        "content": [
            {
                "type": "text",
                "text": serde_json::to_string(&result).unwrap_or_default()
            }
        ],
        "structuredContent": result,
        "isError": false
    })
}

fn make_rpc_error(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut err_obj = json!({
        "code": code,
        "message": message,
    });
    if let Some(d) = data {
        err_obj["data"] = d;
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": err_obj
    })
}
