//! Plain HTTP/1.1 loopback client (`hyper` + `http`) for Koi Agent Plane (`127.0.0.1:17422`).
//! Zero TLS overhead on loopback.

use anyhow::{anyhow, bail, Context, Result};
use http::{header, Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::TcpStream;

use crate::config::AgentCliConfig;

/// Plain loopback HTTP/1.1 client for Koi Agent Plane.
#[derive(Debug, Clone)]
pub struct AgentHttpClient {
    config: AgentCliConfig,
}

impl AgentHttpClient {
    /// Creates a new [`AgentHttpClient`].
    pub fn new(config: AgentCliConfig) -> Self {
        Self { config }
    }

    /// Invokes `POST /api/v1/tools/{tool_name}` and extracts the `result` payload on HTTP 200.
    pub async fn invoke_tool(&self, tool_name: &str, args: Value) -> Result<Value> {
        let path = format!("/api/v1/tools/{tool_name}");
        let body = serde_json::to_string(&args)?;
        let (status, resp_body) = self.request(Method::POST, &path, Some(body)).await?;

        let parsed: Value = serde_json::from_str(&resp_body).unwrap_or_else(|_| {
            serde_json::json!({
                "ok": false,
                "error": {
                    "code": "invalid_response",
                    "message": format!("non-JSON response (HTTP {status}): {resp_body}")
                }
            })
        });

        if (200..300).contains(&status) {
            if let Some(result) = parsed.get("result") {
                return Ok(result.clone());
            }
            return Ok(parsed);
        }

        let err_code = parsed
            .pointer("/error/code")
            .and_then(Value::as_str)
            .unwrap_or("http_error");
        let err_msg = parsed
            .pointer("/error/message")
            .and_then(Value::as_str)
            .unwrap_or(resp_body.as_str());
        bail!("Agent Plane error ({status} {err_code}): {err_msg}")
    }

    /// Forwards a raw JSON-RPC 2.0 frame to `POST /mcp` and returns `(status_code, response_body)`.
    pub async fn post_mcp(&self, raw_json: String) -> Result<(u16, String)> {
        self.request(Method::POST, "/mcp", Some(raw_json)).await
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<String>,
    ) -> Result<(u16, String)> {
        let full_url = format!("{}{}", self.config.url.trim_end_matches('/'), path);
        let uri: Uri = full_url
            .parse()
            .with_context(|| format!("invalid Agent Plane URI '{full_url}'"))?;

        let host = uri
            .host()
            .ok_or_else(|| anyhow!("Agent Plane URI missing host: '{full_url}'"))?;
        let port = uri.port_u16().unwrap_or(80);
        let connect_addr = format!("{host}:{port}");
        let host_header = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };

        let stream = TcpStream::connect(&connect_addr)
            .await
            .with_context(|| format!("failed to connect to Koi Agent Plane at {connect_addr}"))?;
        let io = TokioIo::new(stream);

        let (mut sender, conn) = http1::handshake(io)
            .await
            .context("Agent Plane HTTP/1.1 handshake failed")?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req_path = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or(path);
        let payload = body.unwrap_or_default();

        let req = Request::builder()
            .method(method)
            .uri(req_path)
            .header(header::HOST, host_header)
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", self.config.token),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json")
            .body(Full::new(Bytes::from(payload)))
            .context("failed to build Agent Plane HTTP request")?;

        let resp = sender
            .send_request(req)
            .await
            .context("Agent Plane HTTP request failed")?;
        let status = resp.status().as_u16();
        let collected = resp
            .into_body()
            .collect()
            .await
            .context("failed to read Agent Plane response body")?
            .to_bytes();
        let text = String::from_utf8_lossy(&collected).into_owned();
        Ok((status, text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn agent_http_client_invokes_tool_and_posts_mcp_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = format!("ftk_{}", "55".repeat(32));
        let expected_auth = format!("authorization: bearer {token}");

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                assert!(req.to_ascii_lowercase().contains(&expected_auth));
                if req.starts_with("POST /api/v1/tools/phone_list ") {
                    let body = r#"{"ok":true,"result":{"sessions":[]}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                } else if req.starts_with("POST /mcp ") {
                    let resp =
                        "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    sock.write_all(resp.as_bytes()).await.unwrap();
                } else {
                    panic!("unexpected request: {req}");
                }
            }
        });

        let client = AgentHttpClient::new(AgentCliConfig {
            url: format!("http://{addr}"),
            token,
        });

        let list = client
            .invoke_tool("phone_list", serde_json::json!({ "includeClosed": false }))
            .await
            .unwrap();
        assert_eq!(list["sessions"], serde_json::json!([]));

        let (status, body) = client
            .post_mcp(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string())
            .await
            .unwrap();
        assert_eq!(status, 202);
        assert!(body.is_empty());

        server.await.unwrap();
    }
}
