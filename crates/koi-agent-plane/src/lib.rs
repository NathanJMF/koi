//! Loopback Agent Plane HTTP + Streamable MCP server, compact `@eN` YAML snapshots,
//! mandatory opaque visual redaction, and Set-of-Mark annotations for Koi.

pub mod annotate;
pub mod auth;
pub mod mcp;
pub mod server;
pub mod snapshot;
pub mod tools;

pub use annotate::{redact_and_annotate, AnnotatedScreenshot, REDACTION_PADDING_PX};
pub use auth::{
    AgentTokenRecordSummary, AgentTokenStore, AuthRateLimiter, AuthenticatedAgent,
    IssueAgentTokenOptions, IssuedAgentToken, AGENT_TOKEN_PREFIX,
};
pub use mcp::{
    McpHandler, McpHttpResponse, DEFAULT_MCP_PROTOCOL_VERSION, MCP_SERVER_NAME, MCP_SERVER_VERSION,
    SUPPORTED_MCP_PROTOCOL_VERSIONS,
};
pub use server::{
    build_router, AgentPlaneConfig, AgentPlaneServer, AgentPlaneState, DEFAULT_AGENT_PLANE_HOST,
    DEFAULT_AGENT_PLANE_PORT, DEFAULT_MAX_BODY_BYTES,
};
pub use snapshot::{
    build_snapshot, check_epoch, collect_redaction_rects, is_valid_element_ref,
    union_redaction_rects, RefCache, ResolvedRef, SnapshotOptions, SnapshotResult,
    DEFAULT_SNAPSHOT_MAX_CHARS, KEEPER_REDACTED_VALUE,
};
pub use tools::{
    tool_definitions, McpToolDefinition, PhoneScreenshotResponse, ToolRouter, ALLOWED_PHONE_KEYS,
    TOOL_NAMES,
};
