//! Exact 22-byte big-endian Fish Owner Plane v1.2 binary screencast frame (`FT`) codec.

use std::fmt;

use koi_core::validate::validate_session_id;
use koi_core::viewport::MAX_VIEWPORT_HEIGHT;

/// Magic header bytes `"FT"` (`0x4654`).
pub const BINARY_FRAME_MAGIC: u16 = 0x4654;
/// Binary frame protocol version (`1`).
pub const BINARY_FRAME_VERSION: u8 = 1;
/// Fixed big-endian binary frame header size in bytes (`22`).
pub const BINARY_FRAME_HEADER_FIXED_BYTES: usize = 22;
/// Minimum UTF-8 `sessionId` byte length (`1`).
pub const BINARY_FRAME_MIN_SESSION_ID_BYTES: usize = 1;
/// Maximum UTF-8 `sessionId` byte length (`128`).
pub const BINARY_FRAME_MAX_SESSION_ID_BYTES: usize = 128;
/// Minimum valid binary frame size: 22-byte header + 1-byte sessionId + 2-byte JPEG SOI (`25`).
pub const BINARY_FRAME_MIN_BYTES: usize =
    BINARY_FRAME_HEADER_FIXED_BYTES + BINARY_FRAME_MIN_SESSION_ID_BYTES + 2;
/// Maximum JPEG payload size (`4 MiB`).
pub const BINARY_FRAME_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Bit 0: immediate capture frame (bypasses per-client credit window).
pub const BINARY_FRAME_FLAG_IMMEDIATE: u8 = 1;
/// Bit 1: reserved WebP flag (must remain 0 on Koi encode).
pub const BINARY_FRAME_FLAG_WEBP: u8 = 2;
/// Bit 2: takeover tier frame.
pub const BINARY_FRAME_FLAG_TAKEOVER: u8 = 4;

const JPEG_SOI_0: u8 = 0xff;
const JPEG_SOI_1: u8 = 0xd8;

/// Machine-readable error codes matching Fish `@fish/protocol` `BinaryFrameErrorCode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinaryFrameErrorCode {
    FrameTooShort,
    InvalidMagic,
    UnsupportedVersion,
    InvalidFlags,
    InvalidSeq,
    InvalidTimestamp,
    InvalidDimensions,
    InvalidSessionIdLength,
    TruncatedHeader,
    InvalidSessionId,
    PayloadTooSmall,
    PayloadTooLarge,
    InvalidJpegMagic,
}

impl BinaryFrameErrorCode {
    /// Exact snake_case string matching Fish `contract-vectors/v1.json`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FrameTooShort => "frame_too_short",
            Self::InvalidMagic => "invalid_magic",
            Self::UnsupportedVersion => "unsupported_version",
            Self::InvalidFlags => "invalid_flags",
            Self::InvalidSeq => "invalid_seq",
            Self::InvalidTimestamp => "invalid_timestamp",
            Self::InvalidDimensions => "invalid_dimensions",
            Self::InvalidSessionIdLength => "invalid_session_id_length",
            Self::TruncatedHeader => "truncated_header",
            Self::InvalidSessionId => "invalid_session_id",
            Self::PayloadTooSmall => "payload_too_small",
            Self::PayloadTooLarge => "payload_too_large",
            Self::InvalidJpegMagic => "invalid_jpeg_magic",
        }
    }
}

impl fmt::Display for BinaryFrameErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured binary frame encode/decode error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryFrameError {
    pub code: BinaryFrameErrorCode,
    pub message: String,
}

impl BinaryFrameError {
    pub fn new(code: BinaryFrameErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for BinaryFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for BinaryFrameError {}

/// Input parameters for encoding a Fish `v1.2` binary screencast frame.
#[derive(Debug, Clone, Copy)]
pub struct EncodeBinaryFrameInput<'a> {
    pub session_id: &'a str,
    pub seq: u32,
    pub timestamp_ms: f64,
    pub viewport_width: u16,
    pub viewport_height: u16,
    pub flags: u8,
    pub payload: &'a [u8],
}

/// Validated, zero-copy decoded Fish `v1.2` binary screencast frame.
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedBinaryFrame<'a> {
    pub version: u8,
    pub flags: u8,
    pub seq: u32,
    pub timestamp_ms: f64,
    pub viewport_width: u16,
    pub viewport_height: u16,
    pub session_id: String,
    pub immediate_capture: bool,
    pub takeover_tier: bool,
    pub jpeg_bytes: &'a [u8],
}

/// Encodes a Fish Owner Plane `v1.2` binary screencast frame.
///
/// Wire layout (big-endian):
/// - `[0..2]`   `u16 BE` magic `0x4654` (`"FT"`)
/// - `[2]`      `u8`     version `1`
/// - `[3]`      `u8`     flags (`bit0=immediate`, `bit1=reserved(0)`, `bit2=takeover`)
/// - `[4..8]`   `u32 BE` `seq >= 1`
/// - `[8..16]`  `f64 BE` `timestampMs` (finite `>= 0.0`)
/// - `[16..18]` `u16 BE` `viewportWidth` (`1..=65535`)
/// - `[18..20]` `u16 BE` `viewportHeight` (`1..=65535`, clamped `<= 2160`)
/// - `[20..22]` `u16 BE` `sessionIdLen` (`1..=128`)
/// - `[22..22+N]` UTF-8 `sessionId` (`^[a-zA-Z0-9_-]{1,128}$`)
/// - `[22+N..]` raw JPEG bytes (`0xFF 0xD8`, `2..=4_194_304` bytes)
pub fn encode_binary_frame(
    input: &EncodeBinaryFrameInput<'_>,
) -> Result<Vec<u8>, BinaryFrameError> {
    let session_bytes = input.session_id.as_bytes();
    if session_bytes.len() < BINARY_FRAME_MIN_SESSION_ID_BYTES
        || session_bytes.len() > BINARY_FRAME_MAX_SESSION_ID_BYTES
    {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::InvalidSessionIdLength,
            format!(
                "sessionId length must be 1..=128, got {}",
                session_bytes.len()
            ),
        ));
    }
    if validate_session_id(input.session_id).is_err() {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::InvalidSessionId,
            format!("invalid sessionId: {:?}", input.session_id),
        ));
    }

    if (input.flags & BINARY_FRAME_FLAG_WEBP) != 0 {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::InvalidFlags,
            "reserved bit1 (webp) must be 0",
        ));
    }

    if input.seq < 1 {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::InvalidSeq,
            format!("seq must be >= 1, got {}", input.seq),
        ));
    }

    if !input.timestamp_ms.is_finite() || input.timestamp_ms < 0.0 {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::InvalidTimestamp,
            format!(
                "timestampMs must be finite and >= 0.0, got {}",
                input.timestamp_ms
            ),
        ));
    }

    if input.viewport_width < 1 || input.viewport_height < 1 {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::InvalidDimensions,
            format!(
                "viewport dimensions must be >= 1, got {}x{}",
                input.viewport_width, input.viewport_height
            ),
        ));
    }

    let clamped_height = input.viewport_height.min(MAX_VIEWPORT_HEIGHT as u16);

    let payload_len = input.payload.len();
    if payload_len < 2 {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::PayloadTooSmall,
            format!("JPEG payload must be >= 2 bytes, got {payload_len}"),
        ));
    }
    if payload_len > BINARY_FRAME_MAX_PAYLOAD_BYTES {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::PayloadTooLarge,
            format!(
                "JPEG payload exceeds {BINARY_FRAME_MAX_PAYLOAD_BYTES} bytes, got {payload_len}"
            ),
        ));
    }
    if input.payload[0] != JPEG_SOI_0 || input.payload[1] != JPEG_SOI_1 {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::InvalidJpegMagic,
            "binary frame payload must start with JPEG SOI (0xFF 0xD8)",
        ));
    }

    let total_len = BINARY_FRAME_HEADER_FIXED_BYTES + session_bytes.len() + payload_len;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&BINARY_FRAME_MAGIC.to_be_bytes());
    out.push(BINARY_FRAME_VERSION);
    out.push(input.flags);
    out.extend_from_slice(&input.seq.to_be_bytes());
    out.extend_from_slice(&input.timestamp_ms.to_be_bytes());
    out.extend_from_slice(&input.viewport_width.to_be_bytes());
    out.extend_from_slice(&clamped_height.to_be_bytes());
    out.extend_from_slice(&(session_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(session_bytes);
    out.extend_from_slice(input.payload);
    Ok(out)
}

/// Strictly validates and decodes a Fish Owner Plane `v1.2` binary screencast frame.
pub fn decode_binary_frame(input: &[u8]) -> Result<DecodedBinaryFrame<'_>, BinaryFrameError> {
    if input.len() < BINARY_FRAME_MIN_BYTES {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::FrameTooShort,
            format!(
                "binary frame too short: expected >= {BINARY_FRAME_MIN_BYTES} bytes, got {}",
                input.len()
            ),
        ));
    }

    let magic = u16::from_be_bytes([input[0], input[1]]);
    if magic != BINARY_FRAME_MAGIC {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::InvalidMagic,
            format!("invalid magic: expected 0x4654, got 0x{magic:04x}"),
        ));
    }

    let version = input[2];
    if version != BINARY_FRAME_VERSION {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::UnsupportedVersion,
            format!(
                "unsupported binary frame version: expected {BINARY_FRAME_VERSION}, got {version}"
            ),
        ));
    }

    let flags = input[3];
    let seq = u32::from_be_bytes([input[4], input[5], input[6], input[7]]);
    if seq < 1 {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::InvalidSeq,
            format!("seq must be >= 1, got {seq}"),
        ));
    }

    let timestamp_ms = f64::from_be_bytes([
        input[8], input[9], input[10], input[11], input[12], input[13], input[14], input[15],
    ]);
    if !timestamp_ms.is_finite() || timestamp_ms < 0.0 {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::InvalidTimestamp,
            format!("timestampMs must be finite and >= 0.0, got {timestamp_ms}"),
        ));
    }

    let viewport_width = u16::from_be_bytes([input[16], input[17]]);
    let viewport_height = u16::from_be_bytes([input[18], input[19]]);
    if viewport_width < 1 || viewport_height < 1 {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::InvalidDimensions,
            format!("viewport dimensions must be >= 1, got {viewport_width}x{viewport_height}"),
        ));
    }

    let session_id_len = u16::from_be_bytes([input[20], input[21]]) as usize;
    if !(BINARY_FRAME_MIN_SESSION_ID_BYTES..=BINARY_FRAME_MAX_SESSION_ID_BYTES)
        .contains(&session_id_len)
    {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::InvalidSessionIdLength,
            format!("sessionIdLen must be in 1..=128, got {session_id_len}"),
        ));
    }

    let payload_offset = BINARY_FRAME_HEADER_FIXED_BYTES + session_id_len;
    if payload_offset > input.len() {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::TruncatedHeader,
            format!(
                "binary frame header extends past buffer ({payload_offset} > {})",
                input.len()
            ),
        ));
    }

    let payload_len = input.len() - payload_offset;
    if payload_len < 2 {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::PayloadTooSmall,
            format!("payload too small: expected >= 2 bytes, got {payload_len}"),
        ));
    }
    if payload_len > BINARY_FRAME_MAX_PAYLOAD_BYTES {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::PayloadTooLarge,
            format!("payload exceeds {BINARY_FRAME_MAX_PAYLOAD_BYTES} bytes, got {payload_len}"),
        ));
    }

    let session_id_bytes = &input[BINARY_FRAME_HEADER_FIXED_BYTES..payload_offset];
    let session_id = std::str::from_utf8(session_id_bytes)
        .map_err(|_| {
            BinaryFrameError::new(
                BinaryFrameErrorCode::InvalidSessionId,
                "sessionId is not valid UTF-8",
            )
        })?
        .to_string();

    if validate_session_id(&session_id).is_err() {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::InvalidSessionId,
            format!("sessionId failed validation: {session_id:?}"),
        ));
    }

    let jpeg_bytes = &input[payload_offset..];
    if jpeg_bytes[0] != JPEG_SOI_0 || jpeg_bytes[1] != JPEG_SOI_1 {
        return Err(BinaryFrameError::new(
            BinaryFrameErrorCode::InvalidJpegMagic,
            "payload missing JPEG SOI magic bytes (0xFF 0xD8)",
        ));
    }

    Ok(DecodedBinaryFrame {
        version,
        flags,
        seq,
        timestamp_ms,
        viewport_width,
        viewport_height,
        session_id,
        immediate_capture: (flags & BINARY_FRAME_FLAG_IMMEDIATE) != 0,
        takeover_tier: (flags & BINARY_FRAME_FLAG_TAKEOVER) != 0,
        jpeg_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Official valid binary frame contract vectors mirrored verbatim from Fish `contract-vectors/v1.json`.
    #[test]
    fn contract_vectors_valid_binary_frames_roundtrip_byte_for_byte() {
        struct ValidVector {
            name: &'static str,
            hex: &'static str,
            version: u8,
            flags: u8,
            seq: u32,
            timestamp_ms: f64,
            viewport_width: u16,
            viewport_height: u16,
            session_id: &'static str,
            immediate_capture: bool,
            takeover_tier: bool,
            payload_hex: &'static str,
        }

        let vectors = [
            ValidVector {
                name: "basic_thumb_frame",
                hex: "465401000000000142793d710740000001e0010e0007736573735f3031ffd8ffe000104a4649460001ffd9",
                version: 1,
                flags: 0,
                seq: 1,
                timestamp_ms: 1_734_480_000_000.0,
                viewport_width: 480,
                viewport_height: 270,
                session_id: "sess_01",
                immediate_capture: false,
                takeover_tier: false,
                payload_hex: "ffd8ffe000104a4649460001ffd9",
            },
            ValidVector {
                name: "takeover_immediate_frame",
                hex: "465401050000002a42793d71078e280005a003840010736573732d74616b656f7665725f3939ffd8ffe000104a4649460001ffd9",
                version: 1,
                flags: 5,
                seq: 42,
                timestamp_ms: 1_734_480_001_250.5,
                viewport_width: 1440,
                viewport_height: 900,
                session_id: "sess-takeover_99",
                immediate_capture: true,
                takeover_tier: true,
                payload_hex: "ffd8ffe000104a4649460001ffd9",
            },
        ];

        for v in vectors {
            let wire = hex::decode(v.hex).expect("valid hex");
            let decoded = decode_binary_frame(&wire)
                .unwrap_or_else(|e| panic!("vector '{}' failed decode: {e}", v.name));
            assert_eq!(decoded.version, v.version, "vector {}", v.name);
            assert_eq!(decoded.flags, v.flags, "vector {}", v.name);
            assert_eq!(decoded.seq, v.seq, "vector {}", v.name);
            assert_eq!(decoded.timestamp_ms, v.timestamp_ms, "vector {}", v.name);
            assert_eq!(
                decoded.viewport_width, v.viewport_width,
                "vector {}",
                v.name
            );
            assert_eq!(
                decoded.viewport_height, v.viewport_height,
                "vector {}",
                v.name
            );
            assert_eq!(decoded.session_id, v.session_id, "vector {}", v.name);
            assert_eq!(
                decoded.immediate_capture, v.immediate_capture,
                "vector {}",
                v.name
            );
            assert_eq!(decoded.takeover_tier, v.takeover_tier, "vector {}", v.name);
            assert_eq!(
                hex::encode(decoded.jpeg_bytes),
                v.payload_hex,
                "vector {}",
                v.name
            );

            let payload = hex::decode(v.payload_hex).expect("valid payload hex");
            let encoded = encode_binary_frame(&EncodeBinaryFrameInput {
                session_id: v.session_id,
                seq: v.seq,
                timestamp_ms: v.timestamp_ms,
                viewport_width: v.viewport_width,
                viewport_height: v.viewport_height,
                flags: v.flags,
                payload: &payload,
            })
            .unwrap_or_else(|e| panic!("vector '{}' failed encode: {e}", v.name));
            assert_eq!(hex::encode(&encoded), v.hex, "vector {}", v.name);
        }
    }

    /// Official invalid binary frame contract vectors mirrored verbatim from Fish `contract-vectors/v1.json`.
    #[test]
    fn contract_vectors_invalid_binary_frames_return_exact_error_codes() {
        let invalid_vectors: &[(&str, &str, &str)] = &[
            (
                "too_short_24_bytes",
                "465401000000000142793d710740000001e0010e00077365",
                "frame_too_short",
            ),
            (
                "bad_magic",
                "465801000000000142793d710740000001e0010e0007736573735f3031ffd8ffe000104a4649460001ffd9",
                "invalid_magic",
            ),
            (
                "unsupported_version_2",
                "465402000000000142793d710740000001e0010e0007736573735f3031ffd8ffe000104a4649460001ffd9",
                "unsupported_version",
            ),
            (
                "zero_seq",
                "465401000000000042793d710740000001e0010e0007736573735f3031ffd8ffe000104a4649460001ffd9",
                "invalid_seq",
            ),
            (
                "zero_session_id_length",
                "465401000000000142793d710740000001e0010e0000736573735f3031ffd8ffe000104a4649460001ffd9",
                "invalid_session_id_length",
            ),
            (
                "session_id_length_129",
                "465401000000000142793d710740000001e0010e0081736573735f3031ffd8ffe000104a4649460001ffd9",
                "invalid_session_id_length",
            ),
            (
                "invalid_session_id_chars",
                "465401000000000142793d710740000001e0010e00072f6573735f3031ffd8ffe000104a4649460001ffd9",
                "invalid_session_id",
            ),
            (
                "truncated_header",
                "465401000000000142793d710740000001e0010e001e73657373",
                "truncated_header",
            ),
            (
                "non_jpeg_payload_magic",
                "465401000000000142793d710740000001e0010e0007736573735f30318950ffe000104a4649460001ffd9",
                "invalid_jpeg_magic",
            ),
        ];

        for (name, hex_str, expected_code) in invalid_vectors {
            let wire = hex::decode(hex_str).expect("valid hex");
            let err = decode_binary_frame(&wire)
                .expect_err(&format!("vector '{name}' should have failed"));
            assert_eq!(
                err.code.as_str(),
                *expected_code,
                "vector '{name}' returned wrong error code: {err}"
            );
        }
    }

    #[test]
    fn encode_enforces_height_clamp_reserved_flag_and_payload_bounds() {
        let jpeg = [0xff, 0xd8, 0xff, 0xd9];

        // Height > 2160 is clamped to 2160 on encode so Fishtank ViewportSchema is never violated.
        let encoded = encode_binary_frame(&EncodeBinaryFrameInput {
            session_id: "phone_0123456789abcdef",
            seq: 1,
            timestamp_ms: 100.0,
            viewport_width: 1080,
            viewport_height: 2400,
            flags: BINARY_FRAME_FLAG_TAKEOVER,
            payload: &jpeg,
        })
        .unwrap();
        let decoded = decode_binary_frame(&encoded).unwrap();
        assert_eq!(decoded.viewport_width, 1080);
        assert_eq!(decoded.viewport_height, 2160);
        assert!(decoded.takeover_tier);
        assert!(!decoded.immediate_capture);

        // Reserved webp flag bit1 rejected on encode.
        let err = encode_binary_frame(&EncodeBinaryFrameInput {
            session_id: "phone_0123456789abcdef",
            seq: 1,
            timestamp_ms: 100.0,
            viewport_width: 720,
            viewport_height: 1280,
            flags: BINARY_FRAME_FLAG_WEBP,
            payload: &jpeg,
        })
        .unwrap_err();
        assert_eq!(err.code, BinaryFrameErrorCode::InvalidFlags);

        // Negative or NaN timestamp rejected.
        let err_ts = encode_binary_frame(&EncodeBinaryFrameInput {
            session_id: "phone_0123456789abcdef",
            seq: 1,
            timestamp_ms: f64::NAN,
            viewport_width: 720,
            viewport_height: 1280,
            flags: 0,
            payload: &jpeg,
        })
        .unwrap_err();
        assert_eq!(err_ts.code, BinaryFrameErrorCode::InvalidTimestamp);

        // Payload > 4 MiB rejected.
        let mut huge = vec![0u8; BINARY_FRAME_MAX_PAYLOAD_BYTES + 1];
        huge[0] = 0xff;
        huge[1] = 0xd8;
        let err_huge = encode_binary_frame(&EncodeBinaryFrameInput {
            session_id: "phone_0123456789abcdef",
            seq: 1,
            timestamp_ms: 100.0,
            viewport_width: 720,
            viewport_height: 1280,
            flags: 0,
            payload: &huge,
        })
        .unwrap_err();
        assert_eq!(err_huge.code, BinaryFrameErrorCode::PayloadTooLarge);
    }
}
