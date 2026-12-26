//! Cross-platform ADB controller, mutually authenticated Portal APK RPC client,
//! symlink-safe `push_media`, and live Android video frame pipeline (`koi-adb`).

pub mod exec;
pub mod media;
pub mod portal;
pub mod portal_crypto;
pub mod stream;

pub use exec::{
    enable_portal_services, format_posix_shell_args, merge_accessibility_services,
    parse_devices_output, resolve_adb_binary, validate_android_prop, validate_forward_spec,
    validate_localabstract_name, AdbClient, DEFAULT_ADB_TIMEOUT, PORTAL_ACCESSIBILITY_SERVICE,
    PORTAL_ACCESSIBILITY_SERVICE_FQCN, PORTAL_IME_SERVICE, PORTAL_PACKAGE, TRANSFER_ADB_TIMEOUT,
};
pub use media::{
    validate_and_stage_media, validate_path_ancestors_no_symlinks, MediaPusher,
    REMOTE_KOI_MEDIA_DIR,
};
pub use portal::{
    map_android_keycode, provision_portal, HttpPortalClient, ProvisionTier,
    MAX_PORTAL_RESPONSE_BYTES, MIN_TIER2_SDK_INT, PORTAL_REMOTE_PORT, PORTAL_REQUEST_TIMEOUT,
    TIER1_EXEC_IN_CMD, TIER2_REMOTE_FILES_DIR, TIER2_REMOTE_TOKEN_PATH, TOKEN_RELOAD_ACTION,
    TOKEN_RELOAD_RECEIVER,
};
pub use portal_crypto::{
    generate_nonce, generate_portal_token, sha256_hex, EncryptedSecretPayload, PortalKeys,
    AES_KEY_DOMAIN, GCM_IV_BYTES, GCM_TAG_BYTES, HMAC_KEY_DOMAIN, MAX_SECRET_PLAINTEXT_BYTES,
    PORTAL_TOKEN_PREFIX,
};
pub use stream::{
    build_ffmpeg_args, build_scrcpy_server_command, encode_png_to_scaled_jpeg, format_scid,
    generate_scid, parse_jpeg_dimensions, FrameCache, MjpegStreamSplitter, ScrcpyFfmpegSource,
    ScrcpyStreamConfig, ScreencapFallbackSource, DEFAULT_SCREENCAP_JPEG_QUALITY,
    MAX_MJPEG_FRAME_BYTES, REMOTE_SCRCPY_SERVER_PATH,
};
