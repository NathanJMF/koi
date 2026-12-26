//! Live Android video frame pipeline (`ScrcpyFfmpegSource` and `ScreencapFallbackSource`
//! implementing [`koi_core::FrameSource`]) with pure-Rust JPEG SOF0/SOF2 dimension parsing,
//! bounded `4 MiB` MJPEG splitting, rotation-aware `ViewportScaler` updates, and privacy mask cache guard.

use std::io::Cursor;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use image::codecs::jpeg::JpegEncoder;
use image::imageops::FilterType;
use image::ImageFormat;
use koi_core::{
    validate_adb_serial, validate_scrcpy_version, AdbExec, FrameData, FrameSource, KoiError,
    KoiResult, ViewportScaler, MAX_VIEWPORT_HEIGHT,
};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::{broadcast, Mutex};
use tokio::task::JoinHandle;
use tokio::time::sleep;
use tracing::{debug, warn};

use crate::exec::AdbClient;

/// Remote device path where `scrcpy-server.jar` is pushed.
pub const REMOTE_SCRCPY_SERVER_PATH: &str = "/data/local/tmp/koi-scrcpy-server.jar";
/// Hard upper bound on a single MJPEG frame (`4 MiB`), matching Fish Owner Plane binary frame limit.
pub const MAX_MJPEG_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Default JPEG quality for `ScreencapFallbackSource`.
pub const DEFAULT_SCREENCAP_JPEG_QUALITY: u8 = 80;
/// Broadcast channel capacity for live frames.
const FRAME_BROADCAST_CAPACITY: usize = 8;

/// Generates a unique 31-bit non-zero `scrcpy` session ID (`0x0000_0001..=0x7fff_ffff`).
pub fn generate_scid() -> u32 {
    loop {
        let mut raw = [0u8; 4];
        OsRng.fill_bytes(&mut raw);
        let val = u32::from_be_bytes(raw) & 0x7fff_ffff;
        if val != 0 {
            return val;
        }
    }
}

/// Formats a 31-bit `scrcpy` session ID as 8-character lowercase hex (`%08x`).
pub fn format_scid(scid: u32) -> String {
    format!("{scid:08x}")
}

/// Builds the exact `scrcpy-server` invocation command for raw Annex-B H.264 streaming.
///
/// Validates `version` (`^[0-9]+(\.[0-9]+)*$`) and `scid` (`1..=0x7fff_ffff`), computes
/// `max_size = scaler.scrcpy_max_size()` (`<= 2160`, multiple of 8), and enforces
/// `cleanup=false`, `audio=false`, `control=false`, `raw_stream=true`, `tunnel_forward=true`.
pub fn build_scrcpy_server_command(
    version: &str,
    scid: u32,
    scaler: &ViewportScaler,
    max_fps: u32,
) -> KoiResult<String> {
    validate_scrcpy_version(version)?;
    if scid == 0 || scid > 0x7fff_ffff {
        return Err(KoiError::InvalidInput(
            "scrcpy scid must be in 0x00000001..=0x7fffffff".to_string(),
        ));
    }
    let scid_hex = format_scid(scid);
    let max_size = scaler.scrcpy_max_size();
    debug_assert!(max_size <= MAX_VIEWPORT_HEIGHT && max_size % 8 == 0);
    let clamped_fps = max_fps.clamp(1, 60);

    Ok(format!(
        "CLASSPATH={REMOTE_SCRCPY_SERVER_PATH} app_process / com.genymobile.scrcpy.Server {version} \
         scid={scid_hex} max_size={max_size} log_level=info video=true audio=false control=false \
         raw_stream=true tunnel_forward=true cleanup=false max_fps={clamped_fps} \
         video_codec=h264 video_bit_rate=2000000"
    ))
}

/// Returns the exact FFmpeg low-latency H.264 -> MJPEG decoder argv (strictly WITHOUT `-fflags nobuffer`).
pub fn build_ffmpeg_args() -> Vec<&'static str> {
    vec![
        "-hide_banner",
        "-loglevel",
        "error",
        "-probesize",
        "32768",
        "-analyzeduration",
        "0",
        "-flags",
        "low_delay",
        "-threads",
        "1",
        "-f",
        "h264",
        "-i",
        "pipe:0",
        "-fps_mode",
        "passthrough",
        "-strict",
        "unofficial",
        "-pix_fmt",
        "yuvj420p",
        "-f",
        "image2pipe",
        "-vcodec",
        "mjpeg",
        "-q:v",
        "5",
        "-flush_packets",
        "1",
        "pipe:1",
    ]
}

/// Fast pure-Rust JPEG SOF0 (`0xFF 0xC0`) / SOF2 (`0xFF 0xC2`) dimension parser.
///
/// Extracts exact `(width, height)` directly from JPEG headers without full pixel decoding.
pub fn parse_jpeg_dimensions(jpeg: &[u8]) -> KoiResult<(u32, u32)> {
    if jpeg.len() < 4 || jpeg[0] != 0xFF || jpeg[1] != 0xD8 {
        return Err(KoiError::InvalidInput(
            "not a valid JPEG frame (missing SOI 0xFF 0xD8)".to_string(),
        ));
    }

    let mut pos = 2;
    let len = jpeg.len();

    while pos < len {
        // Locate marker prefix 0xFF.
        if jpeg[pos] != 0xFF {
            return Err(KoiError::InvalidInput(
                "malformed JPEG marker stream".to_string(),
            ));
        }
        // Skip padding 0xFF bytes.
        while pos < len && jpeg[pos] == 0xFF {
            pos += 1;
        }
        if pos >= len {
            break;
        }

        let marker = jpeg[pos];
        pos += 1;

        // Standalone markers with no length field.
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        // EOI or SOS (Start of Scan): SOF must appear before scan data.
        if marker == 0xD9 || marker == 0xDA {
            break;
        }

        if pos + 2 > len {
            return Err(KoiError::InvalidInput(
                "truncated JPEG segment length".to_string(),
            ));
        }
        let seg_len = u16::from_be_bytes([jpeg[pos], jpeg[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > len {
            return Err(KoiError::InvalidInput(
                "invalid JPEG segment length".to_string(),
            ));
        }

        // SOF0 (Baseline DCT) or SOF2 (Progressive DCT) — also accept SOF1 (Extended Sequential).
        if matches!(marker, 0xC0..=0xC2) {
            // Layout after 2-byte length: [precision: 1][height: 2 BE][width: 2 BE]...
            if seg_len < 7 {
                return Err(KoiError::InvalidInput(
                    "truncated JPEG SOF segment".to_string(),
                ));
            }
            let height = u16::from_be_bytes([jpeg[pos + 3], jpeg[pos + 4]]) as u32;
            let width = u16::from_be_bytes([jpeg[pos + 5], jpeg[pos + 6]]) as u32;
            if width == 0 || height == 0 {
                return Err(KoiError::InvalidInput(
                    "JPEG SOF reported zero dimensions".to_string(),
                ));
            }
            return Ok((width, height));
        }

        pos += seg_len;
    }

    Err(KoiError::InvalidInput(
        "JPEG frame did not contain a valid SOF0/SOF2 dimension marker".to_string(),
    ))
}

/// Bounded streaming MJPEG SOI (`0xFF 0xD8`) .. EOI (`0xFF 0xD9`) frame extractor.
///
/// Enforces a hard [`MAX_MJPEG_FRAME_BYTES`] (`4 MiB`) cap per frame, safely dropping
/// corrupt or oversized frames and recovering cleanly at the next SOI marker.
#[derive(Debug)]
pub struct MjpegStreamSplitter {
    max_frame_bytes: usize,
    in_frame: bool,
    prev_was_ff: bool,
    buf: Vec<u8>,
    dropped_oversized: u64,
}

impl Default for MjpegStreamSplitter {
    fn default() -> Self {
        Self::new(MAX_MJPEG_FRAME_BYTES)
    }
}

impl MjpegStreamSplitter {
    /// Creates a new splitter with the given hard maximum frame size (clamped to `>= 4`).
    pub fn new(max_frame_bytes: usize) -> Self {
        Self {
            max_frame_bytes: max_frame_bytes.max(4),
            in_frame: false,
            prev_was_ff: false,
            buf: Vec::new(),
            dropped_oversized: 0,
        }
    }

    /// Number of oversized frames dropped by this splitter.
    pub fn dropped_oversized_count(&self) -> u64 {
        self.dropped_oversized
    }

    /// Resets internal splitter state.
    pub fn reset(&mut self) {
        self.in_frame = false;
        self.prev_was_ff = false;
        self.buf.clear();
    }

    /// Feeds an arbitrary chunk of bytes and returns zero or more complete JPEG frames.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<Bytes> {
        let mut frames = Vec::new();

        for &byte in chunk {
            if !self.in_frame {
                if self.prev_was_ff && byte == 0xD8 {
                    self.buf.clear();
                    self.buf.push(0xFF);
                    self.buf.push(0xD8);
                    self.in_frame = true;
                    self.prev_was_ff = false;
                } else {
                    self.prev_was_ff = byte == 0xFF;
                }
                continue;
            }

            if self.buf.len() >= self.max_frame_bytes {
                // Frame exceeded hard cap; drop safely and wait for next SOI.
                self.buf.clear();
                self.in_frame = false;
                self.dropped_oversized += 1;
                // Check if this very byte completes a new SOI with prev_was_ff.
                if self.prev_was_ff && byte == 0xD8 {
                    self.buf.push(0xFF);
                    self.buf.push(0xD8);
                    self.in_frame = true;
                    self.prev_was_ff = false;
                } else {
                    self.prev_was_ff = byte == 0xFF;
                }
                continue;
            }

            self.buf.push(byte);
            if self.prev_was_ff && byte == 0xD9 {
                let frame = Bytes::from(std::mem::take(&mut self.buf));
                self.in_frame = false;
                self.prev_was_ff = false;
                if frame.len() >= 4 && frame[0] == 0xFF && frame[1] == 0xD8 {
                    frames.push(frame);
                }
            } else {
                self.prev_was_ff = byte == 0xFF;
            }
        }

        frames
    }
}

/// Shared privacy-mask-aware frame cache and rotation-tracking [`ViewportScaler`] state.
///
/// Invariant: `last_clean_frame` is NEVER updated while `privacy_masked == true`.
#[derive(Debug)]
pub struct FrameCache {
    privacy_masked: AtomicBool,
    last_clean_frame: RwLock<Option<FrameData>>,
    scaler: RwLock<ViewportScaler>,
    tx: broadcast::Sender<FrameData>,
}

impl FrameCache {
    /// Creates a new [`FrameCache`] initialized with `scaler`.
    pub fn new(scaler: ViewportScaler) -> Self {
        let (tx, _) = broadcast::channel(FRAME_BROADCAST_CAPACITY);
        Self {
            privacy_masked: AtomicBool::new(false),
            last_clean_frame: RwLock::new(None),
            scaler: RwLock::new(scaler),
            tx,
        }
    }

    /// Sets or clears the privacy mask flag (used during `keeper_fill`).
    pub fn set_privacy_masked(&self, masked: bool) {
        self.privacy_masked.store(masked, Ordering::Release);
    }

    /// Returns `true` when the privacy mask is currently active.
    pub fn is_privacy_masked(&self) -> bool {
        self.privacy_masked.load(Ordering::Acquire)
    }

    /// Subscribes to live non-masked [`FrameData`] broadcasts.
    pub fn subscribe(&self) -> broadcast::Receiver<FrameData> {
        self.tx.subscribe()
    }

    /// Returns the most recently cached clean frame (never updated while `privacy_masked == true`).
    pub fn latest_frame(&self) -> Option<FrameData> {
        self.last_clean_frame
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Returns the current [`ViewportScaler`].
    pub fn scaler(&self) -> ViewportScaler {
        *self.scaler.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Updates [`ViewportScaler`] if `frame` dimensions changed (handling screen rotation cleanly).
    pub fn update_dimensions(&self, stream_w: u32, stream_h: u32) {
        let mut guard = self.scaler.write().unwrap_or_else(|e| e.into_inner());
        if guard.stream_width() == stream_w && guard.stream_height() == stream_h {
            return;
        }
        let prev_portrait = guard.stream_height() >= guard.stream_width();
        let next_portrait = stream_h >= stream_w;

        let (native_w, native_h) = if prev_portrait != next_portrait {
            // Orientation rotated 90 degrees -> swap native display width & height.
            (guard.native_height(), guard.native_width())
        } else {
            (guard.native_width(), guard.native_height())
        };

        if let Ok(updated) = ViewportScaler::with_stream(native_w, native_h, stream_w, stream_h) {
            *guard = updated;
        } else if let Ok(fallback) = ViewportScaler::from_native(stream_w, stream_h) {
            *guard = fallback;
        }
    }

    /// Publishes a newly decoded frame if and only if `privacy_masked == false`.
    ///
    /// Returns `true` if cached & broadcast, or `false` if suppressed by the privacy mask.
    pub fn publish_frame(&self, frame: FrameData) -> bool {
        self.update_dimensions(frame.width, frame.height);
        if self.is_privacy_masked() {
            return false;
        }
        {
            let mut guard = self
                .last_clean_frame
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *guard = Some(frame.clone());
        }
        let _ = self.tx.send(frame);
        true
    }
}

/// Decodes a raw PNG (`adb exec-out screencap -p`), scales to Fish viewport bounds
/// (`height <= 2160`), and encodes to JPEG bytes.
pub fn encode_png_to_scaled_jpeg(
    png_bytes: &[u8],
    jpeg_quality: u8,
) -> KoiResult<(Bytes, ViewportScaler)> {
    let img = image::load_from_memory_with_format(png_bytes, ImageFormat::Png)
        .map_err(|e| KoiError::BackendError(format!("failed to decode screencap PNG: {e}")))?;

    let scaler = ViewportScaler::from_native(img.width(), img.height())?;
    let target_w = scaler.stream_width();
    let target_h = scaler.stream_height();

    let resized = if img.width() != target_w || img.height() != target_h {
        img.resize_exact(target_w, target_h, FilterType::Triangle)
    } else {
        img
    };

    let rgb = resized.to_rgb8();
    let mut out = Vec::with_capacity((target_w * target_h / 8) as usize);
    let mut encoder = JpegEncoder::new_with_quality(Cursor::new(&mut out), jpeg_quality);
    encoder
        .encode(
            rgb.as_raw(),
            rgb.width(),
            rgb.height(),
            image::ExtendedColorType::Rgb8,
        )
        .map_err(|e| KoiError::InternalError(format!("failed to encode JPEG frame: {e}")))?;

    Ok((Bytes::from(out), scaler))
}

fn now_epoch_ms() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
        * 1000.0
}

// ---------------------------------------------------------------------------
// Primary Source: `ScrcpyFfmpegSource`
// ---------------------------------------------------------------------------

/// Configuration for [`ScrcpyFfmpegSource`].
#[derive(Debug, Clone)]
pub struct ScrcpyStreamConfig {
    pub serial: String,
    pub scrcpy_server_path: PathBuf,
    pub scrcpy_server_version: String,
    pub ffmpeg_path: PathBuf,
    pub initial_scaler: ViewportScaler,
    pub max_fps: u32,
}

struct ScrcpyCleanupState {
    local_port: Option<u16>,
    scrcpy_child: Option<Child>,
    ffmpeg_child: Option<Child>,
    tasks: Vec<JoinHandle<()>>,
}

/// Live H.264 -> MJPEG frame source powered by headless `scrcpy-server` + `ffmpeg`.
pub struct ScrcpyFfmpegSource {
    adb: Arc<AdbClient>,
    serial: String,
    scid: u32,
    cache: Arc<FrameCache>,
    target_fps: Arc<AtomicU32>,
    stopped: Arc<AtomicBool>,
    cleanup: Arc<Mutex<ScrcpyCleanupState>>,
}

impl ScrcpyFfmpegSource {
    /// Pushes `scrcpy-server.jar`, launches headless raw H.264 streaming with a unique 31-bit
    /// `scid`, forwards `localabstract:scrcpy_<scid>`, and spawns FFmpeg MJPEG decoding.
    pub async fn start(adb: Arc<AdbClient>, cfg: ScrcpyStreamConfig) -> KoiResult<Self> {
        validate_adb_serial(&cfg.serial)?;
        validate_scrcpy_version(&cfg.scrcpy_server_version)?;

        if !cfg.scrcpy_server_path.is_file() {
            return Err(KoiError::InvalidInput(format!(
                "scrcpy-server JAR not found at '{}'",
                cfg.scrcpy_server_path.display()
            )));
        }

        adb.push(
            &cfg.serial,
            &cfg.scrcpy_server_path,
            REMOTE_SCRCPY_SERVER_PATH,
        )
        .await?;

        let scid = generate_scid();
        let scid_hex = format_scid(scid);
        let server_cmd = build_scrcpy_server_command(
            &cfg.scrcpy_server_version,
            scid,
            &cfg.initial_scaler,
            cfg.max_fps,
        )?;

        let mut scrcpy_child = adb.spawn_shell_raw(&cfg.serial, &server_cmd)?;

        let socket_name = format!("scrcpy_{scid_hex}");
        let local_port = match adb.forward_localabstract(&cfg.serial, &socket_name).await {
            Ok(port) => port,
            Err(e) => {
                let _ = scrcpy_child.kill().await;
                return Err(e);
            }
        };

        // Connect TCP to forwarded scrcpy abstract socket and verify the server has actually
        // accepted and emitted initial Annex-B H.264 bytes (adb forward accepts TCP immediately
        // and closes with 0-byte EOF while scrcpy-server is still starting up inside Android).
        let (tcp_stream, initial_h264_chunk) =
            match connect_with_retry(local_port, 30, Duration::from_millis(150)).await {
                Ok(res) => res,
                Err(e) => {
                    let _ = scrcpy_child.kill().await;
                    let _ = adb.forward_remove_port(&cfg.serial, local_port).await;
                    return Err(e);
                }
            };

        // Spawn FFmpeg H.264 -> MJPEG decoder (argv-only, zero shell, NEVER `-fflags nobuffer`).
        let mut ffmpeg_cmd = Command::new(&cfg.ffmpeg_path);
        ffmpeg_cmd
            .args(build_ffmpeg_args())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        let mut ffmpeg_child = match ffmpeg_cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = scrcpy_child.kill().await;
                let _ = adb.forward_remove_port(&cfg.serial, local_port).await;
                return Err(KoiError::BackendError(format!(
                    "failed to spawn ffmpeg ('{}'): {e}",
                    cfg.ffmpeg_path.display()
                )));
            }
        };

        let mut ffmpeg_stdin = ffmpeg_child
            .stdin
            .take()
            .ok_or_else(|| KoiError::InternalError("ffmpeg stdin pipe unavailable".to_string()))?;
        let mut ffmpeg_stdout = ffmpeg_child
            .stdout
            .take()
            .ok_or_else(|| KoiError::InternalError("ffmpeg stdout pipe unavailable".to_string()))?;

        let cache = Arc::new(FrameCache::new(cfg.initial_scaler));
        let target_fps = Arc::new(AtomicU32::new(cfg.max_fps.clamp(1, 30)));
        let stopped = Arc::new(AtomicBool::new(false));

        // Task 1: Pump raw Annex-B H.264 from scrcpy TCP socket into FFmpeg stdin.
        let pump_stopped = stopped.clone();
        let pump_task = tokio::spawn(async move {
            let mut tcp = tcp_stream;
            if !initial_h264_chunk.is_empty()
                && ffmpeg_stdin.write_all(&initial_h264_chunk).await.is_err()
            {
                let _ = ffmpeg_stdin.shutdown().await;
                return;
            }
            let mut buf = vec![0u8; 32 * 1024];
            while !pump_stopped.load(Ordering::Acquire) {
                match tcp.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if ffmpeg_stdin.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        debug!(error = %e, "scrcpy TCP reader ended");
                        break;
                    }
                }
            }
            let _ = ffmpeg_stdin.shutdown().await;
        });

        // Task 2: Split FFmpeg MJPEG stdout into complete JPEG frames, parse SOF0/SOF2 dimensions,
        // apply FPS pacing & privacy mask guard, and broadcast.
        let decode_cache = cache.clone();
        let decode_fps = target_fps.clone();
        let decode_stopped = stopped.clone();
        let decode_task = tokio::spawn(async move {
            let mut splitter = MjpegStreamSplitter::default();
            let mut buf = vec![0u8; 64 * 1024];
            let mut last_emit = Instant::now() - Duration::from_secs(1);

            while !decode_stopped.load(Ordering::Acquire) {
                match ffmpeg_stdout.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        for jpeg in splitter.push_chunk(&buf[..n]) {
                            let fps = decode_fps.load(Ordering::Relaxed);
                            if fps == 0 {
                                continue;
                            }
                            let min_interval = Duration::from_micros(1_000_000 / u64::from(fps));
                            let now = Instant::now();
                            if now.duration_since(last_emit) < min_interval {
                                continue;
                            }
                            match parse_jpeg_dimensions(&jpeg) {
                                Ok((width, height)) => {
                                    last_emit = now;
                                    let frame = FrameData {
                                        jpeg,
                                        width,
                                        height,
                                        timestamp_ms: now_epoch_ms(),
                                    };
                                    decode_cache.publish_frame(frame);
                                }
                                Err(e) => {
                                    warn!(error = %e, "dropping malformed MJPEG frame");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        debug!(error = %e, "ffmpeg MJPEG stdout reader ended");
                        break;
                    }
                }
            }
        });

        Ok(Self {
            adb,
            serial: cfg.serial,
            scid,
            cache,
            target_fps,
            stopped,
            cleanup: Arc::new(Mutex::new(ScrcpyCleanupState {
                local_port: Some(local_port),
                scrcpy_child: Some(scrcpy_child),
                ffmpeg_child: Some(ffmpeg_child),
                tasks: vec![pump_task, decode_task],
            })),
        })
    }

    /// Returns the 31-bit `scrcpy` session ID assigned to this stream.
    pub fn scid(&self) -> u32 {
        self.scid
    }

    /// Sets or clears the privacy mask (when `true`, `last_clean_frame` is NEVER updated).
    pub fn set_privacy_masked(&self, masked: bool) {
        self.cache.set_privacy_masked(masked);
    }

    /// Returns whether the privacy mask is currently active.
    pub fn is_privacy_masked(&self) -> bool {
        self.cache.is_privacy_masked()
    }

    /// Returns the current rotation-aware [`ViewportScaler`].
    pub fn scaler(&self) -> ViewportScaler {
        self.cache.scaler()
    }
}

async fn connect_with_retry(
    local_port: u16,
    attempts: usize,
    backoff: Duration,
) -> KoiResult<(TcpStream, Vec<u8>)> {
    let mut last_err = String::from("no data received from scrcpy-server");
    for i in 0..attempts {
        match TcpStream::connect(("127.0.0.1", local_port)).await {
            Ok(mut stream) => {
                // `adb forward` accepts TCP immediately even before `scrcpy-server` binds its
                // `localabstract:` socket, then immediately sends TCP FIN (0-byte EOF). Wait
                // briefly for the first H.264 bytes so we retry cleanly until scrcpy is ready.
                let mut probe = vec![0u8; 8192];
                match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut probe)).await {
                    Ok(Ok(n)) if n > 0 => {
                        probe.truncate(n);
                        return Ok((stream, probe));
                    }
                    Ok(Ok(_)) => {
                        last_err =
                            "adb forward closed immediately (scrcpy-server not listening yet)"
                                .to_string();
                    }
                    Ok(Err(e)) => {
                        last_err = format!("read error waiting for scrcpy-server header: {e}");
                    }
                    Err(_) => {
                        last_err = "timed out waiting for initial scrcpy-server bytes".to_string();
                    }
                }
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
        if i + 1 < attempts {
            sleep(backoff).await;
        }
    }
    Err(KoiError::BackendError(format!(
        "failed to connect to forwarded scrcpy port 127.0.0.1:{local_port}: {last_err}"
    )))
}

#[async_trait]
impl FrameSource for ScrcpyFfmpegSource {
    fn subscribe(&self) -> broadcast::Receiver<FrameData> {
        self.cache.subscribe()
    }

    async fn latest_frame(&self) -> Option<FrameData> {
        self.cache.latest_frame()
    }

    async fn capture_now(&self) -> KoiResult<FrameData> {
        if self.cache.is_privacy_masked() {
            return Err(KoiError::KeeperFillActive(
                "cannot capture frame while privacy mask is active".to_string(),
            ));
        }
        // Try awaiting a fresh broadcast frame briefly, falling back to cached frame or screencap.
        let mut rx = self.cache.subscribe();
        if let Ok(Ok(frame)) = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
            return Ok(frame);
        }
        if let Some(cached) = self.cache.latest_frame() {
            return Ok(cached);
        }
        let png = self
            .adb
            .exec_out(&self.serial, &["screencap", "-p"])
            .await?;
        let (jpeg, scaler) = encode_png_to_scaled_jpeg(&png, DEFAULT_SCREENCAP_JPEG_QUALITY)?;
        let frame = FrameData {
            jpeg,
            width: scaler.stream_width(),
            height: scaler.stream_height(),
            timestamp_ms: now_epoch_ms(),
        };
        self.cache.publish_frame(frame.clone());
        Ok(frame)
    }

    async fn dimensions(&self) -> (u32, u32) {
        let s = self.cache.scaler();
        (s.stream_width(), s.stream_height())
    }

    async fn set_target_fps(&self, fps: u32) -> KoiResult<()> {
        self.target_fps.store(fps.min(60), Ordering::Relaxed);
        Ok(())
    }

    async fn stop(&self) -> KoiResult<()> {
        self.stopped.store(true, Ordering::Release);
        let mut guard = self.cleanup.lock().await;
        for task in guard.tasks.drain(..) {
            task.abort();
        }
        if let Some(mut ffmpeg) = guard.ffmpeg_child.take() {
            let _ = ffmpeg.kill().await;
        }
        if let Some(mut scrcpy) = guard.scrcpy_child.take() {
            let _ = scrcpy.kill().await;
        }
        if let Some(port) = guard.local_port.take() {
            let _ = self.adb.forward_remove_port(&self.serial, port).await;
        }
        Ok(())
    }
}

impl Drop for ScrcpyFfmpegSource {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        let adb = self.adb.clone();
        let serial = self.serial.clone();
        let cleanup = self.cleanup.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut guard = cleanup.lock().await;
                for task in guard.tasks.drain(..) {
                    task.abort();
                }
                if let Some(mut ffmpeg) = guard.ffmpeg_child.take() {
                    let _ = ffmpeg.kill().await;
                }
                if let Some(mut scrcpy) = guard.scrcpy_child.take() {
                    let _ = scrcpy.kill().await;
                }
                if let Some(port) = guard.local_port.take() {
                    let _ = adb.forward_remove_port(&serial, port).await;
                }
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Always-Available Fallback: `ScreencapFallbackSource`
// ---------------------------------------------------------------------------

/// Always-available fallback [`FrameSource`] polling `adb -s <serial> exec-out screencap -p`,
/// scaling PNGs to Fish viewport bounds (`height <= 2160`), and broadcasting JPEG frames.
pub struct ScreencapFallbackSource {
    adb: Arc<dyn AdbExec>,
    serial: String,
    cache: Arc<FrameCache>,
    target_fps: Arc<AtomicU32>,
    jpeg_quality: u8,
    stopped: Arc<AtomicBool>,
    loop_task: Mutex<Option<JoinHandle<()>>>,
}

impl ScreencapFallbackSource {
    /// Starts a periodic `screencap -p` capture loop for `serial`.
    pub fn start(
        adb: Arc<dyn AdbExec>,
        serial: String,
        initial_scaler: ViewportScaler,
        initial_fps: u32,
    ) -> KoiResult<Self> {
        validate_adb_serial(&serial)?;

        let cache = Arc::new(FrameCache::new(initial_scaler));
        let target_fps = Arc::new(AtomicU32::new(initial_fps.clamp(1, 10)));
        let stopped = Arc::new(AtomicBool::new(false));
        let jpeg_quality = DEFAULT_SCREENCAP_JPEG_QUALITY;

        let loop_adb = adb.clone();
        let loop_serial = serial.clone();
        let loop_cache = cache.clone();
        let loop_fps = target_fps.clone();
        let loop_stopped = stopped.clone();

        let handle = tokio::spawn(async move {
            while !loop_stopped.load(Ordering::Acquire) {
                let fps = loop_fps.load(Ordering::Relaxed);
                if fps == 0 || loop_cache.is_privacy_masked() {
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }

                let start = Instant::now();
                match loop_adb.exec_out(&loop_serial, &["screencap", "-p"]).await {
                    Ok(png_bytes) => match encode_png_to_scaled_jpeg(&png_bytes, jpeg_quality) {
                        Ok((jpeg, scaler)) => {
                            let frame = FrameData {
                                jpeg,
                                width: scaler.stream_width(),
                                height: scaler.stream_height(),
                                timestamp_ms: now_epoch_ms(),
                            };
                            loop_cache.publish_frame(frame);
                        }
                        Err(e) => {
                            debug!(error = %e, "screencap PNG decode failed");
                        }
                    },
                    Err(e) => {
                        debug!(error = %e, "screencap exec-out failed");
                    }
                }

                let interval = Duration::from_millis((1000 / u64::from(fps.max(1))).max(50));
                if let Some(remaining) = interval.checked_sub(start.elapsed()) {
                    sleep(remaining).await;
                }
            }
        });

        Ok(Self {
            adb,
            serial,
            cache,
            target_fps,
            jpeg_quality,
            stopped,
            loop_task: Mutex::new(Some(handle)),
        })
    }

    /// Sets or clears the privacy mask (when `true`, `last_clean_frame` is NEVER updated).
    pub fn set_privacy_masked(&self, masked: bool) {
        self.cache.set_privacy_masked(masked);
    }

    /// Returns whether the privacy mask is currently active.
    pub fn is_privacy_masked(&self) -> bool {
        self.cache.is_privacy_masked()
    }

    /// Returns the current [`ViewportScaler`].
    pub fn scaler(&self) -> ViewportScaler {
        self.cache.scaler()
    }
}

#[async_trait]
impl FrameSource for ScreencapFallbackSource {
    fn subscribe(&self) -> broadcast::Receiver<FrameData> {
        self.cache.subscribe()
    }

    async fn latest_frame(&self) -> Option<FrameData> {
        self.cache.latest_frame()
    }

    async fn capture_now(&self) -> KoiResult<FrameData> {
        if self.cache.is_privacy_masked() {
            return Err(KoiError::KeeperFillActive(
                "cannot capture frame while privacy mask is active".to_string(),
            ));
        }
        let png = self
            .adb
            .exec_out(&self.serial, &["screencap", "-p"])
            .await?;
        let (jpeg, scaler) = encode_png_to_scaled_jpeg(&png, self.jpeg_quality)?;
        let frame = FrameData {
            jpeg,
            width: scaler.stream_width(),
            height: scaler.stream_height(),
            timestamp_ms: now_epoch_ms(),
        };
        self.cache.publish_frame(frame.clone());
        Ok(frame)
    }

    async fn dimensions(&self) -> (u32, u32) {
        let s = self.cache.scaler();
        (s.stream_width(), s.stream_height())
    }

    async fn set_target_fps(&self, fps: u32) -> KoiResult<()> {
        self.target_fps.store(fps.min(10), Ordering::Relaxed);
        Ok(())
    }

    async fn stop(&self) -> KoiResult<()> {
        self.stopped.store(true, Ordering::Release);
        let mut guard = self.loop_task.lock().await;
        if let Some(handle) = guard.take() {
            handle.abort();
        }
        Ok(())
    }
}

impl Drop for ScreencapFallbackSource {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        if let Ok(mut guard) = self.loop_task.try_lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageBuffer, Rgb};
    use koi_core::AdbDevice;
    use std::path::Path;

    fn make_synthetic_jpeg(marker: u8, width: u16, height: u16) -> Vec<u8> {
        let mut buf = Vec::new();
        // SOI
        buf.extend_from_slice(&[0xFF, 0xD8]);
        // APP0 segment (length = 6, 4 payload bytes)
        buf.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x06, b'J', b'F', b'I', b'F']);
        // SOF0 (0xC0) or SOF2 (0xC2): length = 11 (2 + 1 precision + 2 height + 2 width + 1 comps + 3 comp info)
        buf.extend_from_slice(&[0xFF, marker, 0x00, 0x0B, 0x08]);
        buf.extend_from_slice(&height.to_be_bytes());
        buf.extend_from_slice(&width.to_be_bytes());
        buf.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
        // SOS + dummy data + EOI
        buf.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00, 0xAA, 0xBB, 0xFF, 0xD9]);
        buf
    }

    #[test]
    fn parse_jpeg_dimensions_handles_sof0_sof2_and_rejects_invalid() {
        let sof0 = make_synthetic_jpeg(0xC0, 720, 1280);
        assert_eq!(parse_jpeg_dimensions(&sof0).unwrap(), (720, 1280));

        let sof2 = make_synthetic_jpeg(0xC2, 1920, 1080);
        assert_eq!(parse_jpeg_dimensions(&sof2).unwrap(), (1920, 1080));

        // Real JPEG encoded via `image` crate
        let img: ImageBuffer<Rgb<u8>, Vec<u8>> =
            ImageBuffer::from_pixel(640, 360, Rgb([10, 20, 30]));
        let mut real_jpeg = Vec::new();
        JpegEncoder::new_with_quality(Cursor::new(&mut real_jpeg), 80)
            .encode(img.as_raw(), 640, 360, image::ExtendedColorType::Rgb8)
            .unwrap();
        assert_eq!(parse_jpeg_dimensions(&real_jpeg).unwrap(), (640, 360));

        // Reject missing SOI, zero dimensions, or missing SOF.
        assert!(parse_jpeg_dimensions(b"not-a-jpeg").is_err());
        assert!(parse_jpeg_dimensions(&make_synthetic_jpeg(0xC0, 0, 100)).is_err());
        assert!(parse_jpeg_dimensions(&[0xFF, 0xD8, 0xFF, 0xD9]).is_err());
    }

    #[test]
    fn mjpeg_splitter_handles_fragmented_chunks_and_4mib_cap() {
        let f1 = make_synthetic_jpeg(0xC0, 720, 1280);
        let f2 = make_synthetic_jpeg(0xC2, 1280, 720);

        // Concatenate garbage + f1 + garbage + f2 and feed 1-byte and odd-sized chunks!
        let mut stream = Vec::new();
        stream.extend_from_slice(b"junk-header-bytes");
        stream.extend_from_slice(&f1);
        stream.extend_from_slice(&[0x00, 0xFF, 0x00]);
        stream.extend_from_slice(&f2);

        let mut splitter = MjpegStreamSplitter::default();
        let mut extracted = Vec::new();
        for chunk in stream.chunks(3) {
            extracted.extend(splitter.push_chunk(chunk));
        }
        assert_eq!(extracted.len(), 2);
        assert_eq!(extracted[0].as_ref(), f1.as_slice());
        assert_eq!(extracted[1].as_ref(), f2.as_slice());
        assert_eq!(splitter.dropped_oversized_count(), 0);

        // Enforce 4 MiB hard cap: oversized frame is dropped safely and next valid frame still succeeds!
        let mut capped = MjpegStreamSplitter::new(MAX_MJPEG_FRAME_BYTES);
        let mut oversized = vec![0xFF, 0xD8];
        oversized.resize(MAX_MJPEG_FRAME_BYTES + 128, 0x42);
        oversized.extend_from_slice(&[0xFF, 0xD9]);
        oversized.extend_from_slice(&f2);

        let after_cap = capped.push_chunk(&oversized);
        assert_eq!(capped.dropped_oversized_count(), 1);
        assert_eq!(after_cap.len(), 1);
        assert_eq!(after_cap[0].as_ref(), f2.as_slice());
    }

    #[test]
    fn scrcpy_and_ffmpeg_args_enforce_scid_max_size_cleanup_false_and_no_fflags_nobuffer() {
        let scaler = ViewportScaler::from_native(1080, 2400).unwrap();
        let scid = generate_scid();
        assert!((1..=0x7fff_ffff).contains(&scid));
        let scid_hex = format_scid(scid);
        assert_eq!(scid_hex.len(), 8);

        let cmd = build_scrcpy_server_command("5.2", scid, &scaler, 20).unwrap();
        assert!(cmd.contains("CLASSPATH=/data/local/tmp/koi-scrcpy-server.jar"));
        assert!(cmd.contains("com.genymobile.scrcpy.Server 5.2"));
        assert!(cmd.contains(&format!("scid={scid_hex}")));
        assert!(cmd.contains("max_size=2160"));
        assert!(cmd.contains("cleanup=false"));
        assert!(cmd.contains("raw_stream=true"));
        assert!(cmd.contains("tunnel_forward=true"));
        assert!(cmd.contains("audio=false"));
        assert!(cmd.contains("control=false"));

        // Invalid version or out-of-range scid rejected.
        assert!(build_scrcpy_server_command("5.2;id", scid, &scaler, 20).is_err());
        assert!(build_scrcpy_server_command("5.2", 0, &scaler, 20).is_err());
        assert!(build_scrcpy_server_command("5.2", 0x8000_0000, &scaler, 20).is_err());

        // FFmpeg args MUST NOT contain `-fflags` or `nobuffer`!
        let ffmpeg_args = build_ffmpeg_args();
        assert!(!ffmpeg_args.contains(&"-fflags"));
        assert!(!ffmpeg_args.contains(&"nobuffer"));
        assert!(ffmpeg_args.contains(&"-flags"));
        assert!(ffmpeg_args.contains(&"low_delay"));
        assert!(ffmpeg_args.contains(&"image2pipe"));
        assert!(ffmpeg_args.contains(&"mjpeg"));
    }

    #[test]
    fn frame_cache_respects_privacy_mask_and_updates_scaler_on_rotation() {
        let initial = ViewportScaler::from_native(1080, 2400).unwrap();
        let cache = FrameCache::new(initial);
        let mut rx = cache.subscribe();

        let f1 = FrameData {
            jpeg: Bytes::from(make_synthetic_jpeg(0xC0, 972, 2160)),
            width: 972,
            height: 2160,
            timestamp_ms: 1000.0,
        };
        assert!(cache.publish_frame(f1.clone()));
        assert_eq!(cache.latest_frame().unwrap().timestamp_ms, 1000.0);
        assert!(rx.try_recv().is_ok());

        // Enable privacy mask: new frames MUST NOT overwrite last_clean_frame or broadcast!
        cache.set_privacy_masked(true);
        let secret_frame = FrameData {
            jpeg: Bytes::from(make_synthetic_jpeg(0xC0, 972, 2160)),
            width: 972,
            height: 2160,
            timestamp_ms: 2000.0,
        };
        assert!(!cache.publish_frame(secret_frame));
        assert_eq!(cache.latest_frame().unwrap().timestamp_ms, 1000.0);
        assert!(rx.try_recv().is_err());

        // Disable privacy mask and simulate landscape rotation (2160x972).
        cache.set_privacy_masked(false);
        let rotated = FrameData {
            jpeg: Bytes::from(make_synthetic_jpeg(0xC0, 2160, 972)),
            width: 2160,
            height: 972,
            timestamp_ms: 3000.0,
        };
        assert!(cache.publish_frame(rotated));
        assert_eq!(cache.latest_frame().unwrap().timestamp_ms, 3000.0);
        assert_eq!(cache.scaler().stream_width(), 2160);
        assert_eq!(cache.scaler().stream_height(), 972);
        assert_eq!(cache.scaler().native_width(), 2400);
        assert_eq!(cache.scaler().native_height(), 1080);
    }

    #[tokio::test]
    async fn screencap_fallback_scales_tall_png_under_2160_and_enforces_privacy_mask() {
        // Synthesize a tall 1080x2400 PNG to verify scaling to 972x2160.
        let img: ImageBuffer<Rgb<u8>, Vec<u8>> =
            ImageBuffer::from_pixel(1080, 2400, Rgb([40, 80, 120]));
        let mut png_bytes = Vec::new();
        img.write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
            .unwrap();

        struct ScreencapAdb {
            png: Vec<u8>,
        }

        #[async_trait]
        impl AdbExec for ScreencapAdb {
            async fn devices(&self) -> KoiResult<Vec<AdbDevice>> {
                Ok(vec![])
            }
            async fn shell(&self, _s: &str, _a: &[&str]) -> KoiResult<String> {
                Ok(String::new())
            }
            async fn shell_raw(&self, _s: &str, _c: &str) -> KoiResult<String> {
                Ok(String::new())
            }
            async fn exec_out(&self, _s: &str, args: &[&str]) -> KoiResult<Vec<u8>> {
                assert_eq!(args, ["screencap", "-p"]);
                Ok(self.png.clone())
            }
            async fn exec_in(&self, _s: &str, _c: &str, _i: &[u8]) -> KoiResult<String> {
                Ok(String::new())
            }
            async fn push(&self, _s: &str, _l: &Path, _r: &str) -> KoiResult<()> {
                Ok(())
            }
            async fn forward(&self, _s: &str, _l: &str, _r: &str) -> KoiResult<u16> {
                Ok(12345)
            }
            async fn forward_remove(&self, _s: &str, _l: &str) -> KoiResult<()> {
                Ok(())
            }
            async fn install(&self, _s: &str, _a: &Path) -> KoiResult<()> {
                Ok(())
            }
            async fn getprop(&self, _s: &str, _p: &str) -> KoiResult<String> {
                Ok("34".to_string())
            }
            async fn connect(&self, _a: &str) -> KoiResult<()> {
                Ok(())
            }
            async fn disconnect(&self, _a: &str) -> KoiResult<()> {
                Ok(())
            }
            async fn emu_kill(&self, _s: &str) -> KoiResult<()> {
                Ok(())
            }
        }

        let adb = Arc::new(ScreencapAdb { png: png_bytes });
        let scaler = ViewportScaler::from_native(1080, 2400).unwrap();
        let src =
            ScreencapFallbackSource::start(adb, "emulator-5554".to_string(), scaler, 1).unwrap();

        let frame = src.capture_now().await.unwrap();
        assert_eq!(frame.width, 972);
        assert_eq!(frame.height, 2160);
        assert_eq!(parse_jpeg_dimensions(&frame.jpeg).unwrap(), (972, 2160));
        assert!(src.latest_frame().await.is_some());

        // Privacy mask blocks capture_now and freezes cache.
        src.set_privacy_masked(true);
        let err = src.capture_now().await.unwrap_err();
        assert_eq!(err.error_code(), "keeper_fill_active");

        src.stop().await.unwrap();
    }
}
