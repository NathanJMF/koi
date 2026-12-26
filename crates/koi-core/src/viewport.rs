//! Viewport scaling and coordinate projection enforcing Fish v1.2 viewport bounds.

use serde::{Deserialize, Serialize};

use crate::error::{KoiError, KoiResult};
use crate::session::BoundingBox;

/// Minimum stream viewport width accepted by Fishtank (`ViewportSchema`).
pub const MIN_VIEWPORT_WIDTH: u32 = 320;
/// Maximum stream viewport width accepted by Fishtank (`ViewportSchema`).
pub const MAX_VIEWPORT_WIDTH: u32 = 3840;
/// Minimum stream viewport height accepted by Fishtank (`ViewportSchema`).
pub const MIN_VIEWPORT_HEIGHT: u32 = 240;
/// Maximum stream viewport height accepted by Fishtank (`ViewportSchema`).
pub const MAX_VIEWPORT_HEIGHT: u32 = 2160;

/// Logical 2D viewport dimensions in pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Viewport {
    pub width: u32,
    pub height: u32,
}

impl Viewport {
    /// Creates a new viewport after validating Fish v1.2 bounds (`320..=3840` x `240..=2160`).
    pub fn new_clamped_checked(width: u32, height: u32) -> KoiResult<Self> {
        let vp = Self { width, height };
        vp.validate_fish_bounds()?;
        Ok(vp)
    }

    /// Validates that dimensions satisfy Fish `ViewportSchema` (`width in 320..=3840`, `height in 240..=2160`).
    pub fn validate_fish_bounds(&self) -> KoiResult<()> {
        if !(MIN_VIEWPORT_WIDTH..=MAX_VIEWPORT_WIDTH).contains(&self.width)
            || !(MIN_VIEWPORT_HEIGHT..=MAX_VIEWPORT_HEIGHT).contains(&self.height)
        {
            return Err(KoiError::InvalidInput(format!(
                "viewport {}x{} outside Fish bounds ({}..={} x {}..={})",
                self.width,
                self.height,
                MIN_VIEWPORT_WIDTH,
                MAX_VIEWPORT_WIDTH,
                MIN_VIEWPORT_HEIGHT,
                MAX_VIEWPORT_HEIGHT
            )));
        }
        Ok(())
    }
}

/// Proportional coordinate mapper between native Android display pixels and Fish-bounded stream pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewportScaler {
    native_width: u32,
    native_height: u32,
    stream_width: u32,
    stream_height: u32,
}

impl ViewportScaler {
    /// Constructs a [`ViewportScaler`] from native Android dimensions, preserving exact aspect
    /// ratio while clamping streamed dimensions to `width in 320..=3840` and `height in 240..=2160`.
    pub fn from_native(native_width: u32, native_height: u32) -> KoiResult<Self> {
        if native_width == 0 || native_height == 0 {
            return Err(KoiError::InvalidInput(
                "native viewport dimensions must be non-zero".to_string(),
            ));
        }

        let nw = native_width as f64;
        let nh = native_height as f64;

        // First compute downscale factor if exceeding Fish max bounds.
        let down_scale = (MAX_VIEWPORT_WIDTH as f64 / nw)
            .min(MAX_VIEWPORT_HEIGHT as f64 / nh)
            .min(1.0);

        let mut sw = (nw * down_scale).round();
        let mut sh = (nh * down_scale).round();

        // If below Fish min bounds, scale up proportionally without exceeding max bounds.
        if sw < MIN_VIEWPORT_WIDTH as f64 || sh < MIN_VIEWPORT_HEIGHT as f64 {
            let up_scale = (MIN_VIEWPORT_WIDTH as f64 / sw).max(MIN_VIEWPORT_HEIGHT as f64 / sh);
            let capped_up = up_scale
                .min(MAX_VIEWPORT_WIDTH as f64 / sw)
                .min(MAX_VIEWPORT_HEIGHT as f64 / sh);
            sw = (sw * capped_up).round();
            sh = (sh * capped_up).round();
        }

        // Final safety clamp for extreme degenerate aspect ratios.
        let stream_width = (sw as u32).clamp(MIN_VIEWPORT_WIDTH, MAX_VIEWPORT_WIDTH);
        let stream_height = (sh as u32).clamp(MIN_VIEWPORT_HEIGHT, MAX_VIEWPORT_HEIGHT);

        Ok(Self {
            native_width,
            native_height,
            stream_width,
            stream_height,
        })
    }

    /// Constructs a [`ViewportScaler`] with explicit actual decoded stream dimensions (e.g. from
    /// JPEG SOF headers after `scrcpy` multiple-of-8 alignment), validating Fish viewport bounds.
    pub fn with_stream(
        native_width: u32,
        native_height: u32,
        stream_width: u32,
        stream_height: u32,
    ) -> KoiResult<Self> {
        if native_width == 0 || native_height == 0 {
            return Err(KoiError::InvalidInput(
                "native viewport dimensions must be non-zero".to_string(),
            ));
        }
        Viewport {
            width: stream_width,
            height: stream_height,
        }
        .validate_fish_bounds()?;

        Ok(Self {
            native_width,
            native_height,
            stream_width,
            stream_height,
        })
    }

    /// Native Android display dimensions.
    pub const fn native_viewport(&self) -> Viewport {
        Viewport {
            width: self.native_width,
            height: self.native_height,
        }
    }

    /// Fish-compliant streamed viewport dimensions (`width in 320..=3840`, `height in 240..=2160`).
    pub const fn stream_viewport(&self) -> Viewport {
        Viewport {
            width: self.stream_width,
            height: self.stream_height,
        }
    }

    /// Native display width in pixels.
    pub const fn native_width(&self) -> u32 {
        self.native_width
    }

    /// Native display height in pixels.
    pub const fn native_height(&self) -> u32 {
        self.native_height
    }

    /// Streamed viewport width in pixels.
    pub const fn stream_width(&self) -> u32 {
        self.stream_width
    }

    /// Streamed viewport height in pixels.
    pub const fn stream_height(&self) -> u32 {
        self.stream_height
    }

    /// Maps stream viewport coordinates `(x, y)` to clamped native Android display coordinates
    /// within `[0, native_width - 1] x [0, native_height - 1]`.
    pub fn stream_to_native(&self, x: f64, y: f64) -> (i32, i32) {
        let sx = if x.is_finite() { x } else { 0.0 };
        let sy = if y.is_finite() { y } else { 0.0 };
        let nx = ((sx / self.stream_width as f64) * self.native_width as f64).round() as i64;
        let ny = ((sy / self.stream_height as f64) * self.native_height as f64).round() as i64;
        let max_x = (self.native_width as i64) - 1;
        let max_y = (self.native_height as i64) - 1;
        (nx.clamp(0, max_x) as i32, ny.clamp(0, max_y) as i32)
    }

    /// Maps native Android display coordinates `(x, y)` to clamped stream viewport coordinates
    /// within `[0.0, stream_width] x [0.0, stream_height]`.
    pub fn native_to_stream(&self, x: f64, y: f64) -> (f64, f64) {
        let nx = if x.is_finite() { x } else { 0.0 };
        let ny = if y.is_finite() { y } else { 0.0 };
        let sx = ((nx / self.native_width as f64) * self.stream_width as f64)
            .clamp(0.0, self.stream_width as f64);
        let sy = ((ny / self.native_height as f64) * self.stream_height as f64)
            .clamp(0.0, self.stream_height as f64);
        (sx, sy)
    }

    /// Scales a bounding box linearly from `(src_w, src_h)` to `(dst_w, dst_h)` and clamps to destination bounds.
    pub fn scale_rect(
        rect: BoundingBox,
        src_w: u32,
        src_h: u32,
        dst_w: u32,
        dst_h: u32,
    ) -> BoundingBox {
        if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 {
            return BoundingBox {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            };
        }
        let scale_x = dst_w as f64 / src_w as f64;
        let scale_y = dst_h as f64 / src_h as f64;

        let x1 = ((rect.x as f64 * scale_x).floor() as i64).clamp(0, dst_w as i64);
        let y1 = ((rect.y as f64 * scale_y).floor() as i64).clamp(0, dst_h as i64);
        let x2 = (((rect.x as i64 + rect.width.max(0) as i64) as f64 * scale_x).ceil() as i64)
            .clamp(x1, dst_w as i64);
        let y2 = (((rect.y as i64 + rect.height.max(0) as i64) as f64 * scale_y).ceil() as i64)
            .clamp(y1, dst_h as i64);

        BoundingBox {
            x: x1 as i32,
            y: y1 as i32,
            width: (x2 - x1) as i32,
            height: (y2 - y1) as i32,
        }
    }

    /// Scales a bounding box from native Android coordinates to stream viewport coordinates.
    pub fn native_rect_to_stream(&self, rect: BoundingBox) -> BoundingBox {
        Self::scale_rect(
            rect,
            self.native_width,
            self.native_height,
            self.stream_width,
            self.stream_height,
        )
    }

    /// Scales a bounding box from stream viewport coordinates to native Android coordinates.
    pub fn stream_rect_to_native(&self, rect: BoundingBox) -> BoundingBox {
        Self::scale_rect(
            rect,
            self.stream_width,
            self.stream_height,
            self.native_width,
            self.native_height,
        )
    }

    /// Computes a `scrcpy-server` `max_size` parameter: a multiple of 8 and strictly `<= 2160`.
    pub const fn scrcpy_max_size(&self) -> u32 {
        let max_dim = if self.stream_width > self.stream_height {
            self.stream_width
        } else {
            self.stream_height
        };
        let capped = if max_dim > MAX_VIEWPORT_HEIGHT {
            MAX_VIEWPORT_HEIGHT
        } else {
            max_dim
        };
        let aligned = (capped / 8) * 8;
        if aligned < MIN_VIEWPORT_WIDTH {
            MIN_VIEWPORT_WIDTH
        } else {
            aligned
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portrait_tall_phones_clamp_height_to_2160_preserving_aspect() {
        // 1080x2400 -> 972x2160 (exact 9:20 aspect ratio)
        let s1 = ViewportScaler::from_native(1080, 2400).unwrap();
        assert_eq!(
            s1.stream_viewport(),
            Viewport {
                width: 972,
                height: 2160
            }
        );
        assert!(s1.stream_viewport().validate_fish_bounds().is_ok());
        assert_eq!(s1.scrcpy_max_size(), 2160);
        assert_eq!(s1.scrcpy_max_size() % 8, 0);

        // 1440x3120 -> 997x2160 (aspect error < 0.01%)
        let s2 = ViewportScaler::from_native(1440, 3120).unwrap();
        assert_eq!(s2.stream_height(), 2160);
        assert!(s2.stream_width() >= MIN_VIEWPORT_WIDTH && s2.stream_width() <= MAX_VIEWPORT_WIDTH);
        let native_ratio = 1440.0 / 3120.0;
        let stream_ratio = s2.stream_width() as f64 / s2.stream_height() as f64;
        assert!((native_ratio - stream_ratio).abs() < 0.001);
        assert_eq!(s2.scrcpy_max_size(), 2160);
        assert_eq!(s2.scrcpy_max_size() % 8, 0);
    }

    #[test]
    fn redroid_default_720x1280_passes_through_unchanged() {
        let s = ViewportScaler::from_native(720, 1280).unwrap();
        assert_eq!(
            s.stream_viewport(),
            Viewport {
                width: 720,
                height: 1280
            }
        );
        assert_eq!(s.scrcpy_max_size(), 1280);
        assert_eq!(s.stream_to_native(360.0, 640.0), (360, 640));
    }

    #[test]
    fn landscape_and_small_dimensions_scale_and_clamp_correctly() {
        let wide = ViewportScaler::from_native(4000, 2000).unwrap();
        assert_eq!(
            wide.stream_viewport(),
            Viewport {
                width: 3840,
                height: 1920
            }
        );
        assert!(wide.scrcpy_max_size() <= 2160);
        assert_eq!(wide.scrcpy_max_size() % 8, 0);

        let tiny = ViewportScaler::from_native(200, 400).unwrap();
        assert_eq!(
            tiny.stream_viewport(),
            Viewport {
                width: 320,
                height: 640
            }
        );
        assert!(tiny.stream_viewport().validate_fish_bounds().is_ok());
    }

    #[test]
    fn coordinate_mapping_clamps_to_valid_bounds() {
        let s = ViewportScaler::from_native(1080, 2400).unwrap();
        // Top-left & negative clamp
        assert_eq!(s.stream_to_native(-50.0, -10.0), (0, 0));
        // Bottom-right & overflow clamp -> [0, 1079] x [0, 2399]
        assert_eq!(s.stream_to_native(972.0, 2160.0), (1079, 2399));
        assert_eq!(s.stream_to_native(5000.0, 5000.0), (1079, 2399));
        // Midpoint round-trip
        let (nx, ny) = s.stream_to_native(486.0, 1080.0);
        assert_eq!((nx, ny), (540, 1200));
        let (sx, sy) = s.native_to_stream(540.0, 1200.0);
        assert!((sx - 486.0).abs() < 0.01);
        assert!((sy - 1080.0).abs() < 0.01);

        // NaN safety
        assert_eq!(s.stream_to_native(f64::NAN, f64::INFINITY), (0, 0));
    }

    #[test]
    fn rect_scaling_projects_and_clamps() {
        let rect = BoundingBox {
            x: 100,
            y: 200,
            width: 300,
            height: 400,
        };
        let scaled = ViewportScaler::scale_rect(rect, 1080, 2400, 540, 1200);
        assert_eq!(
            scaled,
            BoundingBox {
                x: 50,
                y: 100,
                width: 150,
                height: 200,
            }
        );
    }
}
