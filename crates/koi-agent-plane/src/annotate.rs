//! Mandatory post-fill visual redaction (opaque black rectangles with 4px safety padding)
//! and Set-of-Mark (`@eN`) annotated screenshot rendering using an embedded 5x7 pixel font.

use std::io::Cursor;

use bytes::Bytes;
use image::codecs::jpeg::JpegEncoder;
use image::{Rgb, RgbImage};

use koi_core::{BoundingBox, KoiError, KoiResult, ViewportScaler};

use crate::snapshot::ResolvedRef;

/// Safety padding (in decoded image pixels) added around each scaled redaction rectangle.
pub const REDACTION_PADDING_PX: i32 = 4;
/// Default JPEG quality for redacted/annotated screenshot output.
pub const SCREENSHOT_JPEG_QUALITY: u8 = 85;

/// Output of [`redact_and_annotate`].
#[derive(Debug, Clone)]
pub struct AnnotatedScreenshot {
    pub jpeg: Bytes,
    pub width: u32,
    pub height: u32,
    pub redacted: bool,
    pub annotated: bool,
    pub redaction_count: usize,
    pub label_count: usize,
}

/// Decodes `image_bytes` (JPEG or PNG), unconditionally paints solid opaque black (`[0, 0, 0]`)
/// over every rect in `redaction_rects` (scaled from `(native_w, native_h)` with `4px` safety
/// padding on every side, clamped to image bounds), optionally overlays high-contrast Set-of-Mark
/// bounding boxes and crisp `@eN` tags AFTER redaction, and encodes clean JPEG output.
pub fn redact_and_annotate(
    image_bytes: &[u8],
    redaction_rects: &[BoundingBox],
    native_w: u32,
    native_h: u32,
    annotated_refs: Option<&[ResolvedRef]>,
) -> KoiResult<AnnotatedScreenshot> {
    let dyn_img = image::load_from_memory(image_bytes)
        .map_err(|e| KoiError::InternalError(format!("failed to decode screenshot image: {e}")))?;
    let mut rgb: RgbImage = dyn_img.to_rgb8();
    let img_w = rgb.width();
    let img_h = rgb.height();
    if img_w == 0 || img_h == 0 {
        return Err(KoiError::InternalError(
            "decoded screenshot image has zero dimensions".to_string(),
        ));
    }

    let src_w = if native_w > 0 { native_w } else { img_w };
    let src_h = if native_h > 0 { native_h } else { img_h };

    // Step 1 (MANDATORY & UNCONDITIONAL): paint opaque black over all redaction rects first.
    let mut padded_redaction_boxes: Vec<(u32, u32, u32, u32)> = Vec::new();
    for &rect in redaction_rects {
        if rect.is_empty() {
            continue;
        }
        let scaled = ViewportScaler::scale_rect(rect, src_w, src_h, img_w, img_h);
        if scaled.is_empty() {
            continue;
        }
        let x1 = (scaled.x - REDACTION_PADDING_PX).clamp(0, img_w as i32) as u32;
        let y1 = (scaled.y - REDACTION_PADDING_PX).clamp(0, img_h as i32) as u32;
        let x2 = (scaled.x + scaled.width + REDACTION_PADDING_PX).clamp(0, img_w as i32) as u32;
        let y2 = (scaled.y + scaled.height + REDACTION_PADDING_PX).clamp(0, img_h as i32) as u32;
        if x2 > x1 && y2 > y1 {
            fill_rect(&mut rgb, x1, y1, x2, y2, Rgb([0, 0, 0]));
            padded_redaction_boxes.push((x1, y1, x2, y2));
        }
    }

    let redacted = !redaction_rects.is_empty();
    let redaction_count = padded_redaction_boxes.len();

    // Step 2 (OPTIONAL): Set-of-Mark bounding boxes and @eN tags drawn AFTER redaction.
    let mut label_count = 0usize;
    let annotated = annotated_refs.is_some();
    if let Some(refs) = annotated_refs {
        // Sort deterministically by ref number so overlays are reproducible.
        let mut sorted: Vec<&ResolvedRef> = refs.iter().collect();
        sorted.sort_by_key(|r| parse_ref_num(&r.ref_id));

        for r in sorted {
            if r.bounds.is_empty() {
                continue;
            }
            let scaled = ViewportScaler::scale_rect(r.bounds, src_w, src_h, img_w, img_h);
            if scaled.is_empty() {
                continue;
            }
            let bx1 = scaled.x.clamp(0, img_w.saturating_sub(1) as i32) as u32;
            let by1 = scaled.y.clamp(0, img_h.saturating_sub(1) as i32) as u32;
            let bx2 = (scaled.x + scaled.width).clamp(1, img_w as i32) as u32;
            let by2 = (scaled.y + scaled.height).clamp(1, img_h as i32) as u32;
            if bx2 <= bx1 || by2 <= by1 {
                continue;
            }

            let border_color = if r.is_password || r.tainted {
                Rgb([255, 193, 7]) // High-contrast amber outline for redacted fields
            } else {
                Rgb([255, 59, 48]) // High-contrast crimson outline for interactive targets
            };
            draw_rect_outline(&mut rgb, bx1, by1, bx2, by2, 2, border_color);
            draw_tag(&mut rgb, bx1, by1, &r.ref_id, border_color);
            label_count += 1;
        }

        // Re-assert solid opaque black interior on every redaction rect so no overlapping
        // Set-of-Mark stroke or tag from an adjacent node can ever leak or obscure redaction.
        for &(x1, y1, x2, y2) in &padded_redaction_boxes {
            fill_rect(&mut rgb, x1, y1, x2, y2, Rgb([0, 0, 0]));
        }
    }

    // Step 3: Encode clean JPEG output.
    let mut encoded = Vec::new();
    {
        let mut cursor = Cursor::new(&mut encoded);
        let mut encoder = JpegEncoder::new_with_quality(&mut cursor, SCREENSHOT_JPEG_QUALITY);
        encoder.encode_image(&rgb).map_err(|e| {
            KoiError::InternalError(format!("failed to encode JPEG screenshot: {e}"))
        })?;
    }

    Ok(AnnotatedScreenshot {
        jpeg: Bytes::from(encoded),
        width: img_w,
        height: img_h,
        redacted,
        annotated,
        redaction_count,
        label_count,
    })
}

fn parse_ref_num(ref_id: &str) -> usize {
    ref_id
        .strip_prefix("@e")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(usize::MAX)
}

fn fill_rect(img: &mut RgbImage, x1: u32, y1: u32, x2: u32, y2: u32, color: Rgb<u8>) {
    let w = img.width();
    let h = img.height();
    let ex = x2.min(w);
    let ey = y2.min(h);
    for y in y1.min(h)..ey {
        for x in x1.min(w)..ex {
            img.put_pixel(x, y, color);
        }
    }
}

fn draw_rect_outline(
    img: &mut RgbImage,
    x1: u32,
    y1: u32,
    x2: u32,
    y2: u32,
    thickness: u32,
    color: Rgb<u8>,
) {
    let t = thickness.max(1);
    // Top & bottom edges
    fill_rect(img, x1, y1, x2, y1.saturating_add(t).min(y2), color);
    fill_rect(img, x1, y2.saturating_sub(t).max(y1), x2, y2, color);
    // Left & right edges
    fill_rect(img, x1, y1, x1.saturating_add(t).min(x2), y2, color);
    fill_rect(img, x2.saturating_sub(t).max(x1), y1, x2, y2, color);
}

fn draw_tag(img: &mut RgbImage, anchor_x: u32, anchor_y: u32, label: &str, bg: Rgb<u8>) {
    let scale: u32 = 2;
    let char_w: u32 = 5 * scale;
    let char_h: u32 = 7 * scale;
    let gap: u32 = scale;
    let pad_x: u32 = 3;
    let pad_y: u32 = 2;

    let chars: Vec<char> = label.chars().collect();
    if chars.is_empty() {
        return;
    }

    let text_w = (chars.len() as u32) * char_w + (chars.len().saturating_sub(1) as u32) * gap;
    let box_w = text_w + pad_x * 2;
    let box_h = char_h + pad_y * 2;

    let img_w = img.width();
    let img_h = img.height();
    if box_w >= img_w || box_h >= img_h {
        return;
    }

    // Prefer placing the tag directly above the bounding box so it doesn't cover the target.
    let tx = anchor_x.min(img_w.saturating_sub(box_w));
    let ty = if anchor_y >= box_h {
        anchor_y - box_h
    } else {
        anchor_y.min(img_h.saturating_sub(box_h))
    };

    fill_rect(img, tx, ty, tx + box_w, ty + box_h, bg);

    let fg = Rgb([255, 255, 255]);
    for (idx, ch) in chars.iter().enumerate() {
        let gx = tx + pad_x + (idx as u32) * (char_w + gap);
        let gy = ty + pad_y;
        draw_glyph_5x7(img, gx, gy, *ch, scale, fg);
    }
}

fn draw_glyph_5x7(img: &mut RgbImage, ox: u32, oy: u32, ch: char, scale: u32, color: Rgb<u8>) {
    let rows = glyph_5x7(ch);
    let w = img.width();
    let h = img.height();
    for (row_idx, &bits) in rows.iter().enumerate() {
        for col_idx in 0..5u32 {
            if (bits & (1 << (4 - col_idx))) != 0 {
                let px = ox + col_idx * scale;
                let py = oy + (row_idx as u32) * scale;
                for dy in 0..scale {
                    for dx in 0..scale {
                        let x = px + dx;
                        let y = py + dy;
                        if x < w && y < h {
                            img.put_pixel(x, y, color);
                        }
                    }
                }
            }
        }
    }
}

/// Embedded 5x7 pixel bitmap font (zero system font dependencies) covering `@`, `e`, `0`-`9`, etc.
const fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        '@' => [
            0b01110, 0b10001, 0b10111, 0b10101, 0b10111, 0b10000, 0b01110,
        ],
        'e' | 'E' => [
            0b00000, 0b01110, 0b10001, 0b11111, 0b10000, 0b10001, 0b01110,
        ],
        '0' => [
            0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110,
        ],
        '1' => [
            0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        '2' => [
            0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111,
        ],
        '3' => [
            0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        '4' => [
            0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010,
        ],
        '5' => [
            0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110,
        ],
        '6' => [
            0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        '7' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000,
        ],
        '8' => [
            0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110,
        ],
        '9' => [
            0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b10001, 0b01110,
        ],
        _ => [
            0b01110, 0b10001, 0b00010, 0b00100, 0b00100, 0b00000, 0b00100,
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::ImageFormat;

    fn make_solid_png(w: u32, h: u32, color: Rgb<u8>) -> Vec<u8> {
        let img = RgbImage::from_pixel(w, h, color);
        let mut out = Vec::new();
        img.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
            .unwrap();
        out
    }

    #[test]
    fn paints_opaque_black_over_scaled_redaction_rects_with_padding() {
        // White 360x640 image representing a 720x1280 native screen (2x scale).
        let white_png = make_solid_png(360, 640, Rgb([255, 255, 255]));
        let pw_rect = BoundingBox {
            x: 100,
            y: 200,
            width: 200,
            height: 80,
        };

        let result = redact_and_annotate(&white_png, &[pw_rect], 720, 1280, None).unwrap();
        assert!(result.redacted);
        assert!(!result.annotated);
        assert_eq!(result.redaction_count, 1);
        assert_eq!(result.width, 360);
        assert_eq!(result.height, 640);
        // Valid JPEG SOI header
        assert!(result.jpeg.starts_with(&[0xFF, 0xD8]));

        let decoded = image::load_from_memory(&result.jpeg).unwrap().to_rgb8();
        // Scaled rect is x: 50..150, y: 100..140; with 4px padding: x: 46..154, y: 96..144.
        // Center of redacted password box must be pure black (JPEG tolerance <= 4).
        let center = decoded.get_pixel(100, 120);
        assert!(
            center[0] <= 4 && center[1] <= 4 && center[2] <= 4,
            "expected black center pixel, got {center:?}"
        );
        // Padded margin pixel at (48, 98) must also be black.
        let padded = decoded.get_pixel(48, 98);
        assert!(
            padded[0] <= 12 && padded[1] <= 12 && padded[2] <= 12,
            "expected black padded pixel, got {padded:?}"
        );
        // Far-away untouched pixel must remain white.
        let outside = decoded.get_pixel(10, 10);
        assert!(
            outside[0] >= 250 && outside[1] >= 250 && outside[2] >= 250,
            "expected white untouched pixel, got {outside:?}"
        );
    }

    #[test]
    fn draws_set_of_mark_overlay_while_preserving_opaque_redaction() {
        let white_png = make_solid_png(360, 640, Rgb([240, 240, 240]));
        let totp_rect = BoundingBox {
            x: 80,
            y: 400,
            width: 300,
            height: 100,
        };
        let btn_ref = ResolvedRef {
            ref_id: "@e1".to_string(),
            node_index: 1,
            class_name: "android.widget.Button".to_string(),
            resource_id: None,
            bounds: BoundingBox {
                x: 80,
                y: 120,
                width: 240,
                height: 80,
            },
            clickable: true,
            long_clickable: false,
            editable: false,
            scrollable: false,
            checkable: false,
            checked: false,
            focused: false,
            enabled: true,
            is_password: false,
            tainted: false,
            in_web_view: false,
        };
        let totp_ref = ResolvedRef {
            ref_id: "@e2".to_string(),
            node_index: 2,
            class_name: "android.widget.EditText".to_string(),
            resource_id: None,
            bounds: totp_rect,
            clickable: true,
            long_clickable: false,
            editable: true,
            scrollable: false,
            checkable: false,
            checked: false,
            focused: false,
            enabled: true,
            is_password: false,
            tainted: true,
            in_web_view: false,
        };

        let result = redact_and_annotate(
            &white_png,
            &[totp_rect],
            720,
            1280,
            Some(&[btn_ref, totp_ref]),
        )
        .unwrap();
        assert!(result.redacted);
        assert!(result.annotated);
        assert_eq!(result.label_count, 2);

        let decoded = image::load_from_memory(&result.jpeg).unwrap().to_rgb8();
        // Inside TOTP redaction box (scaled x: 40..190, y: 200..250) stays solid black.
        let totp_center = decoded.get_pixel(115, 225);
        assert!(
            totp_center[0] <= 4 && totp_center[1] <= 4 && totp_center[2] <= 4,
            "expected black TOTP pixel, got {totp_center:?}"
        );
        // Border of @e1 button (scaled x: 40..160, y: 60..100) is colored crimson (high R, low G/B).
        let border_px = decoded.get_pixel(100, 60);
        assert!(
            border_px[0] > 180 && border_px[1] < 120,
            "expected crimson Set-of-Mark border pixel, got {border_px:?}"
        );
    }
}
