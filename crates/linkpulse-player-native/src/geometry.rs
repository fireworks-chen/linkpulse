//! Aspect-ratio-preserving video rectangle computation and 1:1 view-to-video pointer mapping.
//!
//! Coordinates use a top-left origin (`x` right, `y` down), matching both Metal texture UV
//! orientation and Windows screen coordinates.

/// Aspect-ratio-fitted video rectangle inside a host view (top-left origin).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VideoViewportRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    /// Normalized Metal NDC quad scale `(scale_x, scale_y)` in `(0.0, 1.0]`.
    pub ndc_scale_x: f32,
    pub ndc_scale_y: f32,
}

/// Result of mapping a view point onto the remote video coordinate plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappedVideoPoint {
    pub x: i16,
    pub y: i16,
    pub ref_width: i16,
    pub ref_height: i16,
    /// `true` if the cursor fell inside the rendered video image (not on letterbox/pillarbox bars).
    pub inside_video: bool,
}

/// Computes the largest aspect-ratio-preserving rectangle for `video_width × video_height`
/// centered inside `view_width × view_height` (letterboxing or pillarboxing as needed).
pub fn compute_video_viewport(
    view_width: f64,
    view_height: f64,
    video_width: u32,
    video_height: u32,
) -> Option<VideoViewportRect> {
    if view_width <= 0.0 || view_height <= 0.0 || video_width == 0 || video_height == 0 {
        return None;
    }

    let vw = video_width as f64;
    let vh = video_height as f64;
    let view_aspect = view_width / view_height;
    let video_aspect = vw / vh;

    let (rect_w, rect_h) = if view_aspect > video_aspect {
        // Window is wider than video -> pillarbox left & right
        (view_height * video_aspect, view_height)
    } else {
        // Window is taller (or equal aspect) -> letterbox top & bottom
        (view_width, view_width / video_aspect)
    };

    let rect_x = (view_width - rect_w) * 0.5;
    let rect_y = (view_height - rect_h) * 0.5;
    let ndc_scale_x = (rect_w / view_width).clamp(0.0, 1.0) as f32;
    let ndc_scale_y = (rect_h / view_height).clamp(0.0, 1.0) as f32;

    Some(VideoViewportRect {
        x: rect_x,
        y: rect_y,
        width: rect_w,
        height: rect_h,
        ndc_scale_x,
        ndc_scale_y,
    })
}

/// Maps a cursor position `(view_x, view_y)` (top-left origin) within `(view_width, view_height)`
/// into remote desktop coordinates `(x, y)` relative to `(ref_width, ref_height)`.
///
/// Points on letterbox/pillarbox margins are clamped to the nearest video edge with
/// `inside_video = false` so pointer dragging never drops events at screen borders.
pub fn map_view_point_to_video(
    view_x: f64,
    view_y: f64,
    view_width: f64,
    view_height: f64,
    video_width: u32,
    video_height: u32,
) -> Option<MappedVideoPoint> {
    let rect = compute_video_viewport(view_width, view_height, video_width, video_height)?;

    let raw_u = (view_x - rect.x) / rect.width;
    let raw_v = (view_y - rect.y) / rect.height;
    let inside_video = (0.0..=1.0).contains(&raw_u) && (0.0..=1.0).contains(&raw_v);

    let u = raw_u.clamp(0.0, 1.0);
    let v = raw_v.clamp(0.0, 1.0);

    let ref_width = video_width.min(i16::MAX as u32).max(1) as i16;
    let ref_height = video_height.min(i16::MAX as u32).max(1) as i16;

    let max_x = (ref_width - 1).max(0) as f64;
    let max_y = (ref_height - 1).max(0) as f64;

    let x = (u * max_x).round().clamp(0.0, max_x) as i16;
    let y = (v * max_y).round().clamp(0.0, max_y) as i16;

    Some(MappedVideoPoint {
        x,
        y,
        ref_width,
        ref_height,
        inside_video,
    })
}

/// Half-pixel-clamped clean-aperture UV bounds for bi-planar YCbCr (NV12 / P010) sampling.
///
/// Mirrors the clean-rect UV clamping computed in `macos_player.m` to eliminate macroblock
/// padding bleed (e.g., the green bottom border on 1080p frames decoded into 1088px planes).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CleanRectUvBounds {
    pub uv_origin: [f32; 2],
    pub uv_size: [f32; 2],
    pub y_uv_min: [f32; 2],
    pub y_uv_max: [f32; 2],
    pub cbcr_uv_min: [f32; 2],
    pub cbcr_uv_max: [f32; 2],
}

/// Computes normalized clean-rect UV coordinates and half-texel clamped min/max bounds
/// for both Y (`y_plane = (width, height)`) and CbCr (`uv_plane = (width, height)`) planes,
/// given `clean_rect = [x, y, width, height]` in Y-plane pixel coordinates.
pub fn compute_clean_rect_uv_bounds(
    clean_rect: [f64; 4],
    y_plane: (usize, usize),
    uv_plane: (usize, usize),
) -> Option<CleanRectUvBounds> {
    let [clean_x, clean_y, clean_w, clean_h] = clean_rect;
    let (y_width, y_height) = y_plane;
    let (uv_width, uv_height) = uv_plane;
    if y_width == 0 || y_height == 0 || uv_width == 0 || uv_height == 0 {
        return None;
    }
    let yw = y_width as f64;
    let yh = y_height as f64;
    let uvw = uv_width as f64;
    let uvh = uv_height as f64;

    let (cx, cy, cw, ch) = if clean_w < 1.0
        || clean_h < 1.0
        || clean_x < 0.0
        || clean_y < 0.0
        || clean_x + clean_w > yw + 0.5
        || clean_y + clean_h > yh + 0.5
    {
        (0.0, 0.0, yw, yh)
    } else {
        let cx = clean_x.clamp(0.0, yw - 1.0);
        let cy = clean_y.clamp(0.0, yh - 1.0);
        let cw = clean_w.clamp(1.0, yw - cx);
        let ch = clean_h.clamp(1.0, yh - cy);
        (cx, cy, cw, ch)
    };

    let mut y_min_x = (cx + 0.5) / yw;
    let mut y_min_y = (cy + 0.5) / yh;
    let mut y_max_x = (cx + cw - 0.5) / yw;
    let mut y_max_y = (cy + ch - 0.5) / yh;
    if y_min_x > y_max_x {
        let mid = (cx + cw * 0.5) / yw;
        y_min_x = mid;
        y_max_x = mid;
    }
    if y_min_y > y_max_y {
        let mid = (cy + ch * 0.5) / yh;
        y_min_y = mid;
        y_max_y = mid;
    }

    let mut uv_min_x = (cx / yw) + (0.5 / uvw);
    let mut uv_min_y = (cy / yh) + (0.5 / uvh);
    let mut uv_max_x = ((cx + cw) / yw) - (0.5 / uvw);
    let mut uv_max_y = ((cy + ch) / yh) - (0.5 / uvh);
    if uv_min_x > uv_max_x {
        let mid = (cx + cw * 0.5) / yw;
        uv_min_x = mid;
        uv_max_x = mid;
    }
    if uv_min_y > uv_max_y {
        let mid = (cy + ch * 0.5) / yh;
        uv_min_y = mid;
        uv_max_y = mid;
    }

    Some(CleanRectUvBounds {
        uv_origin: [(cx / yw) as f32, (cy / yh) as f32],
        uv_size: [(cw / yw) as f32, (ch / yh) as f32],
        y_uv_min: [y_min_x as f32, y_min_y as f32],
        y_uv_max: [y_max_x as f32, y_max_y as f32],
        cbcr_uv_min: [uv_min_x as f32, uv_min_y as f32],
        cbcr_uv_max: [uv_max_x as f32, uv_max_y as f32],
    })
}

/// Subpixel fractional accumulator for relative pointer capture and precise trackpad scrolling.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct SubpixelAccumulator {
    pub x: f64,
    pub y: f64,
}

impl SubpixelAccumulator {
    /// Adds `(dx, dy)` and extracts the integer step `(out_x, out_y)` clamped to `i16`,
    /// preserving any fractional remainder for subsequent events.
    pub fn accumulate(&mut self, dx: f64, dy: f64) -> (i16, i16) {
        self.x += dx;
        self.y += dy;
        let whole_x = self.x.trunc().clamp(i16::MIN as f64, i16::MAX as f64) as i16;
        let whole_y = self.y.trunc().clamp(i16::MIN as f64, i16::MAX as f64) as i16;
        self.x -= whole_x as f64;
        self.y -= whole_y as f64;
        (whole_x, whole_y)
    }

    pub fn reset(&mut self) {
        self.x = 0.0;
        self.y = 0.0;
    }
}

/// Clamps non-precise macOS mouse wheel deltas to `[-1.0, 1.0] * 120` (Windows `WHEEL_DELTA`)
/// to prevent macOS nonlinear wheel acceleration from causing runaway scroll jumps.
pub fn clamp_non_precise_scroll_delta(delta: f64) -> i16 {
    (delta.clamp(-1.0, 1.0) * 120.0)
        .round()
        .clamp(i16::MIN as f64, i16::MAX as f64) as i16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_rect_1080p_in_1088p_prevents_padding_bleed() {
        let bounds =
            compute_clean_rect_uv_bounds([0.0, 0.0, 1920.0, 1080.0], (1920, 1088), (960, 544))
                .unwrap();
        assert!((bounds.uv_origin[0] - 0.0).abs() < 1e-6);
        assert!((bounds.uv_origin[1] - 0.0).abs() < 1e-6);
        assert!((bounds.uv_size[0] - 1.0).abs() < 1e-6);
        assert!((bounds.uv_size[1] - (1080.0 / 1088.0)).abs() < 1e-6);

        // Y bottom clamp must sit at center of row 1079 (strictly < 1080/1088).
        assert!((bounds.y_uv_max[1] - (1079.5 / 1088.0)).abs() < 1e-6);
        assert!(bounds.y_uv_max[1] < (1080.0 / 1088.0));

        // CbCr bottom clamp must sit at center of chroma row 539 (strictly < 540/544).
        assert!((bounds.cbcr_uv_max[1] - (539.5 / 544.0)).abs() < 1e-6);
        assert!(bounds.cbcr_uv_max[1] < bounds.y_uv_max[1]);
    }

    #[test]
    fn subpixel_accumulator_preserves_fractional_remainders() {
        let mut acc = SubpixelAccumulator::default();
        assert_eq!(acc.accumulate(0.4, -0.6), (0, 0));
        assert_eq!(acc.accumulate(0.4, -0.6), (0, -1));
        assert_eq!(acc.accumulate(0.4, -0.1), (1, 0));
        assert!((acc.x - 0.2).abs() < 1e-9);
        assert!((acc.y - (-0.3)).abs() < 1e-9);
        acc.reset();
        assert_eq!(acc.accumulate(0.0, 0.0), (0, 0));
    }

    #[test]
    fn non_precise_scroll_wheel_is_clamped_to_single_wheel_delta() {
        assert_eq!(clamp_non_precise_scroll_delta(12.5), 120);
        assert_eq!(clamp_non_precise_scroll_delta(-8.0), -120);
        assert_eq!(clamp_non_precise_scroll_delta(1.0), 120);
        assert_eq!(clamp_non_precise_scroll_delta(0.5), 60);
        assert_eq!(clamp_non_precise_scroll_delta(0.0), 0);
    }
}
