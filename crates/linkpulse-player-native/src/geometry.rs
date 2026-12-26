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
